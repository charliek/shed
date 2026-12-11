"""The `[vz]` bypass suite's scratch server, verified as one process on the
Mac before anything is created and before every stop, restart or kill
(plan 044 C5; the macOS counterpart of `serverid.py`).

The suite runs on the Mac itself, as the user the scratch server runs as,
with `HOME` the scratch home (so `~/.shed`, the CLI's `known_hosts` and the
server's `~` paths are the scratch ones). No `sudo`, no SSH.

**The server.** Its pid comes from the pid file under the private root
(`SHED_VZGATED_PIDFILE`). That pid must run the binary named
(`SHED_VZGATED_BINARY`, or the second build or the control build when a
case switched to it: compared by real path, through `lsof`'s executable
entry) as `serve --config <config>` (the config resolved against the
process's working directory). Its environment's `HOME` is this process's
`HOME`. The config names the ports given and a `state_dir`, `vz.socket_dir`
and `vz.instance_dir` that lie under the private root, the state and socket
directories equal to the ones given. Each port is listened on by that pid
and no other. The CLI entry's API and SSH hosts are this machine's loopback
names on those ports. When the run names an account service (the
published-rules suite, `fixtures/pubrules.py`), the config's
`auth.directory.url` is that service's issuer.

**The helpers.** A restricted shed's holder and stack child are identified
by the server's own launch record (`<state_dir>/vz-net/<key>.json`, read
with the server's rules: the file name is the incarnation's key, every
field known), never by a process name: the holder is the record's pid with
the record's start time and argv (`kern.procargs2`), the child a process
whose parent is that holder and whose argv is `<exe> vz-net stack`, and
vfkit the record's pid and start time whose argv carries the record's NIC
argument. A signal goes only to a process read again just before it
(`macproc.signal_verified`).

**Restarts.** A stop is SIGTERM to the verified pid; a start runs the
binary with the config as `serve --config`, detached in its own session,
with the old server's environment (read from `kern.procargs2`), appending
to the log file, and writes the pid file. The new process is then verified
like the first.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field, replace
from typing import Mapping, Optional

import yaml

from fixtures import macproc as MP

LOOPBACK_NAMES = frozenset({"localhost", "127.0.0.1"})
RECORD_FIELDS = frozenset({"version", "name", "created_at", "id", "mode", "credential", "socket_dir",
                           "instance_dir", "holder", "child", "vfkit", "written_at"})
RECORD_VERSION = 1
CREDENTIAL_HEX = 64  # helper.CredentialSize (32 bytes), hex
KEY_RE = re.compile(r"[0-9a-f]{16}")


def under(path: str, root: str) -> bool:
    p, r = os.path.normpath(path), os.path.normpath(root)
    return p != r and p.startswith(r.rstrip("/") + "/")


# Never the installed server's paths, whatever the private root says.
FORBIDDEN_PREFIXES = ("/opt/homebrew", "/usr/local", "/Library", "/Volumes")
SHARED_ROOTS = ("/", "/tmp", "/private/tmp", "/Users", "/var", "/private/var")


def root_problem(root: str, account_home: str) -> Optional[str]:
    """Why root is not a scratch root of its own (None when it is): a
    shared directory, the account's home or a directory holding it, an
    installed server's prefix, or the account's ~/.shed, ~/.config/shed or
    ~/.ssh. Both are compared as given: pass real paths to check aliases."""
    root, home = os.path.normpath(root), os.path.normpath(account_home)
    if not root.startswith("/"):
        return f"{root!r} is not an absolute path"
    if root in SHARED_ROOTS or root == home or under(home, root):
        return f"{root} is not a scratch root of its own"
    for p in FORBIDDEN_PREFIXES:
        if root == p or under(root, p):
            return f"{root} is under {p}"
    for d in (".shed", ".config/shed", ".ssh"):
        if root == os.path.join(home, d) or under(root, os.path.join(home, d)):
            return f"{root} is inside the account's ~/{d}"
    return None


def account_home() -> str:
    """The account's own home (the password database, not $HOME)."""
    import pwd

    return os.path.normpath(pwd.getpwuid(os.getuid()).pw_dir)


def cli_dir_problem(root: str, home: Optional[str] = None) -> Optional[str]:
    """Why the CLI's directory ($HOME/.shed, resolved) is not the scratch
    one: $HOME must resolve under the private root and $HOME/.shed under
    $HOME (a `.shed` symlink to the account's own is refused). Checked
    before any CLI entry is read or `shed` is run."""
    home = home if home is not None else os.path.expanduser("~")
    real_root, real_home = os.path.realpath(root), os.path.realpath(home)
    if not under(real_home, real_root):
        return f"HOME {home} (really {real_home}) is not under the private root {real_root}: the CLI would use the real ~/.shed"
    cli = os.path.realpath(os.path.join(home, ".shed"))
    if not under(cli, real_home):
        return f"the CLI's directory {home}/.shed resolves to {cli}, outside the scratch HOME {real_home}"
    return None


def expand_home(path: str, home: str) -> str:
    if path == "~":
        return home
    if path.startswith("~/"):
        return os.path.join(home, path[2:])
    return path


@dataclass(frozen=True)
class Expect:
    """What the run was told about the scratch server."""

    private_root: str
    pid_file: str
    binary: str
    config: str
    https_port: int
    ssh_port: int
    state_dir: str
    socket_dir: str
    log_path: str
    cli_entry: Mapping = field(default_factory=dict, compare=False, hash=False)
    # The account service the server must be linked to (its config's
    # `auth.directory.url`); None: not checked (a standalone run).
    directory_url: Optional[str] = None


@dataclass(frozen=True)
class ServerConfig:
    https_port: Optional[int]
    ssh_port: Optional[int]
    state_dir: Optional[str]
    socket_dir: Optional[str]
    instance_dir: Optional[str]
    backend: Optional[str]
    # `auth.directory.url` as written ("" when the config names none).
    directory_url: str = ""


@dataclass(frozen=True)
class Identity:
    proc: MP.Proc
    exe: str
    config: str
    home: str
    env: Mapping[str, str]
    cfg: ServerConfig

    @property
    def pid(self) -> int:
        return self.proc.pid

    @property
    def start(self) -> int:
        return self.proc.start

    @property
    def instance_dir(self) -> str:
        return self.cfg.instance_dir or ""


def parse_config(text: str, home: str) -> ServerConfig:
    doc = yaml.safe_load(text) or {}
    if not isinstance(doc, dict):
        raise ValueError("the config is not a mapping")
    vz = doc.get("vz") or {}

    def path(v) -> Optional[str]:
        return os.path.normpath(expand_home(str(v), home)) if v else None

    def port(v) -> Optional[int]:
        return int(v) if isinstance(v, int) else None

    from fixtures.serverid import config_directory_url

    return ServerConfig(https_port=port(doc.get("https_port")), ssh_port=port(doc.get("ssh_port")),
                        state_dir=path(doc.get("state_dir")), socket_dir=path(vz.get("socket_dir")),
                        instance_dir=path(vz.get("instance_dir")), backend=doc.get("default_backend"),
                        directory_url=config_directory_url(doc))


def config_problems(cfg: ServerConfig, expect: Expect) -> list[str]:
    out = []
    if cfg.backend not in ("vz", "detect"):
        out.append(f"default_backend is {cfg.backend!r}, not vz")
    if cfg.https_port != expect.https_port:
        out.append(f"https_port is {cfg.https_port}, not {expect.https_port}")
    if cfg.ssh_port != expect.ssh_port:
        out.append(f"ssh_port is {cfg.ssh_port}, not {expect.ssh_port}")
    for what, got, want in (("state_dir", cfg.state_dir, expect.state_dir),
                            ("vz.socket_dir", cfg.socket_dir, expect.socket_dir)):
        if not got or os.path.normpath(got) != os.path.normpath(want):
            out.append(f"{what} is {got!r}, not {want!r}")
    real_root = os.path.realpath(expect.private_root)
    for what, got in (("state_dir", cfg.state_dir), ("vz.socket_dir", cfg.socket_dir),
                      ("vz.instance_dir", cfg.instance_dir)):
        # A relative path is the server's working directory's, not this
        # one's: it cannot be checked from here, so it is refused.
        if got and not os.path.isabs(got):
            out.append(f"{what} {got!r} is relative; the scratch config needs absolute paths")
            continue
        # Resolved: a symlink inside the root to another store is refused.
        if not got or not under(os.path.realpath(got), real_root):
            out.append(f"{what} {got!r} is not under the private root {expect.private_root} (by its real path)")
    if expect.directory_url is not None:
        from fixtures.serverid import directory_url_problem

        problem = directory_url_problem(cfg.directory_url, expect.directory_url, expect.config)
        if problem:
            out.append(problem)
    return out


def argv_config(argv: list[str] | tuple[str, ...]) -> Optional[str]:
    """The config a `shed-server serve --config X` argv names (None for
    any other shape)."""
    a = list(argv)
    if len(a) < 2 or a[1] != "serve":
        return None
    found = None
    i = 2
    while i < len(a):
        if a[i] == "--config" and i + 1 < len(a):
            found = a[i + 1]
            i += 2
            continue
        if a[i].startswith("--config="):
            found = a[i].split("=", 1)[1]
        i += 1
    return found


def entry_problems(entry: Optional[Mapping], expect: Expect) -> list[str]:
    """Why the CLI entry does not talk to the scratch server on this
    machine's loopback."""
    from urllib.parse import urlparse

    if not entry:
        return ["~/.shed/config.yaml has no such entry"]
    out = []
    api = urlparse(str(entry.get("api_url") or ""))
    if api.hostname not in LOOPBACK_NAMES or api.port != expect.https_port:
        out.append(f"its api_url {entry.get('api_url')!r} is not localhost:{expect.https_port}")
    if str(entry.get("host") or "") not in LOOPBACK_NAMES:
        out.append(f"its SSH host {entry.get('host')!r} is not localhost")
    if entry.get("ssh_port") != expect.ssh_port:
        out.append(f"its ssh_port {entry.get('ssh_port')!r} is not {expect.ssh_port}")
    return out


def read_pid_file(path: str) -> int:
    with open(path) as f:
        text = f.read().strip()
    if not text.isdigit():
        raise ValueError(f"the pid file {path} holds {text[:40]!r}, not a pid")
    return int(text)


def verify(expect: Expect, binaries: tuple[str, ...] = ()) -> Identity:
    """The scratch server's identity now (ValueError naming what does not
    hold). `binaries`: the executables it may run (default: expect.binary)."""
    home = os.path.realpath(os.path.expanduser("~"))
    root = os.path.realpath(expect.private_root)
    bad = root_problem(root, os.path.realpath(account_home()))
    if bad:
        raise ValueError(f"the private root {expect.private_root}: {bad}")
    bad = cli_dir_problem(expect.private_root)
    if bad:
        raise ValueError(bad)
    if not under(os.path.realpath(expect.pid_file), root):
        raise ValueError(f"the pid file {expect.pid_file} is not under the private root")
    pid = read_pid_file(expect.pid_file)
    try:
        proc = MP.read(pid)
        exe = MP.executable(pid)
        cwd = MP.cwd(pid)
        env = MP.environment(pid)
    except MP.NoProcess as e:
        raise ValueError(f"no server runs as pid {pid} (from {expect.pid_file}): {e}") from e
    allowed = {os.path.realpath(b) for b in (binaries or (expect.binary,))}
    if exe not in allowed:
        raise ValueError(f"pid {pid} runs {exe}, not {sorted(allowed)}")
    cfg_arg = argv_config(proc.argv)
    if cfg_arg is None:
        raise ValueError(f"pid {pid} is not `shed-server serve --config ...`: {proc.argv}")
    config = os.path.realpath(MP.resolve_exec_path(cfg_arg, cwd))
    if config != os.path.realpath(expect.config):
        raise ValueError(f"pid {pid} runs with config {config}, not {expect.config}")
    if os.path.realpath(env.get("HOME", "")) != home:
        raise ValueError(f"pid {pid} runs with HOME {env.get('HOME')!r}, not {home}")
    with open(config) as f:
        cfg = parse_config(f.read(), env["HOME"])
    problems = config_problems(cfg, expect)
    for port in (expect.https_port, expect.ssh_port):
        holders = MP.tcp_listeners(port)
        if holders != {pid}:
            problems.append(f"port {port} is listened on by {sorted(holders)}, not pid {pid} alone")
    problems += [f"CLI entry: {p}" for p in entry_problems(expect.cli_entry, expect)]
    if problems:
        raise ValueError("; ".join(problems))
    if not MP.same(proc):
        raise ValueError(f"pid {pid} changed while it was verified")
    return Identity(proc=proc, exe=exe, config=config, home=env["HOME"], env=env, cfg=cfg)


def stop(ident: Identity, timeout: float = 60.0) -> None:
    """SIGTERM the verified server and wait until it is gone."""
    MP.stop_verified(ident.proc, timeout=timeout)


def start(expect: Expect, binary: str, config: str, env: Mapping[str, str]) -> int:
    """Start binary with config, detached in its own session, with env,
    appending to the log; writes the pid file. Returns the pid.

    The pid file's publication is prepared (its directory checked, a fresh
    staging file created) before the server starts, so a pid directory that
    cannot be written never leaves a new server running behind a pid file
    that names the stopped one; a publication that still fails after the
    start stops the server just started (verified as that process) before
    the error is raised."""
    log = expect.log_path
    if not under(os.path.realpath(log), os.path.realpath(expect.private_root)):
        raise ValueError(f"the log {log} is not under the private root")
    # One resolved destination, directory and name both: the file verify()
    # reads through a symlinked pid file is the one written here.
    pid_target = os.path.realpath(expect.pid_file)
    pid_dir, pid_name = os.path.dirname(pid_target), os.path.basename(pid_target)
    if not under(pid_dir, os.path.realpath(expect.private_root)) and pid_dir != os.path.realpath(expect.private_root):
        raise ValueError(f"the pid file {expect.pid_file} is not under the private root")
    # A fresh staging file, created exclusively (never a stale name or a
    # symlink followed), then renamed over the pid file.
    tmp = os.path.join(pid_dir, f".{pid_name}.{os.getpid()}.{time.monotonic_ns()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    pid = None
    try:
        with os.fdopen(fd, "w") as f:
            launcher = ("import os, subprocess, sys\n"
                        "binary, config, log = sys.argv[1:4]\n"
                        "out = open(log, 'ab')\n"
                        "p = subprocess.Popen([binary, 'serve', '--config', config], stdin=subprocess.DEVNULL, stdout=out,\n"
                        "                     stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)\n"
                        "print(p.pid)\n")
            r = subprocess.run([sys.executable, "-c", launcher, binary, config, log], env=dict(env),
                               capture_output=True, text=True, timeout=60)
            if r.returncode != 0 or not r.stdout.strip().isdigit():
                raise RuntimeError(f"starting {binary}: {r.stdout} {r.stderr}")
            pid = int(r.stdout.strip())
            f.write(f"{pid}\n")
        os.replace(tmp, pid_target)
    except BaseException as e:
        _unlink_quiet(tmp)
        if pid is not None:
            problem = stop_started(pid, binary, config)
            if problem:
                raise RuntimeError(f"publishing the pid of the server just started failed ({e!r}), "
                                   f"and it was not stopped: {problem}") from e
        raise
    return pid


def _unlink_quiet(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def stop_started(pid: int, binary: str, config: str, timeout: float = 60.0) -> str:
    """Stop the server start() just launched as pid, once it is verified as
    that process (`binary serve --config config`); "" when it is stopped
    (or already gone), otherwise why it was not."""
    try:
        proc = MP.read(pid)
    except MP.NoProcess:
        return ""
    except (OSError, ValueError) as e:
        return f"pid {pid} cannot be read ({e}); not signalled"
    try:
        exe = MP.executable(pid)
    except (MP.NoProcess, OSError, ValueError) as e:
        # The process is there (read above): an executable that cannot be
        # read is not proof it is gone.
        return f"pid {pid}'s executable cannot be read ({e}); not signalled"
    if os.path.realpath(exe) != os.path.realpath(binary) or argv_config(proc.argv) != config:
        return f"pid {pid} is not `{binary} serve --config {config}` ({proc.describe()}); not signalled"
    try:
        MP.stop_verified(proc, timeout=timeout)
    except (ValueError, RuntimeError) as e:
        return str(e)
    return ""


def wait_verified(expect: Expect, binaries: tuple[str, ...], not_pid: int, timeout: float = 90.0) -> Identity:
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        try:
            got = verify(expect, binaries)
            if got.pid != not_pid:
                return got
            last = f"still pid {got.pid}"
        except (ValueError, OSError) as e:
            last = str(e)
        time.sleep(1)
    raise ValueError(f"the started server cannot be verified: {last}")


# --- private files ------------------------------------------------------------


def write_new_file(path: str, content: str, root: str) -> None:
    """Create path (which must not exist, directly in a directory under
    root, no link followed at its name) with content, mode 0600."""
    real_dir = os.path.realpath(os.path.dirname(path))
    if not under(os.path.join(real_dir, os.path.basename(path)), os.path.realpath(root)):
        raise ValueError(f"{path} is not under {root}")
    fd = os.open(os.path.join(real_dir, os.path.basename(path)),
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(content)


def remove_file(path: str, root: str) -> None:
    real = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
    if not under(real, os.path.realpath(root)):
        raise ValueError(f"{path} is not under {root}")
    try:
        os.unlink(real)
    except FileNotFoundError:
        pass


def private_config_path(root: str, label: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", label):
        raise ValueError(f"label {label!r}")
    return os.path.join(os.path.normpath(root), f"{label}.yaml")


# --- the helpers' records -------------------------------------------------------


_TS_RE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)$")


def rfc3339nano_utc(ts: str) -> str:
    """A timestamp as Go's `t.UTC().Format(time.RFC3339Nano)` writes it:
    UTC, `Z`, the fraction without trailing zeros (none when zero)."""
    from datetime import datetime, timedelta, timezone

    m = _TS_RE.match(ts.strip())
    if not m:
        raise ValueError(f"not an RFC 3339 time: {ts!r}")
    base, frac, zone = m.groups()
    t = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
    if zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        t -= sign * timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
    t = t.replace(tzinfo=timezone.utc)
    frac = (frac or "").rstrip("0")
    return t.strftime("%Y-%m-%dT%H:%M:%S") + (f".{frac}" if frac else "") + "Z"


def fence_key(name: str, created_at: str) -> str:
    """internal/vz.fenceKey: the incarnation's record and socket-dir key."""
    h = hashlib.sha256()
    h.update(b"shed vz-net\x00")
    h.update(name.encode())
    h.update(b"\x00")
    h.update(rfc3339nano_utc(created_at).encode())
    return h.hexdigest()[:16]


@dataclass(frozen=True)
class Record:
    path: str
    key: str
    name: str
    created_at: str
    mode: str
    socket_dir: str
    instance_dir: str
    holder_pid: int
    holder_start: int
    holder_argv: tuple[str, ...]
    child_pid: int
    child_start: int
    vfkit_pid: int
    vfkit_start: int
    vfkit_nic_arg: str
    raw: Mapping = field(compare=False, hash=False, default_factory=dict)

    @property
    def holder(self) -> MP.Proc:
        return MP.Proc(pid=self.holder_pid, start=self.holder_start, argv=self.holder_argv)


def parse_record(text: str, path: str) -> Record:
    """A launch record read with the server's rules (ValueError otherwise):
    only known fields, version 1, a credential of the right size, the file
    named by the incarnation's key, the socket directory `<...>/n/<key>`."""
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError("not an object")
    unknown = set(doc) - RECORD_FIELDS
    if unknown:
        raise ValueError(f"unknown fields {sorted(unknown)}")
    if doc.get("version") != RECORD_VERSION:
        raise ValueError(f"version {doc.get('version')!r}")
    cred = doc.get("credential")
    if not isinstance(cred, str) or not re.fullmatch(r"[0-9a-f]{%d}" % CREDENTIAL_HEX, cred):
        raise ValueError("the credential is not 32 bytes of hex")
    name, created = str(doc.get("name") or ""), str(doc.get("created_at") or "")
    key = fence_key(name, created)
    base = os.path.basename(path)
    if base != f"{key}.json":
        raise ValueError(f"file {base} is not named by its key {key}")
    sock = str(doc.get("socket_dir") or "")
    if os.path.basename(sock) != key or os.path.basename(os.path.dirname(sock)) != "n":
        raise ValueError(f"socket_dir {sock} is not <socket_dir>/n/{key}")
    holder, child, vfkit = doc.get("holder") or {}, doc.get("child") or {}, doc.get("vfkit") or {}
    argv = holder.get("argv")
    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv) or argv[1:3] != ["vz-net", "holder"]:
        raise ValueError(f"holder argv {argv!r}")
    return Record(path=path, key=key, name=name, created_at=created, mode=str(doc.get("mode") or ""),
                  socket_dir=sock, instance_dir=str(doc.get("instance_dir") or ""),
                  holder_pid=int(holder.get("pid") or 0), holder_start=int(holder.get("start_time") or 0),
                  holder_argv=tuple(argv), child_pid=int(child.get("pid") or 0),
                  child_start=int(child.get("start_time") or 0), vfkit_pid=int(vfkit.get("pid") or 0),
                  vfkit_start=int(vfkit.get("start_time") or 0), vfkit_nic_arg=str(vfkit.get("nic_arg") or ""),
                  raw=doc)


def records_dir(state_dir: str) -> str:
    return os.path.join(state_dir, "vz-net")


def read_records(state_dir: str) -> dict[str, Record]:
    """name -> record, for every record file (ValueError on one the server
    itself would refuse)."""
    d = records_dir(state_dir)
    out: dict[str, Record] = {}
    try:
        names = sorted(os.listdir(d))
    except FileNotFoundError:
        return out
    for n in names:
        if not n.endswith(".json"):
            continue
        p = os.path.join(d, n)
        with open(p) as f:
            rec = parse_record(f.read(), p)
        if rec.name in out:
            raise ValueError(f"two records for {rec.name}")
        out[rec.name] = rec
    return out


def corrupt_credential(text: str) -> str:
    """The record with a credential of the right shape that is not its
    helper's (every hex digit changed)."""
    doc = json.loads(text)
    cred = doc["credential"]
    doc["credential"] = "".join("0123456789abcdef"[(int(c, 16) + 1) % 16] for c in cred)
    return json.dumps(doc, indent=2)


def replace_file(path: str, content: str, root: str) -> None:
    """Replace path (under root) atomically, mode 0600."""
    real = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
    if not under(real, os.path.realpath(root)):
        raise ValueError(f"{path} is not under {root}")
    tmp = real + ".itest-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(content)
    os.replace(tmp, real)


def holder_problem(rec: Record, got: Optional[MP.Proc]) -> Optional[str]:
    """Why the process at the record's holder pid is not the record's
    holder (None when it is)."""
    if got is None:
        return f"no process runs as the holder's pid {rec.holder_pid}"
    if got.start != rec.holder_start:
        return f"pid {rec.holder_pid} started at {got.start}, the record says {rec.holder_start}"
    if tuple(got.argv) != rec.holder_argv:
        return f"pid {rec.holder_pid} runs {list(got.argv)}, the record says {list(rec.holder_argv)}"
    return None


def is_stack_child(argv: tuple[str, ...] | list[str]) -> bool:
    return list(argv[1:]) == ["vz-net", "stack"]


def verified_holder(rec: Record) -> MP.Proc:
    try:
        got = MP.read(rec.holder_pid)
    except MP.NoProcess:
        got = None
    problem = holder_problem(rec, got)
    if problem:
        raise ValueError(f"{rec.name}'s holder: {problem}")
    return got


def verified_child(holder: MP.Proc) -> MP.Proc:
    """The holder's one stack child, read now (ValueError when there is
    none or more than one)."""
    found = []
    for pid in MP.children(holder.pid):
        try:
            p = MP.read(pid)
        except MP.NoProcess:
            continue
        if is_stack_child(p.argv):
            found.append(p)
    if len(found) != 1:
        raise ValueError(f"the holder {holder.pid} has {len(found)} stack children: {[p.describe() for p in found]}")
    if not MP.same(holder):
        raise ValueError(f"the holder {holder.pid} changed while its child was read")
    # The pid list was a snapshot: the child pinned must still be that
    # process, and still the holder's (not a pid reused meanwhile by
    # another holder's stack, whose argv is the same).
    child = found[0]
    if MP.ppids().get(child.pid) != holder.pid or not MP.same(child):
        raise ValueError(f"the holder {holder.pid}'s stack child {child.pid} changed while it was read")
    return child


def vfkit_problem(rec: Record, got: Optional[MP.Proc]) -> Optional[str]:
    if got is None:
        return f"no process runs as vfkit's pid {rec.vfkit_pid}"
    if got.start != rec.vfkit_start:
        return f"pid {rec.vfkit_pid} started at {got.start}, the record says {rec.vfkit_start}"
    if rec.vfkit_nic_arg not in got.argv:
        return f"pid {rec.vfkit_pid} does not carry the record's NIC argument"
    return None


def verified_vfkit(rec: Record) -> MP.Proc:
    try:
        got = MP.read(rec.vfkit_pid)
    except MP.NoProcess:
        got = None
    problem = vfkit_problem(rec, got)
    if problem:
        raise ValueError(f"{rec.name}'s vfkit: {problem}")
    return got


def with_binary(expect: Expect, binary: str) -> Expect:
    return replace(expect, binary=binary)
