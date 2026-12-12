"""Rules from the account service, live (`test_published_rules.py`, plan 047
§5.3): the reference service beside the server under test, its control
directory, the server's enrolment, the itest people, the rules writer and the
three request headers the service saw.

**Which servers.** Nothing defaults to a real server. `[fc]` runs against the
bypass suite's Firecracker server (`SHED_GATED_*` and `SHED_NETPOL_*`,
`fixtures/gated.py`) and `[vz]` against the Mac scratch server
(`SHED_VZGATED_*`, `fixtures/vzgated.py`): the same variables, checked by
those suites' own code, so the same servers are required and the same ones
refused. Each must be linked to the reference service below
(`auth.directory.url` is `SHED_PUBRULES_ISSUER`): its identity is verified
with that link (`serverid.Expect.directory_url`, `serverid_mac`'s too) before
anything is written, and the gated suites' identity checks before every
stop, freeze or restart carry it. The CLI entry the run uses must be a local
admin of that server (`auth-block --admin-key-file <its public key>`).

| Variable | Meaning |
|---|---|
| `SHED_PUBRULES_CONTROL` | the reference service's control directory on the server's host, `<dir>/control` (an absolute path; `<dir>` is not a shared directory): its standard output, standard error and pid file are `<dir>/service.out`, `service.err` and `service.pid` |
| `SHED_PUBRULES_ISSUER` | its loopback URL, `http://127.0.0.1:<port>` (a high port), exactly as it prints it and as the server's `auth.directory.url` names it |
| `SHED_PUBRULES_SERVER_NAME` | the name the service knows the server by (its enrolment code's name) |

With any of them unset, every case skips, saying which; with a backend's
gated variables unset (or `[vz]` off the Mac), that backend's cases skip.
The itest people are the itest users' keys in `SHED_ITEST_USERS_DIR`
(`fixtures/identity.py`), served less their script and expired keys.

**The reference service** (`make directory-ref`, `bin/test/shed-directory-ref`)
runs on the server's own host, on loopback, as the ordinary user (on `[fc]`
the SSH user, on `[vz]` the scratch user), all of its state in memory: its
enrolments end with it, so a server must enrol again after the service
restarts. Its control directory is `0700`, each file in it written whole
(a temporary file renamed over it), mode `0600`. On `[fc]` it lies outside
the server's state, socket and instance directories; on `[vz]` under the
scratch root (every path of that suite does) and outside the server's
directories too.

**The request headers.** The service logs, on standard error, each pull's
three rules headers as it read them by the contract's grammar ("directory
pull by <client id>: rules version V, revision accepted A, revision in force
F"; `internal/directory/refserver/directory.go`); the suite reads them from
that log, matched to the server by its client id (`service.out`'s "enrolled
<name> <client id>"). A header absent or malformed is logged as 0, so the
log cannot tell `0` from absent: that the production client sends `0` on
each is held by the Go unit tests (plan 047 §5.1 C2).

**Setup** (from `tests/integration`, with the gated suite's variables and
the three above exported; `--backend fc` runs over SSH on `SHED_GATED_HOST`,
`--backend vz` on this Mac):

    make directory-ref            # then copy bin/test/shed-directory-ref to the server's host
    uv run python -m fixtures.pubrules start --backend fc --binary <its path on the host>
    uv run python -m fixtures.pubrules auth-block --admin-key-file <the CLI entry's public key>
    # merge the printed auth block into the server's config (in place of its auth block) and
    # restart the server the way its suite does (the launcher; on the Mac its scratch start)
    uv run python -m fixtures.pubrules enrol --backend fc
    make test-integration-published

`start` and `people` verify the server (without the link) and the
placement of the service's directory and control directory, resolved on
the host, before anything is written; then `start` refuses a port already
listened on or a live pid file, and `people` writes only into the verified
running service. `stop` stops the service (its pid file's process, only
when it is this service with this control directory); `people` rewrites
`users.json`;
`rules-write` writes `rules.json` (`--rules FILE`: `{"revision": N,
"document": {...}}`) or `rules-member.json` (`--member FILE`, served byte for
byte, for the refusal cases), or removes them (`--clear`, `--clear-member`);
`headers` prints the last pull's three values.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping, Optional, Sequence, Union

import yaml

from . import serverid as SID
from .compute import parse_time

VARIABLES = ("SHED_PUBRULES_CONTROL", "SHED_PUBRULES_ISSUER", "SHED_PUBRULES_SERVER_NAME")
BACKENDS = ("fc", "vz")

# The rules version a production build states (internal/netrules
# StatedVersion, cmd/shed-server's newDirectoryUsers): 1 since plan 047's
# last commit (S12, ruling A1), which flipped it with the enforcement.
STATED_VERSION = 1

SERVICE_EXE = "shed-directory-ref"
CONTROL_NAME = "control"
OUT_NAME, ERR_NAME, PID_NAME = "service.out", "service.err", "service.pid"
USERS_FILE, CODES_FILE = "users.json", "codes"
# One client id per line: servers the operator disabled. A live server holds
# its name, so a server enrolled again under the same name needs its old
# enrolment disabled first (the contract's 409 SERVER_NAME_IN_USE).
DISABLED_FILE = "disabled"
RULES_FILE, MEMBER_FILE = "rules.json", "rules-member.json"
# Its presence makes every lookup of the service fail (503 UNAVAILABLE), as
# in a storage outage: the server's pulls fail until it is removed.
OUTAGE_FILE = "outage"
MAX_REVISION = 2 ** 53 - 1
LOOPBACK = "127.0.0.1"

# A name the codes file can carry ("<server name> <code>", split on
# whitespace) and the enrol command takes.
SERVER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
CLIENT_ID_RE = re.compile(r"srv_[0-9a-f]{32}")
ISSUER_RE = re.compile(r"http://127\.0\.0\.1:([0-9]{1,5})")
# cmd/shed-directory-ref's standard output.
LISTENING_RE = re.compile(r"^listening on (http://127\.0\.0\.1:\d+)\s*$", re.M)
ENROLLED_RE = re.compile(r"^enrolled (\S+) (srv_[0-9a-f]{32})\s*$", re.M)
# Its log (standard error, log.LstdFlags before each line).
PULL_RE = re.compile(r"directory pull by (srv_[0-9a-f]{32}): rules version (\d+), "
                     r"revision accepted (\d+), revision in force (\d+)\s*$", re.M)
# `shed-server directory enroll`'s report ("Enrolled with ... as <client id> ...").
ENROLLED_AS_RE = re.compile(r"\bas (srv_[0-9a-f]{32})\b")

# Directories too shared to hold the service's directory, on either host.
SHARED_ROOTS = frozenset(SID.SHARED_ROOTS) | frozenset({"/Users", "/private/tmp", "/private/var"})


# --- settings ----------------------------------------------------------------


def missing_settings(env: Mapping[str, str] = os.environ) -> list[str]:
    """The suite's own variables that are unset or empty."""
    return [k for k in VARIABLES if not env.get(k, "").strip()]


def _under(path: str, root: str) -> bool:
    p, r = os.path.normpath(path), os.path.normpath(root)
    return p != r and p.startswith(r.rstrip("/") + "/")


@dataclass(frozen=True)
class Settings:
    """The reference service on the server's host, and the server's name
    there."""

    control: str
    issuer: str
    server_name: str

    @property
    def root(self) -> str:
        """The directory holding the control directory and the service's
        output, errors and pid file."""
        return os.path.dirname(self.control)

    @property
    def port(self) -> int:
        m = ISSUER_RE.fullmatch(self.issuer)
        assert m, self.issuer
        return int(m.group(1))

    @property
    def listen(self) -> str:
        return f"{LOOPBACK}:{self.port}"

    def file(self, name: str) -> str:
        """A file of the control directory."""
        return os.path.join(self.control, name)

    @property
    def out(self) -> str:
        return os.path.join(self.root, OUT_NAME)

    @property
    def err(self) -> str:
        return os.path.join(self.root, ERR_NAME)

    @property
    def pidfile(self) -> str:
        return os.path.join(self.root, PID_NAME)


def settings_from_env(env: Mapping[str, str] = os.environ) -> Settings:
    """The suite's settings (ValueError naming what is unset or refused)."""
    missing = missing_settings(env)
    if missing:
        raise ValueError(f"unset: {', '.join(missing)}")
    control = env["SHED_PUBRULES_CONTROL"].strip()
    if not control.startswith("/"):
        raise ValueError(f"SHED_PUBRULES_CONTROL={control!r} is not an absolute path")
    control = os.path.normpath(control)
    if os.path.basename(control) != CONTROL_NAME:
        raise ValueError(f"SHED_PUBRULES_CONTROL={control!r}: name the control directory <dir>/{CONTROL_NAME} "
                         f"(the service's output, errors and pid file go beside it in <dir>)")
    root = os.path.dirname(control)
    if root in SHARED_ROOTS:
        raise ValueError(f"SHED_PUBRULES_CONTROL={control!r}: {root} is a shared directory; give the service a "
                         f"directory of its own")
    issuer = env["SHED_PUBRULES_ISSUER"].strip()
    m = ISSUER_RE.fullmatch(issuer)
    if not m or str(int(m.group(1))) != m.group(1) or not 1024 < int(m.group(1)) < 65536:
        raise ValueError(f"SHED_PUBRULES_ISSUER={issuer!r} is not http://127.0.0.1:<high port> "
                         f"(the reference service listens on loopback only)")
    name = env["SHED_PUBRULES_SERVER_NAME"].strip()
    if not SERVER_NAME_RE.fullmatch(name):
        raise ValueError(f"SHED_PUBRULES_SERVER_NAME={name!r} is not 1 to 63 letters, digits, '.', '_' or '-'")
    return Settings(control=control, issuer=issuer, server_name=name)


Resolver = Callable[[Sequence[str]], list[str]]


def placement_problems(s: Settings, server_dirs: Sequence[str], private_root: Optional[str] = None,
                       resolve: Optional[Resolver] = None) -> list[str]:
    """Where the service's directory and its control directory may not
    lie: in or over any of the server's directories; with private_root (the
    Mac scratch root), outside it. With resolve (`Host.resolver()`, on the
    host where the paths are), every path is compared resolved, so a link
    cannot carry either into the server's directories or out of the scratch
    root. The control directory must resolve to `control` inside the
    service's resolved directory: a link there (to anywhere else) is
    refused, so the path the service is started with and checked by
    (`service_problem`) is the directory placed here."""
    dirs = [os.path.normpath(d) for d in server_dirs if d]
    paths = [s.root, s.control] + ([private_root] if private_root is not None else []) + dirs
    real = resolve(paths) if resolve is not None else [os.path.normpath(x) for x in paths]
    if len(real) != len(paths):
        raise ValueError(f"resolving {paths}: got {real}")
    root, control = real[0], real[1]
    scratch = real[2] if private_root is not None else None
    real = real[3:] if private_root is not None else real[2:]

    def where(what: str, named: str, at: str) -> list[str]:
        shown = named if at == named else f"{named} ({at})"
        out = []
        if scratch is not None and not _under(at, scratch):
            out.append(f"{what} {shown} is not under the scratch root {private_root}")
        for d, r in zip(dirs, real):
            if at == r or _under(at, r) or _under(r, at):
                out.append(f"{what} {shown} overlaps the server's directory {d}" + ("" if r == d else f" ({r})"))
        return out

    out = where("the service's directory", s.root, root)
    want = os.path.join(root, CONTROL_NAME)
    if control != want:
        # Inside the service's directory the control directory is placed
        # with it; anywhere else it is placed on its own, and refused.
        out.append(f"the control directory {s.control} resolves to {control}, not {want}: a link carries it "
                   f"out of the service's directory")
        out += where("the control directory", s.control, control)
    return out


def resolve_command(paths: Sequence[str]) -> str:
    """Print each path resolved on its host, one per line: its longest
    existing directory with every link resolved (`cd -P`, `pwd -P`), the
    part that does not exist yet appended as named. POSIX sh, Linux and
    macOS."""
    for x in paths:
        if not x.startswith("/") or "\n" in x:
            raise ValueError(f"resolve: {x!r} is not an absolute path on one line")
    q = shlex.quote
    return ("set -eu; r() { p=$1; rest=; while [ ! -d \"$p\" ]; do rest=/$(basename -- \"$p\")$rest; "
            "p=$(dirname -- \"$p\"); done; d=$(cd -P -- \"$p\" && pwd -P); d=${d%/}$rest; printf '%s\\n' \"${d:-/}\"; }; "
            + "; ".join(f"r {q(os.path.normpath(x))}" for x in paths))


# --- the host: this machine or the server's over SSH ---------------------------


@dataclass(frozen=True)
class Host:
    """Where the service runs: the server's host over SSH (`ssh_host`), or
    this machine (None). Each command is one shell string; anything secret
    goes on standard input."""

    ssh_host: Optional[str] = None

    def argv(self, command: str) -> list[str]:
        if self.ssh_host:
            return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", self.ssh_host, command]
        return ["bash", "-c", command]

    def run(self, command: str, *, input: Union[bytes, str, None] = None,
            timeout: float = 60) -> subprocess.CompletedProcess:
        """Run command; input (bytes are passed unchanged, a str as UTF-8)
        on its standard input. Its output and errors come back as text, any
        byte that is not UTF-8 replaced: they are for reading, never for
        writing back."""
        data = input.encode() if isinstance(input, str) else input
        r = subprocess.run(self.argv(command), input=data, capture_output=True, timeout=timeout,
                           stdin=None if data is not None else subprocess.DEVNULL)
        return subprocess.CompletedProcess(r.args, r.returncode, r.stdout.decode("utf-8", "replace"),
                                           r.stderr.decode("utf-8", "replace"))

    def resolver(self, sudo: bool = False) -> Resolver:
        """Resolve paths on this host (`resolve_command`). sudo: as root
        (`sudo -n sh -c`), for a server whose directories are root's and
        closed to the SSH user (the Firecracker server's state is 0700)."""
        def resolve(paths: Sequence[str]) -> list[str]:
            command = resolve_command(paths)
            if sudo:
                command = "sudo -n sh -c " + shlex.quote(command)
            r = self.run(command, timeout=30)
            lines = r.stdout.splitlines()
            if r.returncode != 0 or len(lines) != len(paths):
                raise ValueError(f"resolving {list(paths)} on the host: exit {r.returncode}: "
                                 f"{(r.stdout + r.stderr).strip()[-300:]}")
            return lines
        return resolve


def prepare_command(s: Settings) -> str:
    """Make the service's directory and its control directory, 0700."""
    q = shlex.quote
    return f"set -eu; umask 077; mkdir -p -- {q(s.root)} {q(s.control)}; chmod 700 {q(s.root)} {q(s.control)}; echo READY"


def write_command(path: str) -> str:
    """Replace path with standard input, whole: a new temporary file beside
    it (refused if anything is there, so no link is followed), mode 0600,
    renamed over it. Refused (exit 3, ISDIR) when path is a directory or a
    link to one, which `mv` would move the file into. Prints WROTE. Only
    once this write has made the temporary file (empty, exclusively) does a
    trap remove it on any exit that did not rename it (a failed write,
    chmod or mv, a signal): what it holds is never left beside the file,
    and a file already there, which it did not make, is left as it was."""
    d, name = os.path.split(os.path.normpath(path))
    tmp = os.path.join(d, f".{name}.{secrets.token_hex(6)}.tmp")
    q = shlex.quote
    return (f"set -eu; umask 077; t={q(tmp)}; trap 'exit 1' HUP INT TERM; "
            f"(set -C; : > \"$t\"); "
            f"trap 'rm -f -- \"$t\"' EXIT; "
            f"cat > \"$t\"; "
            f"chmod 600 \"$t\"; "
            f"if [ -d {q(path)} ]; then echo ISDIR; exit 3; fi; "
            f"mv -f -- \"$t\" {q(path)}; trap - EXIT; echo WROTE")


def remove_command(path: str) -> str:
    return f"rm -f -- {shlex.quote(path)} && echo REMOVED"


def exists_command(path: str) -> str:
    """PRESENT when the path exists, ABSENT when it does not."""
    q = shlex.quote(path)
    return f"if [ -e {q} ]; then echo PRESENT; else echo ABSENT; fi"


def size_command(path: str) -> str:
    """The file's size in bytes (0 when it is missing)."""
    q = shlex.quote(path)
    return f"if [ -e {q} ]; then wc -c < {q}; else echo 0; fi"


def read_from_command(path: str, offset: int) -> str:
    """The file from byte offset on."""
    if not isinstance(offset, int) or offset < 0:
        raise ValueError(f"offset {offset!r}")
    return f"tail -c +{offset + 1} -- {shlex.quote(path)}"


def start_command(binary: str, s: Settings) -> str:
    """Start the service detached (nohup, every stream redirected, so an SSH
    session returns): its directory and control directory made 0700, its
    output and errors new files, its pid written. Refused (exit 3, RUNNING)
    when the pid file names a live process. Prints STARTED <pid>."""
    if not binary.startswith("/") or os.path.basename(binary) != SERVICE_EXE:
        raise ValueError(f"the service binary {binary!r} is not an absolute path to {SERVICE_EXE}")
    q = shlex.quote
    return (
        f"{prepare_command(s)} >/dev/null; "
        f"p=$(cat -- {q(s.pidfile)} 2>/dev/null | tr -cd 0-9 || true); "
        "if [ -n \"$p\" ] && kill -0 \"$p\" 2>/dev/null; then echo \"RUNNING $p\"; exit 3; fi; "
        f": > {q(s.out)}; : > {q(s.err)}; "
        f"nohup {q(binary)} --control {q(s.control)} --listen {q(s.listen)} "
        f">> {q(s.out)} 2>> {q(s.err)} < /dev/null & "
        f"echo $! > {q(s.pidfile)}; echo \"STARTED $!\""
    )


def running_command(s: Settings) -> str:
    """RUNNING <pid> when the pid file names a live process, NONE when it
    names none (or there is no pid file). Writes nothing."""
    q = shlex.quote
    return (f"p=$(cat -- {q(s.pidfile)} 2>/dev/null | tr -cd 0-9 || true); "
            "if [ -n \"$p\" ] && kill -0 \"$p\" 2>/dev/null; then echo \"RUNNING $p\"; else echo NONE; fi")


def start_problem(listeners: Sequence[Mapping], running: Optional[int], s: Settings) -> Optional[str]:
    """Why the service cannot be started here (None: it can), judged before
    anything is written: nothing may listen on the issuer's port (this
    suite's service already running is refused too: its users.json is not
    replaced under it; `people` rewrites that), and the pid file must name
    no live process."""
    if listeners:
        if service_problem(listeners, s) is None:
            pid = listeners[0].get("pid")
            return (f"the reference service already runs (pid {pid}) on port {s.port}: nothing is written "
                    f"(`people` rewrites its users.json; `stop` it to start it again)")
        pids = sorted(int(p.get("pid", 0)) for p in listeners)
        return f"port {s.port} is already held by {pids}, not a service this suite started: nothing is written"
    if running is not None:
        return (f"the pid file {s.pidfile} names a live process ({running}) though nothing listens on port "
                f"{s.port}: nothing is written (`stop` it first)")
    return None


def stop_command(s: Settings, timeout_s: int = 15) -> str:
    """Stop the service the pid file names, only when that process runs
    `shed-directory-ref --control <this control directory> --listen <this
    address>` (read with ps just before the signal): SIGTERM, then wait.
    Prints STOPPED <pid>, GONE <pid> (nothing runs as that pid: the pid file
    is removed) or NOPID; refuses (exit 4, NOTOURS) any other process."""
    q = shlex.quote
    want = f"{SERVICE_EXE} --control {s.control} --listen {s.listen}"
    return (
        f"set -u; p=$(cat -- {q(s.pidfile)} 2>/dev/null | tr -cd 0-9 || true); "
        "if [ -z \"$p\" ]; then echo NOPID; exit 0; fi; "
        "a=$(ps -ww -o args= -p \"$p\" 2>/dev/null || true); "
        f"case \"$a\" in "
        f"'') rm -f -- {q(s.pidfile)}; echo \"GONE $p\";; "
        f"*{q('/' + want)}|*{q('/' + want)}' '*) "
        "kill -TERM \"$p\"; i=0; "
        f"while kill -0 \"$p\" 2>/dev/null; do i=$((i+1)); if [ $i -gt {timeout_s * 10} ]; then "
        "echo \"STUCK $p\"; exit 5; fi; sleep 0.1; done; "
        f"rm -f -- {q(s.pidfile)}; echo \"STOPPED $p\";; "
        "*) echo \"NOTOURS $p: $a\"; exit 4;; esac"
    )


def enrol_command(exe: str, config: str, name: str, *, sudo: bool, home: Optional[str] = None) -> str:
    """`shed-server --config <config> directory enroll --name <name>` with
    the server's own binary and config, the code on standard input (never
    an argument): as root on the Firecracker host (the server's state is
    root's), with the scratch HOME on the Mac."""
    if not exe.startswith("/") or not config.startswith("/"):
        raise ValueError(f"enrol: {exe!r} and {config!r} must be absolute paths")
    if not SERVER_NAME_RE.fullmatch(name):
        raise ValueError(f"enrol: {name!r} is not a server name")
    q = shlex.quote
    cmd = f"{q(exe)} --config {q(config)} directory enroll --name {q(name)}"
    if sudo:
        return "sudo -n " + cmd
    if home:
        return f"env HOME={q(home)} " + cmd
    return cmd


# --- parsers -----------------------------------------------------------------


def parse_issuer(out: str) -> Optional[str]:
    """The issuer the service printed ("listening on <url>")."""
    m = LISTENING_RE.search(out or "")
    return m.group(1) if m else None


def parse_enrolled(out: str, name: str) -> Optional[str]:
    """The client id of the last enrolment the service printed for name."""
    found = None
    for m in ENROLLED_RE.finditer(out or ""):
        if m.group(1) == name:
            found = m.group(2)
    return found


@dataclass(frozen=True)
class Pull:
    """One pull as the service logged it: its client id and the three
    rules headers' values."""

    client_id: str
    version: int
    accepted: int
    in_force: int

    @property
    def headers(self) -> tuple[int, int, int]:
        return (self.version, self.accepted, self.in_force)


def parse_pulls(log: str, client_id: Optional[str] = None) -> list[Pull]:
    """Every pull in the service's log, in order (of client_id only, when
    given)."""
    out = []
    for m in PULL_RE.finditer(log or ""):
        p = Pull(m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)))
        if client_id is None or p.client_id == client_id:
            out.append(p)
    return out


def headers_problem(pulls: Sequence[Pull], want: tuple[int, int, int]) -> Optional[str]:
    """Why the last pull's headers are not want (version, accepted, in
    force), or None."""
    if not pulls:
        return "the service logged no pull by the server"
    got = pulls[-1].headers
    if got != want:
        return (f"the last pull stated rules version {got[0]}, revision accepted {got[1]}, revision in force "
                f"{got[2]}; expected {want[0]}, {want[1]}, {want[2]}")
    return None


def parse_enrol_client_id(stdout: str) -> Optional[str]:
    m = ENROLLED_AS_RE.search(stdout or "")
    return m.group(1) if m else None


# --- the service's own identity --------------------------------------------------


def go_flags(args: Sequence[str]) -> Optional[dict[str, str]]:
    from .gatecred import go_flags as gf

    return gf(args)


def service_problem(listeners: Sequence[Mapping], s: Settings) -> Optional[str]:
    """Why what listens on the issuer's port is not this suite's reference
    service (None when it is): exactly one process, running
    shed-directory-ref with --control this control directory and --listen
    this address (and --issuer, when given, this issuer). Checked before
    anything is written into the control directory."""
    if len(listeners) != 1:
        pids = sorted(int(p.get("pid", 0)) for p in listeners)
        return (f"{len(listeners)} processes listen on port {s.port} ({pids}), not one reference service: "
                f"start it with `python -m fixtures.pubrules start`")
    p = listeners[0]
    pid, exe = p.get("pid"), str(p.get("exe") or "")
    argv = [str(a) for a in p.get("argv") or []]
    if os.path.basename(exe) != SERVICE_EXE:
        return f"pid {pid} on port {s.port} runs {exe or '(unknown)'}, not {SERVICE_EXE}"
    flags = go_flags(argv[1:])
    if flags is None:
        return f"pid {pid}'s arguments are not flags only: {argv[1:]}"
    control = flags.get("control")
    if control is None or not os.path.isabs(control) or os.path.normpath(control) != s.control:
        return f"pid {pid} serves the control directory {control!r}, not {s.control!r}"
    if flags.get("listen") != s.listen:
        return f"pid {pid} listens on {flags.get('listen')!r}, not {s.listen!r}"
    if flags.get("issuer", s.issuer) != s.issuer:
        return f"pid {pid} serves as {flags.get('issuer')!r}, not {s.issuer!r}"
    return None


# --- the rules input -------------------------------------------------------------


def rules_document(revision: int, rule_sets: Mapping, people: Mapping,
                   servers: Optional[Mapping[str, Mapping]] = None) -> bytes:
    """rules.json: the organization's stored rules, `{"revision": N,
    "document": {"rule_sets", "people", "servers"?}}` (the service holds the
    document to the contract when it reads it; this checks the shape)."""
    if isinstance(revision, bool) or not isinstance(revision, int) or not 1 <= revision <= MAX_REVISION:
        raise ValueError(f"revision {revision!r} is not an integer from 1 to {MAX_REVISION}")
    if not isinstance(rule_sets, Mapping) or not isinstance(people, Mapping):
        raise ValueError("rule_sets and people must both be objects")
    doc: dict = {"rule_sets": dict(rule_sets), "people": dict(people)}
    if servers is not None:
        if not isinstance(servers, Mapping) or not all(
                isinstance(k, str) and k and isinstance(v, Mapping) for k, v in servers.items()):
            raise ValueError("servers must map each server's name to a people object")
        doc["servers"] = {k: dict(v) for k, v in servers.items()}
    return (json.dumps({"revision": revision, "document": doc}, indent=1) + "\n").encode()


def check_rules_file(raw: bytes) -> bytes:
    """A rules.json given whole (`rules-write --rules FILE`), held to
    rules_document's shape; returned unchanged."""
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as e:
        raise ValueError(f"the rules file is not JSON: {e}") from None
    if not isinstance(doc, dict) or set(doc) != {"revision", "document"} or not isinstance(doc["document"], dict):
        raise ValueError('the rules file is not {"revision": N, "document": {...}}')
    d = doc["document"]
    if not {"rule_sets", "people"} <= set(d) <= {"rule_sets", "people", "servers"}:
        raise ValueError("the document holds rule_sets and people, and servers only beside them")
    rules_document(doc["revision"], d["rule_sets"], d["people"], d.get("servers"))
    return raw


def people_document(users: Sequence[Mapping]) -> bytes:
    """users.json: the itest people as the service serves them."""
    return (json.dumps(list(users), indent=1) + "\n").encode()


def itest_people(keys_dir: Optional[Path] = None) -> list[dict]:
    """The itest people from the keys in `SHED_ITEST_USERS_DIR` (or
    keys_dir), less their script and expired keys; the keys must exist."""
    from .identity import ITEST_USERS, KEYS, key_path, directory_users

    missing = [str(key_path(k.user, k.file, keys_dir).with_suffix(".pub")) for k in KEYS
               if k.user in ITEST_USERS and not (k.script or k.expires)
               and not key_path(k.user, k.file, keys_dir).with_suffix(".pub").is_file()]
    if missing:
        raise ValueError(f"the itest keys are missing ({', '.join(missing)}): run `python -m fixtures.identity keys`")
    return directory_users(keys_dir)


def auth_block(issuer: str, admin_key_texts: Sequence[str], keys_dir: Optional[Path] = None, *,
               refresh: str = "1m", trust: str = "5m") -> dict:
    """The server's `auth` block: mtls, the local admin `localadmin` (its
    itest key and each of admin_key_texts: the CLI entry's own, so the run's
    entry is a local admin) and the directory at the issuer over plain HTTP
    on loopback."""
    from .identity import directory_auth, ensure_local_admin_key, public_key_line

    admin = ensure_local_admin_key(keys_dir)
    lines = [public_key_line(admin.with_name(admin.name + ".pub").read_text(encoding="utf-8"), str(admin) + ".pub")]
    lines += [public_key_line(t, f"admin key {n}") for n, t in enumerate(admin_key_texts, 2)]
    return directory_auth(issuer, lines, refresh=refresh, trust=trust)


# --- the service, driven ---------------------------------------------------------


class ServiceError(RuntimeError):
    pass


@dataclass
class Service:
    """The reference service on its host: its control directory and logs."""

    host: Host
    settings: Settings

    def _run(self, command: str, what: str, *, input: Union[bytes, str, None] = None, timeout: float = 60,
             expect: Optional[str] = None) -> subprocess.CompletedProcess:
        r = self.host.run(command, input=input, timeout=timeout)
        if r.returncode != 0 or (expect is not None and expect not in r.stdout.split()):
            raise ServiceError(f"{what}: exit {r.returncode}: {(r.stdout + r.stderr).strip()[-400:]}")
        return r

    def write(self, name: str, data: bytes) -> None:
        """One control file, whole, 0600."""
        if not isinstance(data, bytes):
            raise TypeError(f"{name}: bytes, written unchanged")
        self._run(write_command(self.settings.file(name)), f"writing {name}", input=data, expect="WROTE")

    def remove(self, name: str) -> None:
        self._run(remove_command(self.settings.file(name)), f"removing {name}", expect="REMOVED")

    def read(self, path: str) -> str:
        return self._run(f"cat -- {shlex.quote(path)}", f"reading {path}").stdout

    def exists(self, name: str) -> bool:
        """Whether one control file exists."""
        out = self._run(exists_command(self.settings.file(name)), f"looking for {name}").stdout.split()
        if out == ["PRESENT"]:
            return True
        if out == ["ABSENT"]:
            return False
        raise ServiceError(f"looking for {name}: {' '.join(out)[-200:]!r}")

    def prepare(self) -> None:
        self._run(prepare_command(self.settings), "making the service's directories", expect="READY")

    # -- what it serves --

    def write_people(self, users: Sequence[Mapping]) -> None:
        self.write(USERS_FILE, people_document(users))

    def write_rules(self, data: Optional[bytes]) -> None:
        """rules.json (None: removed: never published)."""
        if data is None:
            self.remove(RULES_FILE)
        else:
            self.write(RULES_FILE, check_rules_file(data))

    def write_member(self, raw: Optional[bytes]) -> None:
        """rules-member.json, served byte for byte to every server (None:
        removed)."""
        if raw is None:
            self.remove(MEMBER_FILE)
        else:
            if not raw:
                raise ValueError("an empty rules member is a failed lookup, not a member")
            self.write(MEMBER_FILE, raw)

    def clear(self) -> None:
        """Nothing published: neither rules file, and no outage (one a
        killed run left would fail every lookup, enrolment's included)."""
        self.write_member(None)
        self.write_rules(None)
        self.set_outage(False)

    def outage(self) -> bool:
        """Whether the service is in an outage (its outage file exists)."""
        return self.exists(OUTAGE_FILE)

    def set_outage(self, on: bool) -> None:
        """Every lookup fails (503) while on: the server's pulls fail, and
        its list's trust time runs out."""
        if on:
            self.write(OUTAGE_FILE, b"")
        else:
            self.remove(OUTAGE_FILE)

    def disable(self, client_id: str) -> None:
        """Add client_id to the disabled servers (the file rewritten whole,
        every id already there kept)."""
        if not CLIENT_ID_RE.fullmatch(client_id or ""):
            raise ValueError(f"disable: {client_id!r} is not a client id")
        have = self.read(self.settings.file(DISABLED_FILE)).split() if self.exists(DISABLED_FILE) else []
        ids = list(dict.fromkeys(have + [client_id]))
        self.write(DISABLED_FILE, "".join(f"{i}\n" for i in ids).encode())

    def write_codes(self, codes: Mapping[str, str]) -> None:
        self.write(CODES_FILE, "".join(f"{n} {c}\n" for n, c in codes.items()).encode())

    # -- its process --

    def start(self, binary: str, timeout: float = 20) -> str:
        """Start it and return the issuer it printed (which must be the
        settings' own)."""
        self._run(start_command(binary, self.settings), "starting the reference service", expect="STARTED")
        deadline = time.monotonic() + timeout
        while True:
            issuer = parse_issuer(self.host.run(f"cat -- {shlex.quote(self.settings.out)}").stdout)
            if issuer is not None:
                break
            if time.monotonic() > deadline:
                err = self.host.run(f"tail -n 20 -- {shlex.quote(self.settings.err)}").stdout
                raise ServiceError(f"the reference service printed no address in {timeout} s: {err.strip()[-600:]}")
            time.sleep(0.25)
        if issuer != self.settings.issuer:
            raise ServiceError(f"the reference service serves as {issuer}, not {self.settings.issuer}")
        return issuer

    def running(self) -> Optional[int]:
        """The live process the pid file names (None: none)."""
        out = self._run(running_command(self.settings), "reading the service's pid file").stdout.split()
        if out == ["NONE"]:
            return None
        if len(out) == 2 and out[0] == "RUNNING" and out[1].isdigit():
            return int(out[1])
        raise ServiceError(f"reading the service's pid file: {' '.join(out)[-200:]!r}")

    def stop(self) -> str:
        r = self.host.run(stop_command(self.settings), timeout=60)
        if r.returncode != 0:
            raise ServiceError(f"stopping the reference service: exit {r.returncode}: {(r.stdout + r.stderr).strip()[-400:]}")
        return r.stdout.strip()

    def listeners(self, mac: bool) -> list[dict]:
        """Every process listening on the issuer's port: pid, the real path
        of its executable, argv."""
        if not mac:
            from .gatecred import fake_listeners_command, parse_fake_listeners

            r = self.host.run(fake_listeners_command(self.settings.port), timeout=30)
            got, why = parse_fake_listeners(r.stdout)
            if got is None:
                raise ServiceError(f"reading the processes on port {self.settings.port}: {why} "
                                   f"(exit {r.returncode}: {r.stderr.strip()[-200:]})")
            return got
        from . import macproc as MP

        out = []
        for pid in sorted(MP.tcp_listeners(self.settings.port)):
            p = MP.read(pid)
            out.append({"pid": pid, "exe": MP.executable(pid), "argv": list(p.argv)})
        return out

    # -- what it saw --

    def client_id(self, name: Optional[str] = None) -> Optional[str]:
        """The client id of the server's last enrolment with this service."""
        return parse_enrolled(self.read(self.settings.out), name or self.settings.server_name)

    def log_size(self) -> int:
        r = self._run(size_command(self.settings.err), "sizing the service's log")
        text = r.stdout.strip()
        if not text.isdigit():
            raise ServiceError(f"sizing the service's log: {text[:80]!r}")
        return int(text)

    def log_since(self, offset: int) -> str:
        return self._run(read_from_command(self.settings.err, offset), "reading the service's log").stdout

    def pulls_since(self, offset: int, client_id: str) -> list[Pull]:
        return parse_pulls(self.log_since(offset), client_id)

    def wait_pull(self, offset: int, client_id: str, timeout: float = 30) -> list[Pull]:
        """The server's pulls after offset, waiting for at least one."""
        deadline = time.monotonic() + timeout
        while True:
            pulls = self.pulls_since(offset, client_id)
            if pulls or time.monotonic() > deadline:
                return pulls
            time.sleep(0.5)


# --- the server under test ---------------------------------------------------------


@dataclass
class Server:
    """The server under test, verified with its link to the service."""

    backend: str
    target: object          # gated.GatedTarget or vzgated.VzTarget
    expect: object          # serverid.Expect or serverid_mac.Expect
    identity: object        # serverid.Identity or serverid_mac.Identity
    host: Host
    entry: str              # the CLI entry (a local admin of the server)
    dirs: list = field(default_factory=list)

    @property
    def mac(self) -> bool:
        return self.backend == "vz"

    def enrol_command(self, name: str) -> str:
        ident = self.identity
        return enrol_command(ident.exe, ident.config, name, sudo=not self.mac, home=ident.home if self.mac else None)

    def cli(self, *args: str, timeout: float = 120) -> subprocess.CompletedProcess:
        return subprocess.run(["shed", "-s", self.entry, *args], capture_output=True, text=True, timeout=timeout,
                              stdin=subprocess.DEVNULL)


def unavailable(backend: str, env: Mapping[str, str] = os.environ, platform: str = sys.platform) -> Optional[str]:
    """Why backend's cases cannot run here (None: they can)."""
    from . import gated as G
    from . import vzgated as VG

    if backend not in BACKENDS:
        raise ValueError(f"backend {backend!r}: fc or vz")
    missing = missing_settings(env)
    if backend == "vz" and platform != "darwin":
        return "the [vz] case runs on the Mac"
    missing += G.missing_settings(env) if backend == "fc" else VG.missing_settings(env)
    if missing:
        return f"set {', '.join(missing)} (fixtures/pubrules.py)"
    return None


def verify_server(backend: str, s: Settings, env: Mapping[str, str] = os.environ, linked: bool = True) -> Server:
    """The server under test, verified as its suite verifies it and linked
    to s.issuer (ValueError naming what does not hold), and the service's
    directories placed apart from it (placement_problems, resolved on its
    host): nothing is written or run on its host before this. linked=False
    (`start`, `people`: the server may not be linked yet) asks for no link."""
    from . import gated as G
    from . import vzgated as VG

    issuer = s.issuer if linked else None
    if backend == "fc":
        t = G.target_from_env(env)
        entry = SID.cli_entry(t.server)
        if entry is None:
            raise ValueError(f"~/.shed/config.yaml has no entry {t.server!r}")
        expect = G.server_expect(t, entry, issuer)
        host = Host(t.host)
        ident = SID.fetch(host.run, t.pid_source, expect)
        dirs = [ident.state_dir, ident.socket_dir, ident.instance_dir]
        problems = placement_problems(s, dirs, resolve=host.resolver(sudo=True))
    elif backend == "vz":
        from . import serverid_mac as SM

        t = VG.target_from_env(env)
        bad = SM.cli_dir_problem(t.private_root)
        if bad:
            raise ValueError(f"not reading the CLI's config or running shed: {bad}")
        entry = SID.cli_entry(t.server) or {}
        expect = VG.server_expect(t, entry, issuer)
        ident = SM.verify(expect)
        host = Host(None)
        dirs = [t.state_dir, t.socket_dir, ident.instance_dir]
        problems = placement_problems(s, dirs, private_root=t.private_root, resolve=host.resolver())
    else:
        raise ValueError(f"backend {backend!r}: fc or vz")
    if problems:
        raise ValueError("; ".join(problems))
    return Server(backend=backend, target=t, expect=expect, identity=ident, host=host, entry=t.server, dirs=dirs)


def verify_service(server: Server, s: Settings) -> Service:
    """The reference service on the server's host, verified by its process
    (ServiceError when it is not this suite's)."""
    svc = Service(server.host, s)
    problem = service_problem(svc.listeners(mac=server.mac), s)
    if problem:
        raise ServiceError(f"the reference service cannot be verified, so nothing is written: {problem}")
    return svc


def enrol(server: Server, svc: Service, replacing: Optional[str] = None) -> str:
    """Enrol the verified server with the verified service under the
    settings' name: a one-time code written to `codes`, the server's own
    enrol command with the code on standard input, the code removed again.
    replacing: the server's current client id, disabled at the service
    first (a live server holds its name: 409 SERVER_NAME_IN_USE).
    Returns the client id, which the service must have printed for this
    name."""
    name = svc.settings.server_name
    if replacing is not None:
        svc.disable(replacing)
    code = secrets.token_urlsafe(24)
    svc.write_codes({name: code})
    try:
        r = server.host.run(server.enrol_command(name), input=code + "\n", timeout=120)
    finally:
        svc.write_codes({})
    out = (r.stdout + r.stderr).replace(code, "[the code]")
    if r.returncode != 0:
        raise ServiceError(f"directory enroll failed (exit {r.returncode}): {out.strip()[-800:]}")
    cid = parse_enrol_client_id(r.stdout)
    if cid is None:
        raise ServiceError(f"directory enroll named no client id: {out.strip()[-400:]}")
    if svc.client_id(name) != cid:
        raise ServiceError(f"the service did not print the enrolment of {name} as {cid}")
    return cid


# --- what the server shows -------------------------------------------------------------


def linked_problems(status: Mapping, s: Settings, client_id: str) -> list[str]:
    """Why `shed --json users status` does not show a server linked to this
    service under client_id, with a trusted list."""
    if status.get("source") != "directory":
        return [f"the server takes its users from {status.get('source')!r}, not the account service"]
    d = status.get("directory")
    if not isinstance(d, Mapping):
        return ["the status has no directory member"]
    out = []
    if str(d.get("url") or "").rstrip("/") != s.issuer:
        out.append(f"the server's account service is {d.get('url')!r}, not {s.issuer}")
    if d.get("client_id") != client_id:
        out.append(f"the server is enrolled as {d.get('client_id')!r}, not {client_id} (the service's enrolment "
                   f"of {s.server_name})")
    if d.get("state") != "trusted":
        out.append(f"the server's list is {d.get('state')!r} ({d.get('reason') or d.get('last_error') or ''}), not trusted")
    return out


def people_problems(status: Mapping, people: Sequence[Mapping]) -> list[str]:
    """Each itest person must be a user of the server from the account
    service, with the admin flag the service gave."""
    users = {u.get("name"): u for u in status.get("users") or [] if isinstance(u, Mapping)}
    out = []
    for p in people:
        u = users.get(p["name"])
        if u is None:
            out.append(f"{p['name']} is not a user of the server")
        elif u.get("source") != "directory" or bool(u.get("admin")) != bool(p.get("admin")):
            out.append(f"{p['name']} is a {u.get('source')!r} user (admin {u.get('admin')}), not the service's "
                       f"(admin {bool(p.get('admin'))})")
    return out


RULES_LINE = "Rules:"
# The status' rules member's statement of the build's own version.
STATED_KEY = "stated_version"
NONE_PUBLISHED = "none published"


def _nonzero(v) -> list[str]:
    """Where a status rules value says something is held: a number above
    0, a true flag, a refusal or a marker."""
    if isinstance(v, bool):
        return ["true"] if v else []
    if isinstance(v, (int, float)):
        return [str(v)] if v else []
    if isinstance(v, str):
        return [v] if v.startswith("rules_refused") or v in ("trust_ended", "marker_unusable") else []
    if isinstance(v, Mapping):
        return [f"{k}: {x}" for k, val in v.items() for x in _nonzero(val)]
    if isinstance(v, (list, tuple)):
        return [x for val in v for x in _nonzero(val)]
    return []


def rules_shown_problems(status: Mapping, text: str) -> list[str]:
    """Why `shed users status` shows rules, where nothing was published
    (empty when it shows none): no rules member in the JSON (before plan
    047 S2) or one holding no revision, refusal or marker; and in the text
    no `Rules:` line, or only one that says nothing is published. The
    version the server states (`stated_version`) is its own, not rules it
    holds, and is left out."""
    out = []
    d = status.get("directory") if isinstance(status.get("directory"), Mapping) else {}
    for where, v in (("status", status.get("rules")), ("directory", d.get("rules"))):
        if v is not None:
            if isinstance(v, Mapping):
                v = {k: x for k, x in v.items() if k != STATED_KEY}
            held = _nonzero(v)
            if held:
                out.append(f"the status' {where} rules show {', '.join(held)}")
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip().startswith(RULES_LINE)]
    if len(lines) > 1:
        out.append(f"`shed users status` prints {len(lines)} Rules lines: {lines}")
    for ln in lines:
        if NONE_PUBLISHED not in ln:
            out.append(f"`shed users status` shows rules: {ln!r}")
    return out


# --- the published-rules cases (test_published_rules.py) ---------------------------------

# The members the server refuses, served byte for byte (rules-member.json):
# an entry with an empty host (rules_refused:entry), and the member of
# nothing published (version 0), which a server that holds rules of version
# 1 refuses as a lower revision.
REFUSED_ENTRY_CODE = "rules_refused:entry"
REFUSED_REVISION_CODE = "rules_refused:revision"
VERSION_ZERO_MEMBER = b'{"version":0}\n'


def refused_member(revision: int) -> bytes:
    """A member of version 1 at revision the server refuses whole: its one
    rule set's entry names no host (rules_refused:entry)."""
    if isinstance(revision, bool) or not isinstance(revision, int) or not 1 <= revision <= MAX_REVISION:
        raise ValueError(f"revision {revision!r} is not an integer from 1 to {MAX_REVISION}")
    return (json.dumps({"version": 1, "revision": revision, "rule_sets": {"refused": {"allow": [{"host": ""}]}},
                        "people": {}}) + "\n").encode()


def member(revision: int, rule_sets: Mapping, people: Mapping) -> bytes:
    """A member of version 1 as a server receives it (rules-member.json,
    served byte for byte): for an older revision than the one accepted."""
    if isinstance(revision, bool) or not isinstance(revision, int) or not 1 <= revision <= MAX_REVISION:
        raise ValueError(f"revision {revision!r} is not an integer from 1 to {MAX_REVISION}")
    if not isinstance(rule_sets, Mapping) or not isinstance(people, Mapping):
        raise ValueError("rule_sets and people must both be objects")
    return (json.dumps({"version": 1, "revision": revision, "rule_sets": dict(rule_sets), "people": dict(people)})
            + "\n").encode()


def allow(*hosts: str, paths: Sequence[str] = ()) -> dict:
    """A rule set allowing each host (with paths: on those paths only, which
    makes the gate terminate TLS to it)."""
    if not hosts or not all(isinstance(h, str) and h for h in hosts):
        raise ValueError(f"allow: hosts {hosts!r}")
    entries = []
    for h in hosts:
        e: dict = {"host": h}
        if paths:
            e["paths"] = list(paths)
        entries.append(e)
    return {"allow": entries}


def rules_status(status: Mapping) -> dict:
    """The rules part of `shed --json users status` (the directory's
    member, else the top-level one; {} when there is none)."""
    d = status.get("directory") if isinstance(status.get("directory"), Mapping) else {}
    for v in (d.get("rules"), status.get("rules")):
        if isinstance(v, Mapping):
            return dict(v)
    return {}


# The rules status's fields (config.DirectoryRulesStatus) and their wire
# types: the first five are always present; marker_reason and refused are
# absent when empty.
RULES_FIELDS = {"state": str, "revision_accepted": int, "revision_in_force": int, "stated_version": int,
                "received": bool}
RULES_OPTIONAL = {"marker_reason": str, "refused": str}


def rules_type_problems(rules: Mapping) -> list[str]:
    """The rules status's fields that are missing or not of their wire type
    (a bool is no integer here)."""
    out = []
    for k, t in list(RULES_FIELDS.items()) + list(RULES_OPTIONAL.items()):
        if k not in rules:
            if k in RULES_FIELDS:
                out.append(f"{k} is missing")
            continue
        v = rules[k]
        ok = isinstance(v, t) and not (t is int and isinstance(v, bool))
        if not ok:
            out.append(f"{k} is {v!r} ({type(v).__name__}), not {t.__name__}")
    return out


def rules_state_problem(rules: Mapping, *, state: Optional[str] = None, accepted: Optional[int] = None,
                        in_force: Optional[int] = None, received: Optional[bool] = None,
                        marker: Optional[str] = "", refused: Optional[str] = "",
                        stated: int = STATED_VERSION) -> Optional[str]:
    """Why the rules status is not what is expected (None when it is): its
    fields of the wrong wire type first, then each keyword, checked when
    given; marker and refused are checked by default to be absent ("" means
    none; None skips the check)."""
    bad = rules_type_problems(rules)
    if bad:
        return f"the server's rules status is malformed: {'; '.join(bad)}"
    got = {
        "state": rules["state"], "accepted": rules["revision_accepted"], "in_force": rules["revision_in_force"],
        "received": rules["received"], "marker": rules.get("marker_reason", ""), "refused": rules.get("refused", ""),
        "stated": rules["stated_version"],
    }
    want = {"state": state, "accepted": accepted, "in_force": in_force, "received": received, "marker": marker,
            "refused": refused, "stated": stated}
    bad = [f"{k} {got[k]!r}, not {v!r}" for k, v in want.items() if v is not None and got[k] != v]
    return f"the server's rules: {'; '.join(bad)}" if bad else None


def in_force_of(rules: Mapping) -> int:
    """The rules status's revision in force, which must be an integer."""
    v = rules.get("revision_in_force")
    if isinstance(v, bool) or not isinstance(v, int):
        raise ValueError(f"revision_in_force is {v!r}, not an integer")
    return v


def api_refusal_problem(status: int, body: object, want_status: int, want_code: str) -> Optional[str]:
    """Why an API answer is not the refusal want_status want_code (None
    when it is)."""
    code = ""
    if isinstance(body, Mapping) and isinstance(body.get("error"), Mapping):
        code = str(body["error"].get("code") or "")
    if status != want_status or code != want_code:
        return f"HTTP {status} {code or '(no code)'}, not {want_status} {want_code}"
    return None


# The answer of a request whose certificate is refused before admission
# (ruling B10): the handshake refuses it (no HTTP answer: 0) or the API
# answers 401.
REFUSED_BEFORE_ADMISSION = (0, 401)

# The TLS alerts (OpenSSL's reason names) that are the server refusing the
# client's certificate. With TLS 1.3 the alert arrives on the client's
# first read or write after its side of the handshake. Anything else (a
# connection refused or reset, a close with no alert, a client that could
# not be built) proves nothing about admission.
CERT_REFUSAL_ALERTS = frozenset({
    "SSLV3_ALERT_BAD_CERTIFICATE", "SSLV3_ALERT_CERTIFICATE_UNKNOWN", "SSLV3_ALERT_CERTIFICATE_REVOKED",
    "SSLV3_ALERT_CERTIFICATE_EXPIRED", "SSLV3_ALERT_HANDSHAKE_FAILURE", "TLSV1_ALERT_UNKNOWN_CA",
    "TLSV1_ALERT_ACCESS_DENIED", "TLSV13_ALERT_CERTIFICATE_REQUIRED",
})


def cert_refusal(exc: BaseException) -> bool:
    """Whether exc is the server's TLS alert refusing the certificate."""
    import ssl

    return (isinstance(exc, ssl.SSLError) and not isinstance(exc, (ssl.SSLEOFError, ssl.SSLZeroReturnError))
            and str(getattr(exc, "reason", "") or "") in CERT_REFUSAL_ALERTS)


def refused_before_admission_problem(status: int) -> Optional[str]:
    if status not in REFUSED_BEFORE_ADMISSION:
        return f"HTTP {status}: the certificate was not refused before admission (want 401 or a refused handshake)"
    return None


def state_file_path(state_dir: str, private_root: str, *parts: str) -> str:
    """A file of the server's state (`<state_dir>/<parts>`), refused unless
    it lies under the private root."""
    if not state_dir.startswith("/") or not private_root.startswith("/"):
        raise ValueError(f"{'/'.join(parts)}: {state_dir!r} and {private_root!r} must be absolute paths")
    path = os.path.join(os.path.normpath(state_dir), *parts)
    if not _under(path, private_root) or os.path.normpath(private_root) in SHARED_ROOTS:
        raise ValueError(f"{'/'.join(parts)}: {path} is not under the private root {private_root}")
    return path


def enrolment_path(state_dir: str, private_root: str) -> str:
    """The server's enrolment with its account service
    (`<state_dir>/directory/enrolment.json`), refused unless it lies under
    the private root: the only file of the server's state a relink
    removes, with the server stopped."""
    return state_file_path(state_dir, private_root, "directory", "enrolment.json")


# The users-upgrade marker (internal/backend/upgrade.go UsersUpgradeFile).
# A start with no user list removes it, and the next start with one user
# takes the one-time step again and gives that user every shed with no
# user: V6 keeps it byte for byte across its start without a user list.
UPGRADE_MARKER = "users-upgrade.json"


def upgrade_marker_path(state_dir: str, private_root: str) -> str:
    return state_file_path(state_dir, private_root, UPGRADE_MARKER)


def done_marker_problem(text: str) -> Optional[str]:
    """Why text is not a done users-upgrade marker (None when it is): a
    marker that is missing, pending or unreadable is not kept across a
    start without a user list (V6 refuses to run)."""
    if not text.strip():
        return "there is no users-upgrade marker (the next start with one user would give it every shed with no user)"
    try:
        doc = json.loads(text)
    except ValueError as e:
        return f"the users-upgrade marker is not JSON: {e}"
    if not isinstance(doc, dict):
        return "the users-upgrade marker is not an object"
    if doc.get("pending") is not None:
        return f"the users-upgrade step is pending for {doc['pending']!r}: not restarting without a user list"
    if not isinstance(doc.get("completed_at"), str) or not doc["completed_at"]:
        return "the users-upgrade marker records no completed step"
    return None


def without_directory(config_text: str, admin: str = "localadmin") -> str:
    """The server's config with no account service and no user list (V6's
    sheds with no user): auth.directory and auth.users go, and the local
    admin's keys go to auth.ssh.authorized_keys, so the CLI entry is the
    implicit user. Refused when the config has no account service, or the
    admin no key."""
    doc = yaml.safe_load(config_text) or {}
    auth = doc.get("auth") if isinstance(doc, dict) else None
    if not isinstance(auth, dict) or not isinstance(auth.get("directory"), dict):
        raise ValueError("the config has no auth.directory")
    users = auth.get("users") if isinstance(auth.get("users"), dict) else {}
    entry = users.get(admin)
    keys = [str(k.get("key")) for k in (entry or {}).get("keys") or [] if isinstance(k, Mapping) and k.get("key")]
    if not keys:
        raise ValueError(f"the user list has no {admin!r} with a key: the CLI entry would stop working")
    ssh = dict(auth.get("ssh") or {})
    ssh["authorized_keys"] = list(dict.fromkeys(list(ssh.get("authorized_keys") or []) + keys))
    auth["ssh"] = ssh
    auth.pop("directory", None)
    auth.pop("users", None)
    return yaml.safe_dump(doc, sort_keys=False)


def with_gate_audit(config_text: str) -> str:
    """The server's config with the operator's audit on
    (network.gate.audit: true, V9). Refused when it is on already (the case
    would prove nothing about turning it on)."""
    doc = yaml.safe_load(config_text) or {}
    if not isinstance(doc, dict):
        raise ValueError("the config is not a mapping")
    net = doc.setdefault("network", {}) or {}
    if not isinstance(net, dict):
        raise ValueError("network is not a mapping")
    doc["network"] = net
    g = net.setdefault("gate", {}) or {}
    if not isinstance(g, dict):
        raise ValueError("network.gate is not a mapping")
    net["gate"] = g
    if g.get("audit") is True:
        raise ValueError("network.gate.audit is on already")
    g["audit"] = True
    return yaml.safe_dump(doc, sort_keys=False)


GATE_SIGNALS = ("SIGSTOP", "SIGCONT")


def gate_signal_command(rec: Mapping, gateway: str, sig: str) -> str:
    """The host command freezing (SIGSTOP) or thawing (SIGCONT) the gate in
    rec (its record, `gated.gate_record_problem` checked first) only while
    the process at its pid is the one started at its start time, running
    its binary with --server and --listen of this server: the pinned signal
    of `gated.kill_gate_command`, for V11. Any other signal is refused."""
    if sig not in GATE_SIGNALS:
        raise ValueError(f"the gate is only frozen or thawed here, not sent {sig}")
    return SID.signal_command(int(rec["pid"]), int(rec["start"]), sig, str(rec["binary"]),
                              ["--server", str(rec["server"]), "--listen", gateway])


def mac_ancestry(pid: int, ppids: Mapping[int, int], exe_of: Callable[[int], str]) -> list:
    """pid and its ancestors on the Mac, as `serverid.parse_ancestors`
    gives them on Linux (pid first, up to pid 1), so
    `serverid.monitor_problems` refuses a helper with a sudo monitor among
    its ancestors before V11 freezes it. A loop or a missing parent ends
    the listing."""
    out, seen, p = [], set(), pid
    while p > 0 and p not in seen and len(out) < 64:
        seen.add(p)
        pp = int(ppids.get(p, 0))
        out.append(SID.Ancestor(p, pp, "-", 0, exe_of(p) or "-"))
        if pp <= 1:
            break
        p = pp
    return out


def trust_left(directory: Mapping, elapsed: float) -> float:
    """Seconds of the list's trust left, from the server's own status (its
    trust length: trusted_until less last_good_pull, both its clock, so no
    clock skew enters) and the seconds elapsed on the runner's clock since
    just before the pull that began it (an overestimate: the answer arrived
    after). Raises ValueError when the status does not carry both."""
    until, good = directory.get("trusted_until"), directory.get("last_good_pull")
    if not isinstance(until, str) or not isinstance(good, str):
        raise ValueError(f"the status has no trust window (trusted_until {until!r}, last_good_pull {good!r})")
    return (parse_time(until) - parse_time(good)).total_seconds() - elapsed


def trust_budget_problem(directory: Mapping, elapsed: float, need: float) -> Optional[str]:
    """Why the list's trust would end within the next need seconds (None
    when more is left): a phase that outlasts the trust would see the
    server refuse for the trust's end, not for what the case set up."""
    try:
        left = trust_left(directory, elapsed)
    except ValueError as e:
        return str(e)
    if left < need:
        return (f"{left:.0f} s of the list's trust left, the phase needs {need:.0f} s as measured on this run; "
                f"give the server a longer trust (python -m fixtures.pubrules auth-block --trust)")
    return None


def bracket(done_before: bool, done_after: bool) -> Optional[str]:
    """The phase of a status read taken between two looks at an event (the
    failed push handled): "held" when it had not happened by the look after
    the read (the whole read came before it), "handled" when it had by the
    look before, None when the read spans it (inconclusive: dropped)."""
    if not done_after:
        return "held"
    if done_before:
        return "handled"
    return None


def in_force_held_problem(samples: Sequence[tuple[str, int]], before: int, after: int) -> Optional[str]:
    """V11: the in-force revision, sampled while a push could not be
    acknowledged, is `before` at every sample taken before the failure was
    handled ("held") and moves to `after` only from one taken after it
    ("handled"); never anything else. Both phases must be sampled. samples
    are (phase, revision) in order. None when it holds."""
    phases = [ph for ph, _ in samples]
    if "held" not in phases:
        return "no sample was taken while the push was held"
    if "handled" not in phases:
        return "the failure was never seen handled"
    seen_handled = False
    for ph, rev in samples:
        if ph not in ("held", "handled"):
            return f"a sample of phase {ph!r}"
        if ph == "held" and seen_handled:
            return "a held sample after a handled one"
        seen_handled = seen_handled or ph == "handled"
        if ph == "held" and rev != before:
            return f"the in-force revision was {rev} before the failed push was handled (want {before})"
        if rev not in (before, after):
            return f"the in-force revision was {rev}, neither {before} nor {after}"
    if samples[-1][1] != after:
        return f"the in-force revision ended at {samples[-1][1]}, not {after}"
    return None


# The gate supervisor's lines (internal/gate/supervisor): a gate that leaves
# a push unacknowledged past its timeout is failed (the gated sheds are
# closed), stopped, and replaced by a new gate, which takes the state. Once
# the frozen gate is verifiably stopped (its line logged), the gated sheds
# have no network, and the supervisor reports the current generation then
# (stopLocked, reportDownLocked), before any new gate exists: from that
# line the revision in force may move.
GATE_CLOSED_RE = re.compile(r"ERROR: gate: .*; gated sheds are closed until the gate holds the server's state again")
GATE_STOPPED_RE = re.compile(r"Gate: stopped \(pid (\d+)\)")
GATE_STARTED_RE = re.compile(r"Gate: started \(pid (\d+),")
GATE_RUNNING_AGAIN_RE = re.compile(r"Gate: running again \(pid (\d+)\)")


@dataclass(frozen=True)
class Replacement:
    """Where in the server's log (offsets into the text read) the gate
    frozen as `old` was failed and replaced: -1 for a line not there."""

    closed: int = -1
    stopped: int = -1
    started: int = -1
    new_pid: int = 0
    running_again: int = -1

    @property
    def replaced(self) -> bool:
        """A new gate was started."""
        return self.started >= 0

    @property
    def old_stopped(self) -> bool:
        """The frozen gate was stopped: from here the in-force revision may
        move (its gated sheds have no network; the supervisor reports the
        generation at the stop)."""
        return self.stopped >= 0


def gate_replacement(log: str, old_pid: int) -> Replacement:
    """The replacement of the gate old_pid in the server's log text."""
    closed = GATE_CLOSED_RE.search(log or "")
    stopped = next((m for m in GATE_STOPPED_RE.finditer(log or "") if int(m.group(1)) == old_pid), None)
    started = next((m for m in GATE_STARTED_RE.finditer(log or "") if int(m.group(1)) != old_pid), None)
    again = None
    if started is not None:
        again = next((m for m in GATE_RUNNING_AGAIN_RE.finditer(log or "", started.start())
                      if int(m.group(1)) == int(started.group(1))), None)
    return Replacement(closed=closed.start() if closed else -1, stopped=stopped.start() if stopped else -1,
                       started=started.start() if started else -1,
                       new_pid=int(started.group(1)) if started else 0,
                       running_again=again.start() if again else -1)


def stop_phase(log_before: str, log_after: str, old_pid: int) -> tuple[Optional[str], Replacement]:
    """V11 [fc]: the phase of an in-force read taken between two reads of
    the server's log, against the frozen gate's stop line (the boundary:
    from it the supervisor may report the revision in force, before any new
    gate starts), and the replacement as the later log shows it. "held":
    the read ended before the stop; "handled": it began after; None: it
    spans the stop (dropped)."""
    after = gate_replacement(log_after, old_pid)
    return bracket(gate_replacement(log_before, old_pid).old_stopped, after.old_stopped), after


def replacement_problem(r: Replacement) -> Optional[str]:
    """Why the log does not show the frozen gate failed and replaced in
    order: the gated sheds closed, then the old gate stopped, then a new gate
    started and holding the state (None when it does)."""
    if r.closed < 0:
        return "the server never logged the gated sheds closed for the unacknowledged push"
    if r.stopped < 0:
        return "the server never logged the frozen gate stopped"
    if r.started < 0:
        return "the server never started a new gate"
    if r.running_again < 0:
        return f"the new gate (pid {r.new_pid}) was never logged holding the state"
    if not r.closed < r.started:
        return "a new gate was started before the gated sheds were closed"
    if not r.closed < r.stopped:
        return "the frozen gate was stopped before the gated sheds were closed"
    if not r.stopped < r.started:
        return "a new gate was started before the frozen gate was stopped"
    return None


def revoke_deadline_problem(revoked: float, lo: float, hi: float, within: float) -> Optional[str]:
    """V2: the gate's revoked close at `revoked`, against the new revision's
    move to in force, bounded by observations: after lo and by hi. Within
    `within` of the earliest it could have moved passes; later than
    `within` after the latest fails; between is inconclusive (fails too,
    saying so)."""
    if hi < lo:
        return f"the in-force bounds are reversed ({lo:.3f} > {hi:.3f})"
    if revoked <= lo + within:
        return None
    if revoked > hi + within:
        return f"revoked at {revoked:.3f}, more than {within} s after the revision was in force (by {hi:.3f})"
    return (f"inconclusive: revoked at {revoked:.3f}; the revision moved to in force between {lo:.3f} and {hi:.3f}, "
            f"so it may be more than {within} s after (bound it closer)")


def download_exit_problem(end_text: str, offset: float, unc: float, after: float, lo: float, hi: float,
                          within: float) -> Optional[str]:
    """V2: the original download's end, as its wrapper wrote it ("<exit>
    <shed clock seconds>"), turned to the host's clock (offset: the shed's
    clock minus the host's, unc its uncertainty): it ended with an error
    (its connection closed, not the transfer done), after `after` (the
    host's removal) and within `within` of the revision's move to in force
    (bounded by lo and hi, as revoke_deadline_problem judges a point).

    The end is an interval, t - unc to t + unc, judged whole: it passes
    only when its latest possible moment passes (after the removal, and
    within the window of the earliest move to in force); it fails only
    when its earliest possible moment fails (before the removal, or past
    the window of the latest move); an interval across either boundary is
    inconclusive, and fails saying so."""
    f = (end_text or "").split()
    if len(f) != 2:
        return f"the original download has not ended (its end file holds {end_text!r})"
    try:
        code, t = int(f[0]), float(f[1]) - offset
    except ValueError:
        return f"the original download's end file is malformed: {end_text!r}"
    if code == 0:
        return "the original download finished its transfer: its connection was not closed"
    if not unc >= 0:
        return f"the shed clock's uncertainty {unc!r} is not a duration"
    if hi < lo:
        return f"the in-force bounds are reversed ({lo:.3f} > {hi:.3f})"
    early, late = t - unc, t + unc
    span = f"between {early:.3f} and {late:.3f}"
    if late <= after:
        return f"the original download ended at {t:.3f}, before the host was removed ({after:.3f})"
    if early <= after:
        return (f"inconclusive: the original download ended {span}, across the host's removal at {after:.3f} "
                f"(bound the shed's clock closer)")
    if late <= lo + within:
        return None
    if early > hi + within:
        return (f"the original download's end: ended {span}, more than {within} s after the revision was in force "
                f"(by {hi:.3f})")
    return (f"the original download's end: inconclusive: it ended {span}; the revision moved to in force between "
            f"{lo:.3f} and {hi:.3f}, so it may be more than {within} s after (bound it closer)")


def established_in(flows: Sequence, ports: tuple[int, int]) -> list:
    """V2 [vz]: the flows (gated.parse_flows of the shed's own `ss -tanH`)
    whose local port is in ports and that are still established: the
    download's connection before the helper resets it."""
    lo, hi = ports
    return [f for f in flows if lo <= f.local_port <= hi and f.state == "ESTAB"]


def proc_state(stat: str) -> Optional[str]:
    """A process's state letter from its /proc/<pid>/stat (None when the
    text is not one)."""
    try:
        return stat[stat.rindex(")") + 2:].split()[0]
    except (ValueError, IndexError):
        return None


def ps_stopped(stat: str) -> bool:
    """Whether `ps -o stat=` shows a stopped process (T)."""
    return (stat or "").strip().startswith("T")


def unattributed_rows(rows: Sequence[tuple[float, float, object]], lines: Sequence[Mapping], host: str,
                      protocol: str, reason: str, unc: float) -> list:
    """The rows (start, finish on the host's clock, row) for which the gate
    logged no deny of host for protocol and reason between start and
    finish (widened by unc): a refusal the gate did not make proves
    nothing about its policy."""
    from .gated import line_time

    times = sorted(t for t in (line_time(l) for l in lines
                               if l.get("host") == host and l.get("verdict") == "deny"
                               and l.get("protocol") == protocol and l.get("reason") == reason)
                   if t is not None)
    out = []
    for s0, s1, row in rows:
        if not any(s0 - unc <= t <= s1 + unc for t in times):
            out.append(row)
    return out


# The host command listing the Firecracker VMMs of a shed: the processes
# running firecracker with `--api-sock <dir>/<name>.sock` (vmprocs.go), by
# their argv read from /proc; the name is an argument, so the command never
# matches itself.
VMM_SOURCE = r'''
import os, sys
name = sys.argv[1]
for d in os.listdir("/proc"):
    if not d.isdigit():
        continue
    try:
        with open("/proc/%s/cmdline" % d, "rb") as f:
            argv = [x.decode("utf-8", "replace") for x in f.read().split(b"\0")[:-1]]
    except OSError:
        continue
    if not argv or os.path.basename(argv[0]) != "firecracker":
        continue
    for i in range(len(argv) - 1):
        if argv[i] == "--api-sock" and os.path.basename(argv[i + 1]) == name + ".sock":
            print("VMM %s" % d)
'''


# The server's request log (chi's middleware.Logger, internal/api/server.go),
# one line per request, written once its handler has returned:
# `"POST https://host:port/api/sheds/x/start HTTP/1.1" from addr - 200 512B in 3.2s`.
ACCESS_RE = re.compile(r'"(?P<method>[A-Z]+) (?P<url>\S+) HTTP/[0-9.]+" from \S+ - (?P<status>\d{3}) ')


@dataclass(frozen=True)
class Access:
    at: int         # offset of the line in the text read
    method: str
    path: str
    status: int


def access_lines(log: str) -> list[Access]:
    """The request lines of the server's log text, in order."""
    from urllib.parse import urlsplit

    out = []
    for m in ACCESS_RE.finditer(log or ""):
        out.append(Access(m.start(), m.group("method"), urlsplit(m.group("url")).path, int(m.group("status"))))
    return out


# The line the server writes inside StartShed, before it returns, once the
# shed runs. Neither backend writes one yet (S12 review: the request log is
# written only after the handler returns, so it cannot bound StartShed's
# return); this is the line proposed for internal/backend/orchestrator
# StartShed, which both backends' starts go through, just before it
# returns: `log.Printf("start: shed %s is running", req.Name)`. Until a
# build writes it, V10 fails as inconclusive.
IN_START_RE = re.compile(r"start: shed (?P<name>\S+) is running\s*$", re.M)


def start_overlap_problem(log: str, name: str) -> Optional[str]:
    """V10: whether the publication overlapped the server's own start of
    name. log is the server's log from just before the revision was
    published. It must hold the start's in-start line (IN_START_RE,
    written inside StartShed before it returns), so the start was still
    under way on the server after the publication began, and before that
    line the request line of a refresh that answered 200 (written once
    that refresh's pull had accepted the revision and its handler had
    returned), so the server held the new revision before the start
    returned. The lines are compared by their order in one file (the
    server's standard output and error, which both suites' launchers send
    to it on one descriptor), not by clocks. Anything else shows no race
    and is inconclusive (None: overlap shown)."""
    text = log or ""
    started = next((m for m in IN_START_RE.finditer(text) if m.group("name") == name), None)
    if started is None:
        return (f"inconclusive: the server wrote no in-start line for {name} after the publication "
                f"('start: shed {name} is running'): its start ended on the server before the revision was "
                f"published, or this build writes no such line (no race was shown)")
    if not any(a.method == "POST" and a.path == "/api/users/refresh" and a.status == 200 and a.at < started.start()
               for a in access_lines(text)):
        return (f"inconclusive: {name}'s start was done on the server before a refresh had accepted the revision "
                f"(no race was shown on the server)")
    return None


def vmm_command(name: str) -> str:
    import base64

    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", name or ""):
        raise ValueError(f"shed name {name!r}")
    code = "import base64;exec(base64.b64decode(%r))" % base64.b64encode(VMM_SOURCE.encode()).decode()
    return "sudo -n " + " ".join(shlex.quote(p) for p in ["python3", "-c", code, name])


def parse_vmms(out: str) -> list[int]:
    return [int(l.split()[1]) for l in (out or "").splitlines() if re.fullmatch(r"VMM \d+", l.strip())]


# The controls of plan 047 §5.3: fixture level, separate, and every case
# counts only when they passed. K1 runs before every V-case; K2 after V12
# (which needs a server that has received nothing), so V12 counts only once
# K2 has passed too.
CONTROLS = ("K1", "K2")
PASSED = "passed"


def controls_needed(order: Sequence[str], case: str) -> tuple[str, ...]:
    """The controls that run before case in order (the module's case
    names): those a case needs passed before it runs."""
    pos = {c: i for i, c in enumerate(order)}
    if case not in pos:
        raise ValueError(f"{case} is not in the module's order")
    marks = {"K1": "test_k1_", "K2": "test_k2_"}
    out = []
    for k in CONTROLS:
        at = next((i for c, i in pos.items() if c.startswith(marks[k])), None)
        if at is None:
            raise ValueError(f"the module has no control {k}")
        if at < pos[case]:
            out.append(k)
    return tuple(out)


def control_problem(results: Mapping[str, str], needed: Sequence[str]) -> Optional[str]:
    """Why a case does not count (None when every control it needs passed):
    a control that failed, or did not run."""
    bad = [f"{k} {results.get(k) or 'did not run'}" for k in needed if results.get(k) != PASSED]
    return "control failed: " + "; ".join(bad) + " (this case does not count)" if bad else None


# --- command line ----------------------------------------------------------------------


def _backend_host(backend: str, env: Mapping[str, str]) -> Host:
    if backend == "fc":
        h = env.get("SHED_GATED_HOST", "").strip()
        if not h:
            raise ValueError("--backend fc runs on SHED_GATED_HOST: set it")
        return Host(h)
    if sys.platform != "darwin":
        raise ValueError("--backend vz runs on the Mac")
    return Host(None)


def main(argv: Optional[Sequence[str]] = None, env: Mapping[str, str] = os.environ) -> int:
    p = argparse.ArgumentParser(prog="python -m fixtures.pubrules", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    def backend(sp):
        sp.add_argument("--backend", choices=BACKENDS, required=True)
        return sp

    st = backend(sub.add_parser("start", help="write the itest people and start the reference service"))
    st.add_argument("--binary", required=True, help=f"the {SERVICE_EXE} binary on the service's host (absolute)")
    backend(sub.add_parser("stop", help="stop the reference service (only this one)"))
    backend(sub.add_parser("people", help="write users.json: the itest people"))
    ab = sub.add_parser("auth-block", help="print the server's auth block for the service")
    ab.add_argument("--admin-key-file", dest="admin_key_files", type=Path, action="append", default=[],
                    help="a public key the local admin also holds (the CLI entry's)")
    ab.add_argument("--refresh", default="1m")
    ab.add_argument("--trust", default="5m", help="the list's trust: V12 and V13 refuse pulls around a restart within it")
    backend(sub.add_parser("enrol", help="verify the server and the service, then enrol the server"))
    rw = backend(sub.add_parser("rules-write", help="write or remove rules.json / rules-member.json"))
    g = rw.add_mutually_exclusive_group(required=True)
    g.add_argument("--rules", type=Path, help='a rules.json: {"revision": N, "document": {...}}')
    g.add_argument("--member", type=Path, help="a raw rules member, served byte for byte")
    g.add_argument("--clear", action="store_true", help="remove both: nothing published")
    g.add_argument("--clear-member", action="store_true", help="remove rules-member.json only")
    backend(sub.add_parser("headers", help="print the last pull's three rules headers, as the service logged them"))
    a = p.parse_args(argv)
    try:
        s = settings_from_env(env)
        if a.cmd == "auth-block":
            texts = [f.expanduser().read_text(encoding="utf-8") for f in a.admin_key_files]
            auth = auth_block(s.issuer, texts, refresh=a.refresh, trust=a.trust)
            sys.stdout.write(f"# The server's auth block for the reference service at {s.issuer}: merge it into the\n"
                             f"# server's config in place of its auth block (its local admin is 'localadmin').\n")
            yaml.safe_dump({"auth": auth}, sys.stdout, sort_keys=False)
            return 0
        if a.cmd == "stop":
            print(Service(_backend_host(a.backend, env), s).stop())
            return 0
        if a.cmd in ("start", "people"):
            # Placement and the service on the port are checked before
            # anything is written, the directories included.
            server = verify_server(a.backend, s, env, linked=False)
            if a.cmd == "people":
                svc = verify_service(server, s)
                svc.write_people(itest_people())
                print(f"wrote {s.file(USERS_FILE)}")
                return 0
            svc = Service(server.host, s)
            problem = start_problem(svc.listeners(mac=server.mac), svc.running(), s)
            if problem:
                raise ServiceError(problem)
            people = itest_people()
            svc.prepare()
            svc.write_people(people)
            print(f"listening on {svc.start(a.binary)}")
            return 0
        server = verify_server(a.backend, s, env)
        svc = verify_service(server, s)
        if a.cmd == "enrol":
            cid = enrol(server, svc)
            r = server.cli("users", "refresh")
            print(f"enrolled {s.server_name} as {cid}; `shed -s {server.entry} users refresh` exit {r.returncode}")
            return 0 if r.returncode == 0 else 1
        if a.cmd == "rules-write":
            if a.clear:
                svc.clear()
            elif a.clear_member:
                svc.write_member(None)
            elif a.rules is not None:
                svc.write_rules(a.rules.read_bytes())
            else:
                svc.write_member(a.member.read_bytes())
            print("written")
            return 0
        if a.cmd == "headers":
            cid = svc.client_id()
            if cid is None:
                print(f"the service has not enrolled {s.server_name}", file=sys.stderr)
                return 1
            pulls = svc.pulls_since(0, cid)
            if not pulls:
                print(f"no pull by {cid} yet", file=sys.stderr)
                return 1
            v, acc, inf = pulls[-1].headers
            print(f"X-Shed-Rules-Version: {v}\nX-Shed-Rules-Revision-Accepted: {acc}\nX-Shed-Rules-Revision-In-Force: {inf}")
            return 0
    except (OSError, ValueError, ServiceError, subprocess.TimeoutExpired) as e:
        print(f"fixtures.pubrules: {e}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
