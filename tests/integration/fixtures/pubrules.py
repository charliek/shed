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

`stop` stops the service (its pid file's process, only when it is this
service with this control directory); `people` rewrites `users.json`;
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

VARIABLES = ("SHED_PUBRULES_CONTROL", "SHED_PUBRULES_ISSUER", "SHED_PUBRULES_SERVER_NAME")
BACKENDS = ("fc", "vz")

# The rules version a production build states (internal/netrules
# StatedVersion): 0 until plan 047's last commit (S12, ruling A1), which
# flips it with the enforcement and changes this with it.
STATED_VERSION = 0

SERVICE_EXE = "shed-directory-ref"
CONTROL_NAME = "control"
OUT_NAME, ERR_NAME, PID_NAME = "service.out", "service.err", "service.pid"
USERS_FILE, CODES_FILE = "users.json", "codes"
RULES_FILE, MEMBER_FILE = "rules.json", "rules-member.json"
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
    """Where the service's directory may not lie: in or over any of the
    server's directories; with private_root (the Mac scratch root), outside
    it. With resolve (`Host.resolver()`, on the host where the paths are),
    every path is compared resolved, so a link cannot carry the service's
    directory into the server's or out of the scratch root."""
    dirs = [os.path.normpath(d) for d in server_dirs if d]
    paths = [s.root] + ([private_root] if private_root is not None else []) + dirs
    real = resolve(paths) if resolve is not None else [os.path.normpath(x) for x in paths]
    if len(real) != len(paths):
        raise ValueError(f"resolving {paths}: got {real}")
    root = real[0]
    named = s.root if root == s.root else f"{s.root} ({root})"
    out = []
    if private_root is not None:
        scratch = real[1]
        if not _under(root, scratch):
            out.append(f"the service's directory {named} is not under the scratch root {private_root}")
        real = real[2:]
    else:
        real = real[1:]
    for d, r in zip(dirs, real):
        if root == r or _under(root, r) or _under(r, root):
            out.append(f"the service's directory {named} overlaps the server's directory {d}"
                       + ("" if r == d else f" ({r})"))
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

    def resolver(self) -> Resolver:
        """Resolve paths on this host (`resolve_command`)."""
        def resolve(paths: Sequence[str]) -> list[str]:
            r = self.run(resolve_command(paths), timeout=30)
            lines = r.stdout.splitlines()
            if r.returncode != 0 or len(lines) != len(paths):
                raise ValueError(f"resolving {list(paths)} on the host: exit {r.returncode}: "
                                 f"{(r.stdout + r.stderr).strip()[-300:]}")
            return lines
        return resolve


def prepare_command(s: Settings) -> str:
    """Make the service's directory and its control directory, 0700."""
    q = shlex.quote
    return f"set -eu; umask 077; mkdir -p -- {q(s.root)} {q(s.control)}; chmod 700 -- {q(s.root)} {q(s.control)}; echo READY"


def write_command(path: str) -> str:
    """Replace path with standard input, whole: a new temporary file beside
    it (refused if anything is there, so no link is followed), mode 0600,
    renamed over it. Refused (exit 3, ISDIR) when path is a directory or a
    link to one, which `mv` would move the file into. Prints WROTE."""
    d, name = os.path.split(os.path.normpath(path))
    tmp = os.path.join(d, f".{name}.{secrets.token_hex(6)}.tmp")
    q = shlex.quote
    return (f"set -eu; umask 077; t={q(tmp)}; "
            f"(set -C; cat > \"$t\") || {{ rm -f -- \"$t\"; exit 1; }}; "
            f"chmod 600 -- \"$t\"; "
            f"if [ -d {q(path)} ]; then rm -f -- \"$t\"; echo ISDIR; exit 3; fi; "
            f"mv -f -- \"$t\" {q(path)}; echo WROTE")


def remove_command(path: str) -> str:
    return f"rm -f -- {shlex.quote(path)} && echo REMOVED"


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
               refresh: str = "1m", trust: str = "2m") -> dict:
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
        """Nothing published: neither rules file."""
        self.write_member(None)
        self.write_rules(None)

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


def verify_server(backend: str, s: Settings, env: Mapping[str, str] = os.environ) -> Server:
    """The server under test, verified as its suite verifies it and linked
    to s.issuer (ValueError naming what does not hold): nothing is written
    or run on its host before this."""
    from . import gated as G
    from . import vzgated as VG

    if backend == "fc":
        t = G.target_from_env(env)
        entry = SID.cli_entry(t.server)
        if entry is None:
            raise ValueError(f"~/.shed/config.yaml has no entry {t.server!r}")
        expect = G.server_expect(t, entry, s.issuer)
        host = Host(t.host)
        ident = SID.fetch(host.run, t.pid_source, expect)
        dirs = [ident.state_dir, ident.socket_dir, ident.instance_dir]
        problems = placement_problems(s, dirs, resolve=host.resolver())
    elif backend == "vz":
        from . import serverid_mac as SM

        t = VG.target_from_env(env)
        bad = SM.cli_dir_problem(t.private_root)
        if bad:
            raise ValueError(f"not reading the CLI's config or running shed: {bad}")
        entry = SID.cli_entry(t.server) or {}
        expect = VG.server_expect(t, entry, s.issuer)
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


def enrol(server: Server, svc: Service) -> str:
    """Enrol the verified server with the verified service under the
    settings' name: a one-time code written to `codes`, the server's own
    enrol command with the code on standard input, the code removed again.
    Returns the client id, which the service must have printed for this
    name."""
    name = svc.settings.server_name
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
    no `Rules:` line, or only one that says nothing is published."""
    out = []
    d = status.get("directory") if isinstance(status.get("directory"), Mapping) else {}
    for where, v in (("status", status.get("rules")), ("directory", d.get("rules"))):
        if v is not None:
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
    ab.add_argument("--trust", default="2m")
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
        if a.cmd in ("start", "stop", "people"):
            svc = Service(_backend_host(a.backend, env), s)
            if a.cmd == "stop":
                print(svc.stop())
                return 0
            svc.prepare()
            svc.write_people(itest_people())
            if a.cmd == "people":
                print(f"wrote {s.file(USERS_FILE)}")
                return 0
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
