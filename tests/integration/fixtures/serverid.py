"""One verified identity for the shed-server a destructive test or script acts
on (the bypass suite, `scripts/measure_open_sheds.py`,
`scripts/audit_builtin_sets.py`).

Before anything is created, stopped, frozen or killed, the server is pinned
as ONE process and checked against every setting the run was given:

- its pid comes from a pid file under the third server's private root
  (read only; never a command, never a port lookup alone);
- `/proc/<pid>/exe` is a `shed-server` binary, and its command line names
  the config file the environment names;
- that config names the table (`shed_<name>`), the bridge and its gateway,
  the HTTPS and SSH ports the environment gives, and the gate's ports are
  read from it;
- its `state_dir`, `firecracker.socket_dir` and `firecracker.instance_dir`
  are named, and they and the pid file lie under the private root (by
  their real paths on the host), so a copied config cannot use an owner
  server's state;
- the HTTPS and SSH ports are listened on by that pid and no other;
- the CLI entry the run uses points at those ports, on this host, by both
  its API URL and its SSH host;
- when the run names an account service (the published-rules suite,
  `fixtures/pubrules.py`), the config's `auth.directory.url` is that
  service's issuer: a server linked to another service, or to none, is
  refused before anything is written or stopped.

A restart goes through the third server's launcher (`launcher_problem`): an
executable under the private root, owned by root or the SSH user and
writable by nobody else, run as `sudo -n <launcher> <config>`; it must
start the server detached with no `sudo` left as its monitor
(`monitor_problems`), e.g. with `setsid -f`.

Signals go through `signal_command`: the target's pid AND start time (field
22 of `/proc/<pid>/stat`) are pinned, the process is opened as a pidfd
first where Python allows it (`os.pidfd_open`, `signal.pidfd_send_signal`),
so the pid cannot be reused under the check; without pidfds the start time
is checked again immediately before `kill`.

The parsing and checks are unit-tested in `test_fixture_units.py`; only the
SSH round trip needs a host.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping, Optional
from urllib.parse import urlparse

import yaml

DEFAULT_GATE_PORTS = {"http": 15080, "tls": 15443, "tcp": 15000, "dns": 15353}
_NON_TABLE = re.compile(r"[^A-Za-z0-9_]")
_CONFIG_FLAGS = ("--config", "-c")


@dataclass(frozen=True)
class PidSource:
    """Where the server's pid comes from: a pid file on the host, under the
    third server's private root, read with sudo. Read only: no command."""

    pidfile: str

    def __post_init__(self) -> None:
        if not self.pidfile or not self.pidfile.startswith("/"):
            raise ValueError(f"pid file {self.pidfile!r} is not an absolute path")

    def shell(self) -> str:
        return f"sudo -n cat -- {shlex.quote(self.pidfile)}"


def under(path: str, root: str) -> bool:
    """Whether path (normalized) lies strictly under root."""
    p, r = os.path.normpath(path), os.path.normpath(root)
    return p != r and p.startswith(r.rstrip("/") + "/")


@dataclass(frozen=True)
class Expect:
    """What the run was told about the server."""

    config: str
    https_port: int
    ssh_port: int
    ssh_host: str
    table: Optional[str] = None
    bridge: Optional[str] = None
    gateway: Optional[str] = None
    cli_entry: Optional[Mapping] = None
    # The addresses each of the CLI entry's hosts resolves to locally (the
    # caller resolves, cli_resolved).
    resolved: Mapping = field(default_factory=dict)
    # The third server's private root: its state, socket and instance
    # directories, its pid file and its launcher lie under it.
    private_root: Optional[str] = None
    # The account service the server must be linked to (its config's
    # `auth.directory.url`), as an origin; None: not checked (a standalone
    # run).
    directory_url: Optional[str] = None


@dataclass(frozen=True)
class Identity:
    pid: int
    start: int
    exe: str
    config: str
    config_flag: str
    name: str
    gate_ports: dict = field(default_factory=dict)
    gate_user: str = "shed-gate"
    audit: bool = False
    host_addrs: tuple = ()
    state_dir: str = ""
    socket_dir: str = ""
    instance_dir: str = ""
    # The config's `auth.directory.url` ("" when it names none).
    directory_url: str = ""

    def signal_args(self) -> list[str]:
        """The command-line pair signal_command requires of this server."""
        return [self.config_flag, self.config]


def table_name(server_name: str) -> str:
    """The server's nft table name (internal/netpolicy TableName)."""
    return "shed_" + _NON_TABLE.sub("_", server_name)


def identity_command(src: PidSource, config: str, https_port: int, ssh_port: int) -> str:
    """The host command printing what verify() reads, one `KEY value` line
    each (values base64 where they may hold anything)."""
    for p in (https_port, ssh_port):
        if not isinstance(p, int) or not 0 < p < 65536:
            raise ValueError(f"port {p!r}")
    q = shlex.quote
    return (
        "set -u; "
        f"p=$({src.shell()} 2>/dev/null | tr -d '[:space:]'); "
        "case \"$p\" in ''|*[!0-9]*) echo \"ERROR the pid source gave no pid: '$p'\"; exit 1;; esac; "
        "echo \"PID $p\"; "
        "echo \"EXE $(sudo -n readlink /proc/$p/exe | base64 -w0)\"; "
        "echo \"STAT $(sudo -n cat /proc/$p/stat | base64 -w0)\"; "
        "echo \"CMDLINE $(sudo -n cat /proc/$p/cmdline | base64 -w0)\"; "
        f"echo \"CONFIG $(sudo -n cat {q(config)} | base64 -w0)\"; "
        f"echo \"HTTPS $(sudo -n ss -Htlnp {q(f'sport = :{https_port}')} | base64 -w0)\"; "
        f"echo \"SSH $(sudo -n ss -Htlnp {q(f'sport = :{ssh_port}')} | base64 -w0)\"; "
        "echo \"ADDRS $(ip -4 -br addr | base64 -w0)\""
    )


def parse_identity_output(text: str) -> dict[str, str]:
    """identity_command's output: KEY -> value (base64 values decoded)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        if key == "ERROR":
            out["ERROR"] = value
        elif key == "PID":
            out[key] = value.strip()
        elif key in ("EXE", "STAT", "CMDLINE", "CONFIG", "HTTPS", "SSH", "ADDRS"):
            try:
                out[key] = base64.b64decode(value.strip() or b"").decode("utf-8", "replace")
            except ValueError:
                out[key] = ""
            if key == "EXE":
                out[key] = out[key].strip()
    return out


def stat_fields(stat: str) -> list[str]:
    """/proc/<pid>/stat's fields from field 3 (state) on: the command name in
    field 2 may hold spaces and parentheses, so split after the last ')'."""
    i = stat.rfind(")")
    return stat[i + 2:].split() if i >= 0 else []


def start_time(stat: str) -> Optional[int]:
    f = stat_fields(stat)
    return int(f[19]) if len(f) > 19 and f[19].isdigit() else None


def proc_state(stat: str) -> Optional[str]:
    f = stat_fields(stat)
    return f[0] if f else None


def config_arg(argv: list[str]) -> Optional[tuple[str, str]]:
    """(flag, path) of the config file on a shed-server command line."""
    for i, a in enumerate(argv):
        for flag in _CONFIG_FLAGS:
            if a == flag and i + 1 < len(argv):
                return flag, argv[i + 1]
            if a.startswith(flag + "=") and flag.startswith("--"):
                return flag, a[len(flag) + 1:]
    return None


def listener_pids(ss_output: str) -> set[int]:
    return {int(m) for m in re.findall(r"pid=(\d+)", ss_output)}


def host_addresses(ip_br: str) -> set[str]:
    out = set()
    for line in ip_br.splitlines():
        for tok in line.split()[2:]:
            a = tok.split("/", 1)[0]
            try:
                ipaddress.IPv4Address(a)
            except ValueError:
                continue
            out.add(a)
    return out


def gate_ports(cfg: Mapping) -> dict[str, int]:
    gate = ((cfg.get("network") or {}).get("gate") or {}) if isinstance(cfg, Mapping) else {}
    ports = dict(DEFAULT_GATE_PORTS)
    for k, v in (gate.get("ports") or {}).items():
        if k in ports and isinstance(v, int) and v:
            ports[k] = v
    return ports


def cli_entry(name: str, path: Optional[Path] = None) -> Optional[dict]:
    """The `~/.shed/config.yaml` entry the CLI uses for name."""
    p = path or Path.home() / ".shed" / "config.yaml"
    try:
        doc = yaml.safe_load(p.read_text()) or {}
    except (OSError, yaml.YAMLError):
        return None
    entry = (doc.get("servers") or {}).get(name)
    return entry if isinstance(entry, dict) else None


def cli_endpoint(entry: Mapping) -> tuple[Optional[str], Optional[int], Optional[int]]:
    """(API host, HTTPS port, SSH port) a CLI entry talks to."""
    host, port = entry.get("host"), None
    api = entry.get("api_url")
    if api:
        u = urlparse(str(api))
        host, port = u.hostname or host, u.port
    ssh = entry.get("ssh_port")
    return (str(host) if host else None, port, int(ssh) if isinstance(ssh, int) else None)


def cli_hosts(entry: Mapping) -> dict[str, Optional[str]]:
    """The CLI entry's two hosts: the API URL's and the SSH one (`host`)."""
    api = urlparse(str(entry.get("api_url") or "")).hostname if entry.get("api_url") else None
    ssh = entry.get("host")
    return {"api": str(api) if api else None, "ssh": str(ssh) if ssh else None}


def cli_resolved(entry: Optional[Mapping]) -> dict[str, frozenset]:
    """Each of the entry's hosts -> the addresses it resolves to here."""
    if not entry:
        return {}
    return {h: resolve_locally(h) for h in cli_hosts(entry).values() if h}


def verify(fields: Mapping[str, str], expect: Expect) -> Identity:
    """The verified identity, or ValueError listing every mismatch."""
    if fields.get("ERROR"):
        raise ValueError(f"the server's pid: {fields['ERROR']}")
    problems: list[str] = []
    pid_s = fields.get("PID", "")
    pid = int(pid_s) if pid_s.isdigit() else 0
    if pid <= 1:
        raise ValueError(f"the pid source gave {pid_s!r}")
    exe = fields.get("EXE", "").strip()
    if exe.endswith(" (deleted)"):
        exe = exe[: -len(" (deleted)")]
    if not os.path.basename(exe).startswith("shed-server"):
        problems.append(f"pid {pid} runs {exe or 'nothing readable'}, not a shed-server binary")
    start = start_time(fields.get("STAT", ""))
    if start is None:
        problems.append(f"pid {pid}: no start time in /proc/{pid}/stat")
    argv = [a for a in fields.get("CMDLINE", "").split("\0") if a]
    flag_path = config_arg(argv)
    if flag_path is None:
        problems.append(f"pid {pid}'s command line names no config file: {argv}")
    elif flag_path[1] != expect.config:
        problems.append(f"pid {pid} runs with config {flag_path[1]}, not {expect.config}")
    try:
        cfg = yaml.safe_load(fields.get("CONFIG", "")) or {}
    except yaml.YAMLError as e:
        cfg = {}
        problems.append(f"{expect.config} is not YAML: {e}")
    if not isinstance(cfg, dict) or not cfg:
        problems.append(f"{expect.config} could not be read")
        cfg = {}
    name = str(cfg.get("name") or "")
    if not name:
        problems.append(f"{expect.config} names no server (name)")
    if expect.table is not None and name and table_name(name) != expect.table:
        problems.append(f"{expect.config} is server {name!r}, whose table is {table_name(name)}, not {expect.table}")
    if cfg.get("https_port") != expect.https_port:
        problems.append(f"{expect.config} has https_port {cfg.get('https_port')!r}, not {expect.https_port}")
    if cfg.get("ssh_port") != expect.ssh_port:
        problems.append(f"{expect.config} has ssh_port {cfg.get('ssh_port')!r}, not {expect.ssh_port}")
    fc = cfg.get("firecracker") or {}
    if expect.bridge is not None and fc.get("bridge_name") != expect.bridge:
        problems.append(f"{expect.config} has firecracker.bridge_name {fc.get('bridge_name')!r}, not {expect.bridge}")
    if expect.gateway is not None:
        gw = str(fc.get("bridge_cidr") or "").split("/", 1)[0]
        if gw != expect.gateway:
            problems.append(f"{expect.config} has firecracker.bridge_cidr {fc.get('bridge_cidr')!r}, not {expect.gateway}/<n>")
    for key, port in (("HTTPS", expect.https_port), ("SSH", expect.ssh_port)):
        pids = listener_pids(fields.get(key, ""))
        if pids != {pid}:
            problems.append(f"port {port} is listened on by {sorted(pids) or 'nobody'}, not pid {pid}")
    addrs = host_addresses(fields.get("ADDRS", ""))
    if expect.cli_entry is not None:
        _, https, ssh = cli_endpoint(expect.cli_entry)
        if https != expect.https_port:
            problems.append(f"the CLI entry talks to HTTPS port {https}, not {expect.https_port}")
        if ssh != expect.ssh_port:
            problems.append(f"the CLI entry's SSH port is {ssh}, not {expect.ssh_port}")
        for which, h in cli_hosts(expect.cli_entry).items():
            if not h:
                problems.append(f"the CLI entry names no {which.upper()} host")
            elif h != expect.ssh_host and h not in addrs and not (set(expect.resolved.get(h, ())) & addrs):
                problems.append(f"the CLI entry's {which.upper()} host {h!r} is neither {expect.ssh_host!r} nor an address of that host")
    dirs = {"state_dir": cfg.get("state_dir"), "firecracker.socket_dir": fc.get("socket_dir"),
            "firecracker.instance_dir": fc.get("instance_dir")}
    if expect.private_root is not None:
        for key, d in dirs.items():
            if not d or not str(d).startswith("/"):
                problems.append(f"{expect.config} names no absolute {key} (a default is shared with other servers)")
            elif not under(str(d), expect.private_root):
                problems.append(f"{expect.config}'s {key} {d} is not under the private root {expect.private_root}")
    directory_url = config_directory_url(cfg)
    if expect.directory_url is not None:
        problem = directory_url_problem(directory_url, expect.directory_url, expect.config)
        if problem:
            problems.append(problem)
    if problems:
        raise ValueError("; ".join(problems))
    gate = ((cfg.get("network") or {}).get("gate") or {})
    return Identity(
        pid=pid, start=int(start or 0), exe=exe, config=expect.config, config_flag=flag_path[0] if flag_path else "--config",
        name=name, gate_ports=gate_ports(cfg), gate_user=str(gate.get("user") or "shed-gate"),
        audit=bool(gate.get("audit")), host_addrs=tuple(sorted(addrs)),
        state_dir=str(dirs["state_dir"] or ""), socket_dir=str(dirs["firecracker.socket_dir"] or ""),
        instance_dir=str(dirs["firecracker.instance_dir"] or ""), directory_url=directory_url,
    )


def config_directory_url(cfg: Mapping) -> str:
    """A server config's `auth.directory.url` as written ("" when it names
    none)."""
    auth = cfg.get("auth") if isinstance(cfg, Mapping) else None
    d = auth.get("directory") if isinstance(auth, Mapping) else None
    url = d.get("url") if isinstance(d, Mapping) else None
    return url if isinstance(url, str) else ""


def directory_url_problem(got: str, want: str, config: str) -> Optional[str]:
    """Why a config's `auth.directory.url` (got) does not name the account
    service the run was given (want), or None. Compared exactly, a trailing
    slash aside (the server's own config check takes an origin)."""
    if not got:
        return f"{config} names no account service (auth.directory), not {want}"
    if got.rstrip("/") != want.rstrip("/"):
        return f"{config} names the account service {got}, not {want}"
    return None


def resolve_locally(host: Optional[str]) -> frozenset:
    import socket

    if not host:
        return frozenset()
    try:
        return frozenset(i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET))
    except OSError:
        return frozenset()


def realpaths_command(paths: Iterable[str]) -> str:
    """The host command printing `REAL <b64 path> <b64 real path>` for each
    path (its real path on the host, links resolved; empty when missing)."""
    out = []
    for p in paths:
        b = base64.b64encode(p.encode()).decode()
        out.append(f'echo "REAL {b} $(sudo -n readlink -m -- {shlex.quote(p)} | base64 -w0)"')
    return "; ".join(out) or "true"


def parse_realpaths(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        f = line.split(" ")
        if len(f) == 3 and f[0] == "REAL":
            try:
                out[base64.b64decode(f[1]).decode()] = base64.b64decode(f[2]).decode().strip()
            except ValueError:
                continue
        elif len(f) == 2 and f[0] == "REAL":
            try:
                out[base64.b64decode(f[1]).decode()] = ""
            except ValueError:
                continue
    return out


def realpath_problems(root: str, paths: Iterable[str], real: Mapping[str, str]) -> list[str]:
    """Each path must resolve on the host to somewhere under the private
    root's own real path (a link out of it does not count)."""
    rr = real.get(root, "")
    if not rr:
        return [f"the private root {root} has no real path on the host"]
    problems = []
    for p in paths:
        rp = real.get(p, "")
        if not rp or not under(rp, rr):
            problems.append(f"{p} resolves to {rp or 'nothing'}, not under the private root {rr}")
    return problems


def fetch(ssh_run, src: PidSource, expect: Expect) -> Identity:
    """Read and verify the server's identity over ssh_run (a callable
    running a host command, returning a CompletedProcess). With a private
    root, the pid file and the config's directories must resolve under it
    on the host too."""
    if expect.private_root is not None and not under(src.pidfile, expect.private_root):
        raise ValueError(f"the pid file {src.pidfile} is not under the private root {expect.private_root}")
    r = ssh_run(identity_command(src, expect.config, expect.https_port, expect.ssh_port), timeout=30)
    fields = parse_identity_output(r.stdout)
    if r.returncode != 0 and "ERROR" not in fields:
        raise ValueError(f"cannot read the server's identity: {r.stderr.strip()[-300:]}")
    ident = verify(fields, expect)
    if expect.private_root is not None:
        paths = [src.pidfile, ident.state_dir, ident.socket_dir, ident.instance_dir]
        r = ssh_run(realpaths_command([expect.private_root, *paths]), timeout=30)
        problems = realpath_problems(expect.private_root, paths, parse_realpaths(r.stdout))
        if problems:
            raise ValueError("; ".join(problems))
    return ident


# --- the shared identity inputs of the suite and both scripts ----------------

# Directories too shared to be a third server's private root.
SHARED_ROOTS = frozenset({"/", "/var", "/var/lib", "/etc", "/run", "/var/run", "/tmp", "/home", "/opt", "/srv", "/usr"})


def add_identity_args(ap) -> None:
    """The identity every entry point needs (argparse): the same inputs as
    the bypass suite's environment."""
    ap.add_argument("--config", required=True, help="the server's config file on the host")
    ap.add_argument("--pidfile", required=True, help="the server's pid file on the host, under --private-root")
    ap.add_argument("--private-root", required=True,
                    help="the third server's private root: its state, socket and instance directories and pid file lie under it")
    ap.add_argument("--table", required=True, help="the server's nft table (shed_<name>)")
    ap.add_argument("--bridge", required=True, help="the server's own bridge")
    ap.add_argument("--gateway", required=True, help="the bridge's gateway address")
    ap.add_argument("--https-port", type=int, required=True)
    ap.add_argument("--ssh-port", type=int, required=True)


def expect_from_args(args, host: str, entry: Optional[Mapping]) -> tuple[PidSource, Expect]:
    """PidSource and Expect from add_identity_args' arguments; ValueError
    on a setting that names a shared resource."""
    for name, value in (("--config", args.config), ("--private-root", args.private_root)):
        if not str(value).startswith("/"):
            raise ValueError(f"{name} {value!r} is not an absolute path")
    if os.path.normpath(args.private_root) in SHARED_ROOTS:
        raise ValueError(f"--private-root {args.private_root} is a shared directory, not the third server's own")
    if not re.fullmatch(r"shed_[A-Za-z0-9_]+", args.table):
        raise ValueError(f"--table {args.table!r} is not a shed table")
    try:
        ipaddress.IPv4Address(args.gateway)
    except ValueError:
        raise ValueError(f"--gateway {args.gateway!r} is not an IPv4 address") from None
    from .gated import SHARED_BRIDGE, SHARED_GATEWAY
    from .netpol import DEV_TABLE

    if args.table == DEV_TABLE or args.bridge == SHARED_BRIDGE or args.gateway == SHARED_GATEWAY:
        raise ValueError(f"--table {args.table}, --bridge {args.bridge}, --gateway {args.gateway}: one is an owner "
                         f"server's (the dev table, the shared bridge or its gateway); this runs on a server of its own")
    if not under(args.pidfile, args.private_root):
        raise ValueError(f"--pidfile {args.pidfile} is not under --private-root {args.private_root}")
    src = PidSource(pidfile=args.pidfile)
    return src, Expect(config=args.config, https_port=args.https_port, ssh_port=args.ssh_port, ssh_host=host,
                       table=args.table, bridge=args.bridge, gateway=args.gateway, cli_entry=entry,
                       resolved=cli_resolved(entry), private_root=args.private_root)


# --- signals -----------------------------------------------------------------

# Run on the host (as root through sudo, or as the process's own user):
# `python3 -c ... PID START SIG EXE_KIND EXE [FLAG VALUE]...`. Opens a pidfd
# first where it can, then checks the start time, the binary (EXE_KIND exact:
# the path; prefix: the base name starts with it) and every FLAG VALUE pair
# on the command line, and signals through the pidfd (or, without one,
# after checking the start time again). Prints SIGNALLED or REFUSED.
SIGNAL_SOURCE = r'''
import os, signal, sys

def start_of(pid):
    with open("/proc/%d/stat" % pid) as f:
        s = f.read()
    return int(s[s.rindex(")") + 2:].split()[19])

def has(argv, flag, value):
    for i, a in enumerate(argv):
        if a == flag and i + 1 < len(argv) and argv[i + 1] == value:
            return True
        if a == flag + "=" + value:
            return True
    return False

def main(a):
    pid, start, sig, kind, exe_want, want = int(a[0]), int(a[1]), a[2], a[3], a[4], a[5:]
    if pid <= 1 or len(want) % 2:
        print("REFUSED bad arguments"); return 2
    fd = None
    if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
        try:
            fd = os.pidfd_open(pid)
        except OSError as e:
            print("REFUSED pid %d: %s" % (pid, e)); return 1
    try:
        try:
            got = start_of(pid)
            exe = os.readlink("/proc/%d/exe" % pid)
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                argv = [x.decode("utf-8", "replace") for x in f.read().split(b"\0")[:-1]]
        except (OSError, ValueError, IndexError) as e:
            print("REFUSED pid %d: %s" % (pid, e)); return 1
        if got != start:
            print("REFUSED pid %d started at %d, not %d: another process" % (pid, got, start)); return 1
        if exe.endswith(" (deleted)"):
            exe = exe[:-len(" (deleted)")]
        ok = exe == exe_want if kind == "exact" else os.path.basename(exe).startswith(exe_want)
        if not ok:
            print("REFUSED pid %d runs %s, not %s" % (pid, exe, exe_want)); return 1
        for i in range(0, len(want), 2):
            if not has(argv, want[i], want[i + 1]):
                print("REFUSED pid %d has no %s %s on its command line" % (pid, want[i], want[i + 1])); return 1
        s = getattr(signal, sig)
        if fd is not None:
            signal.pidfd_send_signal(fd, s)
        else:
            if start_of(pid) != start:
                print("REFUSED pid %d changed before the signal" % pid); return 1
            os.kill(pid, s)
        print("SIGNALLED %d %s%s" % (pid, sig, " (pidfd)" if fd is not None else ""))
        return 0
    finally:
        if fd is not None:
            os.close(fd)

sys.exit(main(sys.argv[1:]))
'''

SIGNALS = ("SIGKILL", "SIGTERM", "SIGSTOP", "SIGCONT")


def signal_command(pid: int, start: int, sig: str, exe: str, args: Iterable[str] = (),
                   exe_kind: str = "exact", sudo: bool = True) -> str:
    """The host command that sends sig to pid only when it is still the
    process started at start, running exe, with every (flag, value) pair of
    args on its command line."""
    if pid <= 1:
        raise ValueError(f"pid {pid}")
    if sig not in SIGNALS:
        raise ValueError(f"signal {sig}")
    if exe_kind not in ("exact", "prefix"):
        raise ValueError(f"exe kind {exe_kind}")
    args = list(args)
    if len(args) % 2:
        raise ValueError("args must be flag, value pairs")
    code = "import base64;exec(base64.b64decode(%r))" % base64.b64encode(SIGNAL_SOURCE.encode()).decode()
    parts = ["python3", "-c", code, str(pid), str(start), sig, exe_kind, exe, *args]
    return ("sudo -n " if sudo else "") + " ".join(shlex.quote(p) for p in parts)


# --- the server's ancestors: no sudo monitor --------------------------------

# A launcher that keeps `sudo` as the server's parent (`sudo -n bash -c
# 'exec shed-server ...'`) stops with it: sudo, seeing its command stopped,
# suspends itself with the same signal (job control), and a SIGCONT to the
# server alone leaves sudo stopped, so the server becomes a zombie at its
# next exit (live finding). The suite does not resume what it did not stop:
# the freeze and the restart refuse to run unless no ancestor of the server
# is such a monitor (start the server with `sudo setsid -f <launcher>` or
# equivalent, so its parent is init or a subreaper).

MONITORS = frozenset({"sudo", "su", "doas", "runuser", "pkexec"})

ANCESTORS_SOURCE = r'''
import os, sys
p = int(sys.argv[1])
for _ in range(64):
    try:
        with open("/proc/%d/stat" % p) as f:
            s = f.read()
    except OSError as e:
        print("GONE %d %s" % (p, e)); break
    rest = s[s.rindex(")") + 2:].split()
    try:
        exe = os.readlink("/proc/%d/exe" % p)
    except OSError:
        exe = "-"
    if exe.endswith(" (deleted)"):
        exe = exe[:-len(" (deleted)")]
    print("ANCESTOR %d %s %s %s %s" % (p, rest[1], rest[0], rest[19], exe or "-"))
    if int(rest[1]) <= 1:
        break
    p = int(rest[1])
'''


def ancestors_command(pid: int, sudo: bool = True) -> str:
    """The host command listing pid and its ancestors (up to pid 1): one
    `ANCESTOR pid ppid state start exe` line each, pid first."""
    if pid <= 1:
        raise ValueError(f"pid {pid}")
    code = "import base64;exec(base64.b64decode(%r))" % base64.b64encode(ANCESTORS_SOURCE.encode()).decode()
    return ("sudo -n " if sudo else "") + " ".join(shlex.quote(x) for x in ["python3", "-c", code, str(pid)])


@dataclass(frozen=True)
class Ancestor:
    pid: int
    ppid: int
    state: str
    start: int
    exe: str


def parse_ancestors(text: str) -> list[Ancestor]:
    out = []
    for line in text.splitlines():
        f = line.split(maxsplit=5)
        if len(f) == 6 and f[0] == "ANCESTOR" and f[1].isdigit() and f[2].isdigit() and f[4].isdigit():
            out.append(Ancestor(int(f[1]), int(f[2]), f[3], int(f[4]), f[5]))
    return out


def monitor_problems(chain: list[Ancestor], pid: int) -> list[str]:
    """Why the server (pid) may not be frozen or restarted from its
    ancestors (parse_ancestors, pid first): the listing does not start at
    the server, or an ancestor is a privilege monitor (sudo and the like)
    that a stop would suspend with it."""
    if not chain or chain[0].pid != pid:
        return [f"the ancestor listing does not start at pid {pid}"]
    return [f"ancestor pid {a.pid} ({a.exe}) is a {os.path.basename(a.exe)} monitor: a stop of the server would "
            f"stop it too; start the server with a launcher that leaves none (e.g. sudo setsid -f <launcher>)"
            for a in chain[1:] if os.path.basename(a.exe) in MONITORS]


# --- the launcher --------------------------------------------------------------


def launcher_check_command(launcher: str) -> str:
    """The host command printing `LAUNCHER <uid> <mode octal> <file|other>
    <b64 real path>` and `SSHUID <uid>`."""
    q = shlex.quote(launcher)
    return (f"echo \"LAUNCHER $(stat -L -c '%u %a' -- {q} 2>/dev/null || echo - -) "
            f"$([ -f {q} ] && echo file || echo other) $(readlink -m -- {q} | base64 -w0)\"; "
            "echo \"SSHUID $(id -u)\"")


def launcher_problem(text: str, launcher: str, root_real: str) -> Optional[str]:
    """Why launcher may not be run: not under the private root (by its
    real path), not a regular executable file, owned by someone other than
    root or the SSH user, or writable by group or others."""
    fields = {}
    for line in text.splitlines():
        f = line.split()
        if f and f[0] in ("LAUNCHER", "SSHUID"):
            fields[f[0]] = f[1:]
    lf, su = fields.get("LAUNCHER", []), fields.get("SSHUID", [])
    if len(lf) != 4 or not su:
        return f"cannot read the launcher {launcher}: {text.strip()[-200:]!r}"
    uid, mode, ftype, real_b64 = lf
    try:
        real = base64.b64decode(real_b64).decode()
    except ValueError:
        real = ""
    if not under(launcher, root_real) and not under(real, root_real):
        return f"the launcher {launcher} is not under the private root {root_real}"
    if not real or not under(real, root_real):
        return f"the launcher {launcher} resolves to {real or 'nothing'}, outside the private root {root_real}"
    if ftype != "file":
        return f"the launcher {launcher} is not a regular file"
    if uid not in ("0", su[0]):
        return f"the launcher {launcher} is owned by uid {uid}, not root or the SSH user ({su[0]})"
    try:
        m = int(mode, 8)
    except ValueError:
        return f"the launcher {launcher}: mode {mode!r}"
    if m & 0o022:
        return f"the launcher {launcher} is mode {mode}: writable by group or others"
    if not m & 0o100:
        return f"the launcher {launcher} is not executable (mode {mode})"
    return None


def private_config_path(root: str, label: str) -> str:
    """A fresh config path under the private root for a case's own copy."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", label):
        raise ValueError(f"label {label!r}")
    return os.path.join(os.path.normpath(root), f"{label}.yaml")


# Run on the host as root: write (or remove) one file directly in a
# directory under the private root, holding the directory's descriptor
# (opened without following links at every step from /) so a path swapped
# meanwhile cannot redirect it, and creating the file exclusively, never
# following a link at its name.
FILE_SOURCE = r'''
import base64, os, sys
op, root, path = sys.argv[1], os.path.normpath(sys.argv[2]), os.path.normpath(sys.argv[3])
parent, name = os.path.split(path)
if not (parent + "/").startswith(root.rstrip("/") + "/") or not name or name in (".", ".."):
    print("REFUSED %s is not under %s" % (path, root)); sys.exit(1)
fd = os.open("/", os.O_DIRECTORY | os.O_RDONLY)
for part in [p for p in parent.split("/") if p]:
    nfd = os.open(part, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    os.close(fd); fd = nfd
if op == "write":
    data = base64.b64decode(sys.argv[4])
    f = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    os.write(f, data); os.fsync(f); os.close(f)
    print("WROTE")
elif op == "remove":
    try:
        os.unlink(name, dir_fd=fd); print("REMOVED")
    except FileNotFoundError:
        print("ABSENT")
'''


def _file_command(op: str, path: str, root: str, *extra: str) -> str:
    if not under(path, root):
        raise ValueError(f"{path} is not under the private root {root}")
    code = "import base64;exec(base64.b64decode(%r))" % base64.b64encode(FILE_SOURCE.encode()).decode()
    return "sudo -n " + " ".join(shlex.quote(x) for x in ["python3", "-c", code, op, root, path, *extra])


def write_new_file_command(path: str, content: str, root: str) -> str:
    """The host command creating path (which must not exist) under root
    with content, mode 0600, prints WROTE."""
    return _file_command("write", path, root, base64.b64encode(content.encode()).decode())


def remove_file_command(path: str, root: str) -> str:
    return _file_command("remove", path, root)


def launch_command(launcher: str, config: str) -> str:
    """Start the server with config through the launcher (detached)."""
    return f"sudo -n {shlex.quote(launcher)} {shlex.quote(config)}"
