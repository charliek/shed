"""Credentials at the gate, live (`test_gate_credentials.py`, plan 045 C5):
its settings, the reference source's gate flags, the server config block,
the guest scripts and the parsers.

**Which server.** Nothing defaults to a real server. `[fc]` runs against a
Firecracker server of its own (the gated suite's third server: its target,
identity checks and launcher, `fixtures/gated.py`, `fixtures/serverid.py`)
and `[vz]` against the Mac scratch server (`fixtures/vzgated.py`,
`fixtures/serverid_mac.py`), each a `gatetest` build (`go build -tags
gatetest`: shed-server, and on Firecracker shed-gate beside it). Every
variable is this suite's own: `SHED_GATECRED_FC_<X>` and
`SHED_GATECRED_VZ_<X>` stand for the gated suites' `SHED_GATED_<X>`,
`SHED_NETPOL_<X>` and `SHED_VZGATED_<X>` (`FC_VARS`, `VZ_VARS`), and are
checked by those suites' own code, which refuses the dev server's table,
the shared bridge and gateway, a shared private root, and (on the Mac) the
real home. With a backend's required variables unset its cases skip; with
neither backend's set the module skips.

| Variable | Required | Meaning |
|---|---|---|
| `SHED_GATECRED_FC_SERVER`, `_HOST`, `_LOG_PATH`, `_SERVER_CONFIG`, `_PRIVATE_ROOT`, `_SERVER_PIDFILE` | `[fc]` | as `SHED_GATED_<X>` (`fixtures/gated.py`) |
| `SHED_GATECRED_FC_TABLE`, `_GATEWAY`, `_BRIDGE`, `_SSH_PORT`, `_HTTPS_PORT`, `_IMAGE` | `[fc]` | as `SHED_NETPOL_<X>` |
| `SHED_GATECRED_FC_LAUNCHER` | no | as `SHED_GATED_LAUNCHER`: the restart cases and the negative control start the server only through it; unset, a configured run FAILS the restart cases and the control is INVALID |
| `SHED_GATECRED_VZ_SERVER`, `_PRIVATE_ROOT`, `_PIDFILE`, `_BINARY`, `_CONFIG`, `_STATE_DIR`, `_SOCKET_DIR`, `_HTTPS_PORT`, `_SSH_PORT`, `_LOG_PATH`, `_IMAGE` | `[vz]` | as `SHED_VZGATED_<X>` (`fixtures/vzgated.py`) |
| `SHED_GATECRED_FC_UPSTREAM`, `SHED_GATECRED_VZ_UPSTREAM` | yes | the fake upstream's `address:port` on the server's own host (its non-loopback address, a high port) |
| `SHED_GATECRED_FC_UPSTREAM_DIR`, `SHED_GATECRED_VZ_UPSTREAM_DIR` | yes | the fake upstream's `--dir` on that host (outside the server's state directories; on the Mac under the private root) |
| `SHED_GATECRED_NEGATIVE_CONTROL` | no | `substitution`: run M12's negative control, which always FAILS; `hosted-substitution`: the same with the account service as the source (plan 048) |
| `SHED_GATECRED_CONTROL_VERDICT` | no | a file the negative control writes its verdict to (JSON, `leak_shown`) |

**The fake upstream** (`make fake-upstream`, `bin/test/shed-fake-upstream`)
runs on the server's host as the ordinary user, started before the server
(the server's config holds its CA):

    shed-fake-upstream ca --dir <dir>
    shed-fake-upstream serve --dir <dir> --listen <addr>:<port> \\
        --token-file <dir>/token --model-key-file <dir>/model-key

The suite writes each run's values into `<dir>/token` and `<dir>/model-key`
(the fake reads them at every request) and reads `<dir>/received.jsonl`
(the values it was sent: the positive control) and `<dir>/requests.jsonl`.

**The server's config** needs the itest users (`python -m fixtures.identity
users-yaml`), `network.gate.audit` left off (it is the audit mode: a gated
shed would reach every public host), and the block `python -m
fixtures.gatecred server-config --ca <dir>/ca.pem --upstream <addr>:<port>
[--gate-user <user>]` prints: the `gatecred` rule set (every mapped host),
`network.gate.test` (the CA, every mapped name at the fake's address and
port) and, on Firecracker, `network.gate.user`: **a gate user of the
scratch server's own** (`sudo useradd --system --no-create-home --shell
/usr/sbin/nologin <user>`), since the fake upstream's exception to
gate_egress is keyed on the gate's uid and the default `shed-gate` is every
server's (`gate_user_problem()`). `config_problems()` checks it before
anything is created.

**The names.** The reference source maps the real hosts to
`*.example.test` (`--gate-host-map`, `HOST_MAP`), so its rules, `hosts.yml`
and git config name the fake's hosts; the fake serves the same names, and
`github.com` too (its default git hosts): the shorthand case's source
leaves that one unmapped (`CLONE_HOST_MAP`), since `--repo owner/name` on
a gated shed clones `https://github.com/owner/name.git` (G13).

**The account service as the source** (plan 048 §5.3, the module's
`hosted` cases) needs, beyond the above, the directory source:
`SHED_ITEST_SOURCE=directory`, `SHED_ITEST_DIRECTORY_CONTROL` and
`SHED_ITEST_DIRECTORY_LOG` (the reference service's control directory and
standard error on the server's host, `fixtures.pubrules start`; marker
`directory_source_only`), the server's users from that service
(`fixtures.pubrules auth-block`) and `delivery.refresh_interval: 1m`
(`server-config --refresh 1m`). `HostedControl` writes alice's entry there
(`hosted_answer`, the reference source's shapes); `mapped-env` prints the
gated suite's variables `fixtures.pubrules` reads.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, Mapping, Optional, Sequence

import yaml

from . import gated as G

# --- names -------------------------------------------------------------------

HOST_MAP = {
    "github.com": "github.example.test",
    "gist.github.com": "gist.github.example.test",
    "api.github.com": "api.github.example.test",
    "codeload.github.com": "codeload.github.example.test",
    "uploads.github.com": "uploads.github.example.test",
    "api.anthropic.com": "api.anthropic.example.test",
}
# The shorthand case (plan 045 G13, criterion 11): `--repo owner/name` on a
# gated shed is https://github.com/owner/name.git, so that case's source
# leaves github.com unmapped (CLONE_HOST_MAP) and the gate sends the real
# name to the fake too. Every name the server's test block and rule set
# carry: TEST_HOSTS.
CLONE_HOST = "github.com"
CLONE_HOST_MAP = {k: v for k, v in HOST_MAP.items() if k != CLONE_HOST}
TEST_HOSTS = tuple(HOST_MAP.values()) + (CLONE_HOST,)
SHORTHAND = "shed-ref/fake"
GIT_HOST = HOST_MAP["github.com"]
API_HOST = HOST_MAP["api.github.com"]
MODEL_HOST = HOST_MAP["api.anthropic.com"]
RULE_SET = "gatecred"
GITHUB = "github"
MODEL = "anthropic-api-key"
MODEL_VAR = "ANTHROPIC_API_KEY"
CREDENTIALS = (GITHUB, MODEL)
LOGIN = "shed-ref"
REPO = "shed-ref/fake.git"
PLACEHOLDER_RE = re.compile(r"shedgate_[a-z2-7]{32}")
# The negative controls a run may ask for (SHED_GATECRED_NEGATIVE_CONTROL):
# M12's with the machine source, and the same with the account service as
# the source (plan 048 §5.3, A16).
CONTROLS = ("substitution", "hosted-substitution")

HOSTS_YML = "/home/shed/.config/gh/hosts.yml"
GIT_CONFIG = "/home/shed/.config/git/config"
ENV_FILE = "/home/shed/.config/environment.d/50-shed-delivery.conf"

# --- settings ------------------------------------------------------------------

FC_VARS = {
    "SHED_GATECRED_FC_SERVER": "SHED_GATED_SERVER",
    "SHED_GATECRED_FC_HOST": "SHED_GATED_HOST",
    "SHED_GATECRED_FC_LOG_PATH": "SHED_GATED_LOG_PATH",
    "SHED_GATECRED_FC_SERVER_CONFIG": "SHED_GATED_SERVER_CONFIG",
    "SHED_GATECRED_FC_PRIVATE_ROOT": "SHED_GATED_PRIVATE_ROOT",
    "SHED_GATECRED_FC_SERVER_PIDFILE": "SHED_GATED_SERVER_PIDFILE",
    "SHED_GATECRED_FC_TABLE": "SHED_NETPOL_TABLE",
    "SHED_GATECRED_FC_GATEWAY": "SHED_NETPOL_GATEWAY",
    "SHED_GATECRED_FC_BRIDGE": "SHED_NETPOL_BRIDGE",
    "SHED_GATECRED_FC_SSH_PORT": "SHED_NETPOL_SSH_PORT",
    "SHED_GATECRED_FC_HTTPS_PORT": "SHED_NETPOL_HTTPS_PORT",
    "SHED_GATECRED_FC_IMAGE": "SHED_NETPOL_IMAGE",
    "SHED_GATECRED_FC_LAUNCHER": "SHED_GATED_LAUNCHER",
}
FC_OPTIONAL = ("SHED_GATECRED_FC_LAUNCHER",)
VZ_VARS = {
    "SHED_GATECRED_VZ_SERVER": "SHED_VZGATED_SERVER",
    "SHED_GATECRED_VZ_PRIVATE_ROOT": "SHED_VZGATED_PRIVATE_ROOT",
    "SHED_GATECRED_VZ_PIDFILE": "SHED_VZGATED_PIDFILE",
    "SHED_GATECRED_VZ_BINARY": "SHED_VZGATED_BINARY",
    "SHED_GATECRED_VZ_CONFIG": "SHED_VZGATED_CONFIG",
    "SHED_GATECRED_VZ_STATE_DIR": "SHED_VZGATED_STATE_DIR",
    "SHED_GATECRED_VZ_SOCKET_DIR": "SHED_VZGATED_SOCKET_DIR",
    "SHED_GATECRED_VZ_HTTPS_PORT": "SHED_VZGATED_HTTPS_PORT",
    "SHED_GATECRED_VZ_SSH_PORT": "SHED_VZGATED_SSH_PORT",
    "SHED_GATECRED_VZ_LOG_PATH": "SHED_VZGATED_LOG_PATH",
    "SHED_GATECRED_VZ_IMAGE": "SHED_VZGATED_IMAGE",
}
VZ_OPTIONAL: tuple[str, ...] = ()
BACKENDS = ("fc", "vz")


def _vars(backend: str) -> tuple[dict, tuple]:
    if backend == "fc":
        return FC_VARS, FC_OPTIONAL
    if backend == "vz":
        return VZ_VARS, VZ_OPTIONAL
    raise ValueError(f"backend {backend!r}: fc or vz")


def required(backend: str) -> list[str]:
    names, optional = _vars(backend)
    p = f"SHED_GATECRED_{backend.upper()}_"
    return [k for k in names if k not in optional] + [p + "UPSTREAM", p + "UPSTREAM_DIR"]


def missing_settings(backend: str, env: Mapping[str, str] = os.environ) -> list[str]:
    return [k for k in required(backend) if not env.get(k, "").strip()]


def configured(env: Mapping[str, str] = os.environ) -> list[str]:
    """The backends whose required variables are all set."""
    return [b for b in BACKENDS if not missing_settings(b, env)]


def requested_controls(env: Mapping[str, str] = os.environ) -> frozenset:
    """The negative controls SHED_GATECRED_NEGATIVE_CONTROL names (any
    name: target_from_env refuses one it does not know)."""
    return frozenset(c.strip() for c in env.get("SHED_GATECRED_NEGATIVE_CONTROL", "").split(",") if c.strip())


def mapped_env(backend: str, env: Mapping[str, str] = os.environ) -> dict[str, str]:
    """This suite's variables under the gated suite's names, with the
    gated shed's rule set this suite's own. Nothing else is carried over:
    the gated suites' own variables in the environment are never read."""
    names, _ = _vars(backend)
    out = {theirs: env[ours] for ours, theirs in names.items() if env.get(ours, "").strip()}
    out["SHED_GATED_RULES" if backend == "fc" else "SHED_VZGATED_RULES"] = RULE_SET
    return out


@dataclass(frozen=True)
class Upstream:
    """The fake upstream: its address and port on the server's host, and
    its state directory there."""

    addr: str
    port: int
    dir: str

    @property
    def target(self) -> str:
        return f"{self.addr}:{self.port}"

    def path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    @property
    def token_file(self) -> str:
        return self.path("token")

    @property
    def model_key_file(self) -> str:
        return self.path("model-key")

    @property
    def ca_file(self) -> str:
        return self.path("ca.pem")

    @property
    def received_file(self) -> str:
        return self.path("received.jsonl")

    @property
    def requests_file(self) -> str:
        return self.path("requests.jsonl")


def parse_upstream(value: str, directory: str, key: str = "UPSTREAM") -> Upstream:
    """`a.b.c.d:port` (IPv4, not loopback or unspecified, a high port) and
    an absolute directory."""
    host, sep, port = value.strip().rpartition(":")
    try:
        addr = ipaddress.IPv4Address(host)
    except ValueError:
        raise ValueError(f"{key}={value!r} is not an IPv4 address and port") from None
    if not sep or not port.isdigit() or not 1024 < int(port) < 65536:
        raise ValueError(f"{key}={value!r}: the port must be a high port")
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        raise ValueError(f"{key}={value!r}: the fake upstream listens on the host's own non-loopback address")
    d = directory.strip()
    if not d.startswith("/") or os.path.normpath(d) in G.SHARED_ROOTS:
        raise ValueError(f"{key}_DIR={directory!r} is not an absolute directory of the fake upstream's own")
    return Upstream(str(addr), int(port), os.path.normpath(d))


@dataclass(frozen=True)
class Target:
    backend: str
    upstream: Upstream
    fc: Optional[G.GatedTarget] = None
    vz: Optional[object] = None  # vzgated.VzTarget
    controls: frozenset = frozenset()
    control_verdict: Optional[str] = None

    @property
    def image(self) -> str:
        return self.fc.image if self.fc else self.vz.image  # type: ignore[union-attr]

    @property
    def private_root(self) -> str:
        return self.fc.private_root if self.fc else self.vz.private_root  # type: ignore[union-attr]


def target_from_env(backend: str, env: Mapping[str, str] = os.environ, account_home: Optional[str] = None) -> Target:
    """The backend's target (ValueError naming what is missing or refused),
    checked by the gated suite's own code."""
    missing = missing_settings(backend, env)
    if missing:
        raise ValueError(f"unset: {', '.join(missing)}")
    p = f"SHED_GATECRED_{backend.upper()}_"
    up = parse_upstream(env[p + "UPSTREAM"], env[p + "UPSTREAM_DIR"], p + "UPSTREAM")
    controls = requested_controls(env)
    bad = controls - set(CONTROLS)
    if bad:
        raise ValueError(f"SHED_GATECRED_NEGATIVE_CONTROL names {sorted(bad)}; known: {', '.join(CONTROLS)}")
    verdict = env.get("SHED_GATECRED_CONTROL_VERDICT", "").strip() or None
    m = mapped_env(backend, env)
    if backend == "fc":
        t = G.target_from_env(m)
        if _under(up.dir, t.private_root) or up.dir == t.private_root:
            raise ValueError(f"{p}UPSTREAM_DIR={up.dir} is under the server's private root {t.private_root}: "
                             f"the sweeps read the server's directories, and the fake's holds the values")
        return Target(backend, up, fc=t, controls=controls, control_verdict=verdict)
    from . import vzgated as VG

    t = VG.target_from_env(m, account_home=account_home)
    if not _under(up.dir, t.private_root):
        raise ValueError(f"{p}UPSTREAM_DIR={up.dir} is not under the scratch root {t.private_root}")
    for d in (t.state_dir, t.socket_dir):
        if up.dir == d or _under(up.dir, d) or _under(d, up.dir):
            raise ValueError(f"{p}UPSTREAM_DIR={up.dir} overlaps the server's directory {d}")
    return Target(backend, up, vz=t, controls=controls, control_verdict=verdict)


def _under(path: str, root: str) -> bool:
    p, r = os.path.normpath(path), os.path.normpath(root)
    return p != r and p.startswith(r.rstrip("/") + "/")


def swept_dirs_problem(upstream_dir: str, swept: Iterable[str],
                       what: str = "the fake upstream's directory") -> Optional[str]:
    """The fake's directory (or what: the account service's control
    directory) holds the values by design: it must lie in no directory the
    host sweeps read, and hold none."""
    for d in swept:
        if not d:
            continue
        if upstream_dir == os.path.normpath(d) or _under(upstream_dir, d) or _under(d, upstream_dir):
            return f"{what} {upstream_dir} overlaps the swept directory {d}"
    return None


# --- the reference source ---------------------------------------------------------


def host_map_arg(m: Mapping[str, str] = HOST_MAP) -> str:
    return ",".join(f"{k}={v}" for k, v in m.items())


def gate_flags(token_file: str, model_key_file: str, *, versions: Optional[str] = None,
               login: str = LOGIN, model_variable: str = MODEL_VAR,
               host_map: Mapping[str, str] = HOST_MAP) -> list[str]:
    """The reference source's flags (plan 045 C3 P-E) for the suite's two
    gate credentials, appended to `delivery.refsource_argv`'s: the GitHub
    token (`github`, with hosts.yml and the git config) and the model key
    (`anthropic-api-key`), every host mapped to the fake's names. `versions`
    is `--versions` (None: the source's default, 2 and 3; `none`: no header,
    a v2-only source)."""
    for p in (token_file, model_key_file):
        if not os.path.isabs(p):
            raise ValueError(f"{p!r} is not an absolute path")
    argv = ["--gate-github-token-file", token_file, "--gate-github-login", login,
            "--gate-model-key-file", model_key_file, "--gate-model-variable", model_variable,
            "--gate-host-map", host_map_arg(host_map)]
    if versions is not None:
        argv += ["--versions", versions]
    return argv


# --- the server config ---------------------------------------------------------------


def rule_set(hosts: Iterable[str] = TEST_HOSTS) -> dict:
    """The gatecred rule set: every test host (443), so no credential has
    a host not allowed."""
    return {"allow": [{"host": h} for h in hosts]}


def gate_test_hosts(upstream: Upstream, hosts: Iterable[str] = TEST_HOSTS) -> dict[str, str]:
    return {h: upstream.target for h in hosts}


def network_block(ca_pem: str, upstream: Upstream, no_substitution: bool = False,
                  gate_user: Optional[str] = None) -> dict:
    """The server config's `network` additions: the rule set, the gate's
    test block, and (Firecracker) the gate's own user. No network.gate.audit:
    that is the audit mode (a gated shed reaches every public host), and the
    gate's audit file, a host sweep, is written in any mode."""
    test: dict = {"roots": ca_pem, "hosts": gate_test_hosts(upstream)}
    if no_substitution:
        test["no_substitution"] = True
    gate: dict = {"test": test}
    if gate_user:
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", gate_user) or gate_user == DEFAULT_GATE_USER:
            raise ValueError(f"gate user {gate_user!r}: a user of the scratch server's own, not {DEFAULT_GATE_USER}")
        gate["user"] = gate_user
    return {"rule_sets": {RULE_SET: rule_set()}, "gate": gate}


def network_yaml(ca_pem: str, upstream: Upstream, gate_user: Optional[str] = None,
                 refresh: Optional[str] = None) -> str:
    """The block to merge into the server's config; with refresh, also
    `delivery.refresh_interval` (plan 048: the account service's cases run
    the server at 1m, the shortest the config takes)."""
    doc: dict = {"network": network_block(ca_pem, upstream, gate_user=gate_user)}
    head = "# Merge into the server config's network block (plan 045 C5; a gatetest build only)"
    if refresh is not None:
        seconds = parse_duration(refresh)
        if seconds is None or not REFRESH_MIN_S <= seconds <= REFRESH_MAX_S:
            raise ValueError(f"--refresh {refresh!r}: a duration from 1m to 60m (delivery.refresh_interval)")
        doc["delivery"] = {"refresh_interval": refresh}
        head += ", and its delivery block (plan 048)"
    return head + ".\n" + yaml.safe_dump(doc, sort_keys=False)


# delivery.refresh_interval (internal/config: default 10m, from 1m to 60m).
REFRESH_DEFAULT_S = 600.0
REFRESH_MIN_S, REFRESH_MAX_S = 60.0, 3600.0
# The two-letter units first: `ms` must not be read as `m` then a stray `s`.
_DURATION_PART = re.compile(r"([0-9]+(?:\.[0-9]+)?)(ms|us|\u00b5s|\u03bcs|ns|h|m|s)")
_DURATION_UNIT = {"h": 3600.0, "m": 60.0, "s": 1.0, "ms": 1e-3, "us": 1e-6, "\u00b5s": 1e-6, "\u03bcs": 1e-6,
                  "ns": 1e-9}


def parse_duration(text) -> Optional[float]:
    """A Go duration (`1m`, `90s`, `1m30s`, with an optional sign: `+1m`,
    `-1m`) in seconds; None when text is not one. A bare 0 is zero. A
    negative one is a duration: the callers' range checks refuse it."""
    t = str(text).strip()
    sign = 1.0
    if t.startswith(("+", "-")):
        sign, t = (-1.0 if t[0] == "-" else 1.0), t[1:]
    if t == "0":
        return 0.0
    if not t or _DURATION_PART.sub("", t):
        return None
    return sign * sum(float(n) * _DURATION_UNIT[u] for n, u in _DURATION_PART.findall(t))


def refresh_interval(config_text: str) -> float:
    """The server's delivery.refresh_interval in seconds, as the server
    reads it: unset or zero is the default (10m). ValueError for one the
    server would refuse."""
    doc = yaml.safe_load(config_text) or {}
    raw = (doc.get("delivery") or {}).get("refresh_interval")
    if raw is None:
        return REFRESH_DEFAULT_S
    seconds = parse_duration(raw)
    if seconds is None:
        raise ValueError(f"delivery.refresh_interval {raw!r} is not a duration")
    if seconds == 0:
        return REFRESH_DEFAULT_S
    if not REFRESH_MIN_S <= seconds <= REFRESH_MAX_S:
        raise ValueError(f"delivery.refresh_interval {raw!r} is outside 1m to 60m (the server refuses it)")
    return seconds


# The gate's user when network.gate.user is unset: shared by every
# Firecracker server on a host (the dev and the installed server's gates
# run as it).
DEFAULT_GATE_USER = "shed-gate"


def gate_user_problem(gate_user: str, uid: Optional[int], gates: Iterable, gateway: str) -> Optional[str]:
    """[fc] Why the scratch server's gate does not run as a user of its own
    (None when it does). A gatetest build's exception for the fake upstream
    (gate_egress, `meta skuid <gate uid>`) applies to every process of the
    gate's user on the host, so that user must be the scratch server's
    alone: not the default (every other server's gate runs as it), not
    root, an existing user, no other server's gate (listening elsewhere)
    running as it, and the scratch gate, when it runs, running as it.
    gates: every shed-gate on the host (fixtures/gated.py GateProcess)."""
    if not gate_user or gate_user == DEFAULT_GATE_USER:
        return (f"network.gate.user is {gate_user or 'unset'} ({DEFAULT_GATE_USER}, shared with every server's gate "
                "on the host): the fake upstream's exception would let their gates reach it; give the scratch "
                "server a gate user of its own (README, credentials at the gate)")
    if uid is None:
        return f"the gate user {gate_user} does not exist on the host"
    if uid == 0:
        return f"the gate user {gate_user} is root"
    for g in gates:
        on_ours = getattr(g, "listen", None) == gateway
        if not on_ours and g.user in (gate_user, str(uid)):
            return f"another server's gate (pid {g.pid}, on {g.listen}) runs as {gate_user}: it is not the scratch server's own"
        if on_ours and g.user not in (gate_user, str(uid)):
            return f"the scratch server's gate (pid {g.pid}) runs as {g.user}, not {gate_user}"
    return None


def _pem_blocks(text: str) -> list[str]:
    return [b.strip() for b in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text or "", re.S)]


def config_problems(config_text: str, ca_pem: str, upstream: Upstream, roots_file_text: Optional[str] = None) -> list[str]:
    """What the server's config lacks for this suite: network.gate.test's
    roots must hold the fake's CA (inline, or the file it names, read by
    the caller as roots_file_text), its hosts must map every name to the
    fake's address and port, the gatecred rule set must allow every name,
    and the gate must not be in audit mode (network.gate.audit: a gated shed
    would reach every public host, so the suite's gated sheds would not be
    enforced; the gate's audit file, a host sweep, is written in any mode)."""
    try:
        doc = yaml.safe_load(config_text) or {}
    except yaml.YAMLError as e:
        return [f"the config does not parse: {e}"]
    net = doc.get("network") or {}
    gate = net.get("gate") or {}
    test = gate.get("test") or {}
    out = []
    if not test:
        return ["the config has no network.gate.test block (python -m fixtures.gatecred server-config)"]
    roots = test.get("roots") or ""
    blocks = _pem_blocks(roots) or _pem_blocks(roots_file_text or "")
    want = _pem_blocks(ca_pem)
    if not want:
        out.append("the fake upstream's CA file holds no certificate")
    elif not set(want) <= set(blocks):
        out.append("network.gate.test.roots does not hold the fake upstream's CA (made again since the config was written?)")
    hosts = {str(k).lower().rstrip("."): str(v) for k, v in (test.get("hosts") or {}).items()}
    wrong = sorted(h for h in TEST_HOSTS if hosts.get(h) != upstream.target)
    if wrong:
        out.append(f"network.gate.test.hosts does not map {wrong} to {upstream.target}")
    if test.get("no_substitution"):
        out.append("network.gate.test.no_substitution is on: only the negative control's own copy may set it")
    rs = (net.get("rule_sets") or {}).get(RULE_SET) or {}
    allowed = {str(e.get("host", "")).lower() for e in rs.get("allow") or [] if isinstance(e, Mapping)}
    lacking = sorted(set(TEST_HOSTS) - allowed)
    if lacking:
        out.append(f"the rule set {RULE_SET!r} does not allow {lacking}")
    if gate.get("audit"):
        out.append("network.gate.audit is on: the audit mode lets a gated shed reach every public host, so the "
                   "suite's gated sheds would not be enforced (the gate's audit file is written without it)")
    return out


def with_no_substitution(config_text: str) -> str:
    """The negative control's copy of the config: network.gate.test.
    no_substitution on (plan 045 P-F), nothing else changed."""
    doc = yaml.safe_load(config_text) or {}
    test = (((doc.setdefault("network", {}) or {}).setdefault("gate", {}) or {}).setdefault("test", {}))
    if not isinstance(test, dict) or not test:
        raise ValueError("the config has no network.gate.test block to add no_substitution to")
    test["no_substitution"] = True
    return yaml.safe_dump(doc, sort_keys=False)


# --- the guest -------------------------------------------------------------------------

# Prints only fixed words, counts, HTTP codes and a value of the
# placeholder's shape (checked in the guest: a real value is never printed,
# whatever the shed holds). $1 is the run's tag.
_PREAMBLE = r'''
set -u
export GIT_TERMINAL_PROMPT=0
RUN=$1
is_ph() { printf '%s' "$1" | grep -qE '^shedgate_[a-z2-7]{32}$'; }
tok=$(sed -n 's/^[[:space:]]*oauth_token:[[:space:]]*//p' ~/.config/gh/hosts.yml 2>/dev/null | head -n 1 | tr -d '\r' | tr -d "\"'")
key=${ANTHROPIC_API_KEY-}
if [ -z "$key" ] && [ -f ~/.config/environment.d/50-shed-delivery.conf ]; then
  key=$(sed -n 's/^ANTHROPIC_API_KEY=//p' ~/.config/environment.d/50-shed-delivery.conf | head -n 1 | tr -d '\r' | tr -d "\"'")
fi
if is_ph "$tok"; then echo "PLACEHOLDER github $tok"; elif [ -n "$tok" ]; then echo "PLACEHOLDER github not-a-placeholder"; else echo "PLACEHOLDER github none"; fi
if is_ph "$key"; then echo "PLACEHOLDER anthropic-api-key $key"; elif [ -n "$key" ]; then echo "PLACEHOLDER anthropic-api-key not-a-placeholder"; else echo "PLACEHOLDER anthropic-api-key none"; fi
detail() { tail -n 2 "$1" 2>/dev/null | tr -c '[:print:]\n' '?' | sed "s/^/DETAIL $2 /"; }
api() {
  k=; [ "${GC_CURL_INSECURE-}" = 1 ] && k=-k
  code=$(curl -sS $k -o /dev/null -w '%{http_code}' --max-time 30 -H "Authorization: token $tok" https://__API__/user 2>/tmp/gc.api.err) || true
  echo "STEP api ${code:-000}"
}
'''

FLOW_SCRIPT = _PREAMBLE + r'''
W=~/gatecred-$RUN
rm -rf "$W"
if git clone -q https://__GIT__/__REPO__ "$W" >/dev/null 2>/tmp/gc.clone.err; then echo "STEP clone ok"; else echo "STEP clone fail"; detail /tmp/gc.clone.err clone; fi
if cd "$W" 2>/dev/null; then
  echo "$RUN" > gatecred.txt
  git add gatecred.txt
  if git -c user.name=itest -c user.email=itest@example.test commit -q -m "gatecred $RUN" >/dev/null 2>/tmp/gc.commit.err; then echo "STEP commit ok"; else echo "STEP commit fail"; detail /tmp/gc.commit.err commit; fi
  if git push -q origin "HEAD:refs/heads/gatecred-$RUN" >/dev/null 2>/tmp/gc.push.err; then echo "STEP push ok"; else echo "STEP push fail"; detail /tmp/gc.push.err push; fi
  cd ~
else
  echo "STEP commit fail"; echo "STEP push fail"
fi
api
out=$(curl -sS -N --max-time 60 -H "x-api-key: $key" -H 'anthropic-version: 2023-06-01' -H 'content-type: application/json' \
  --data '{"model":"fake","max_tokens":8,"stream":true,"messages":[{"role":"user","content":"hi"}]}' \
  -w '\nHTTP %{http_code}\n' https://__MODEL__/v1/messages 2>/tmp/gc.model.err)
echo "STEP model $(printf '%s\n' "$out" | sed -n 's/^HTTP //p' | tail -n 1)"
echo "STEP model_deltas $(printf '%s\n' "$out" | grep -c '^event: content_block_delta')"
echo "STEP model_stop $(printf '%s\n' "$out" | grep -c '^event: message_stop')"
echo "FLOW-DONE"
'''

API_SCRIPT = _PREAMBLE + r'''
api
echo "FLOW-DONE"
'''

# One git request to the changed binding's host with github's placeholder
# as the Basic password (the user is the rule's), as git sends it: the
# gate swaps it only by the new rule.
CHANGED_SCRIPT = _PREAMBLE + r'''
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -u "__LOGIN__:$tok" "https://__CHANGED__/__REPO__/info/refs?service=git-upload-pack" 2>/tmp/gc.changed.err) || true
echo "STEP changed ${code:-000}"
echo "FLOW-DONE"
'''


def _fill(script: str) -> str:
    return (script.replace("__API__", API_HOST).replace("__GIT__", GIT_HOST)
            .replace("__REPO__", REPO).replace("__MODEL__", MODEL_HOST)
            .replace("__CHANGED__", CLONE_HOST).replace("__LOGIN__", LOGIN))


def flow_argv(run_tag: str) -> list[str]:
    """`shed exec <name> --` argv of the roadmap's flow: clone, commit,
    push, the API with the placeholder, a streamed model call."""
    if not re.fullmatch(r"[a-z0-9-]{1,40}", run_tag):
        raise ValueError(f"run tag {run_tag!r}")
    return ["bash", "-c", _fill(FLOW_SCRIPT), "gatecred", run_tag]


def changed_argv(run_tag: str) -> list[str]:
    """`shed exec <name> --` argv of the one request on the changed
    binding's rule (CHANGED_SCRIPT)."""
    if not re.fullmatch(r"[a-z0-9-]{1,40}", run_tag):
        raise ValueError(f"run tag {run_tag!r}")
    return ["bash", "-c", _fill(CHANGED_SCRIPT), "gatecred", run_tag]


def api_argv(run_tag: str, insecure: bool = False) -> list[str]:
    """The API request alone (a request still swapped). insecure: curl -k,
    for a shed whose credential bindings are gone (P13), where the gate
    passes the host through and the guest meets the fake's own
    certificate: the request then reaches the fake as the guest sent it."""
    if not re.fullmatch(r"[a-z0-9-]{1,40}", run_tag):
        raise ValueError(f"run tag {run_tag!r}")
    argv = ["bash", "-c", _fill(API_SCRIPT), "gatecred", run_tag]
    return ["env", "GC_CURL_INSECURE=1", *argv] if insecure else argv


@dataclass
class Flow:
    steps: dict
    placeholders: dict  # name -> placeholder, "none" or "not-a-placeholder"
    details: list
    done: bool

    def ok(self, full: bool = True) -> list[str]:
        """What failed (empty when the flow worked through the gate)."""
        want = {"api": "200"}
        if full:
            want.update(clone="ok", commit="ok", push="ok", model="200", model_deltas="3", model_stop="1")
        bad = [f"{k}={self.steps.get(k, '(missing)')}" for k, v in want.items() if self.steps.get(k) != v]
        if not self.done:
            bad.append("the flow did not finish")
        return bad


def parse_flow(text: str, redact_values: Sequence[str] = ()) -> Flow:
    """The flow's output; a line holding any of redact_values is dropped
    (it never should be: the guest prints no value)."""
    steps, phs, details, done = {}, {}, [], False
    for line in text.splitlines():
        if any(v and v in line for v in redact_values):
            details.append("[a line held a value: dropped]")
            continue
        f = line.split(" ")
        if f[0] == "STEP" and len(f) >= 2:
            steps[f[1]] = f[2] if len(f) > 2 else ""
        elif f[0] == "PLACEHOLDER" and len(f) == 3:
            v = f[2]
            phs[f[1]] = v if (PLACEHOLDER_RE.fullmatch(v) or v in ("none", "not-a-placeholder")) else "not-a-placeholder"
        elif f[0] == "DETAIL":
            details.append(" ".join(f[1:])[:300])
        elif f[0] == "FLOW-DONE":
            done = True
    return Flow(steps, phs, details, done)


# --- shed network show and the record ------------------------------------------------------


def gate_states(show: Mapping) -> dict[str, tuple[str, str]]:
    """`shed --json network show`'s gate credentials: name -> (state,
    reason)."""
    out = {}
    for c in show.get("gate_credentials") or []:
        if isinstance(c, Mapping) and c.get("name"):
            out[str(c["name"])] = (str(c.get("state", "")), str(c.get("reason", "") or ""))
    return out


def states_problem(got: Mapping[str, tuple[str, str]], state: str, reason: Optional[str] = None,
                   names: Sequence[str] = CREDENTIALS) -> Optional[str]:
    """None when every name is in state (and reason, when given)."""
    bad = []
    for n in names:
        s, r = got.get(n, ("(absent)", ""))
        if s != state or (reason is not None and r != reason):
            bad.append(f"{n}={s}" + (f"({r})" if r else ""))
    return f"want {state}" + (f" ({reason})" if reason else "") + f", got {', '.join(bad)}" if bad else None


def notice_lines(output: str, names: Sequence[str], mode: str) -> dict[str, bool]:
    """O2's create/provision notice (cmd/shed printPlaceholderNotice): for
    each name, whether a line says `Credential <name> is a placeholder only
    in this <mode> shed`."""
    lines = output.splitlines()
    return {n: any(f"Credential {n} is a placeholder only in this {mode} shed" in l for l in lines) for n in names}


def problem_codes(record: Mapping) -> list[str]:
    """The codes of a delivery record's last problems."""
    last = record.get("last") or {}
    return [str(p.get("code", "")) for p in last.get("problems") or [] if isinstance(p, Mapping)]


def log_credentials(line: Mapping) -> list[str]:
    """The credential names a network log line says the gate swapped into
    its request (the gate writes them comma-joined in `credential`)."""
    raw = line.get("credential") if isinstance(line, Mapping) else None
    return [n for n in str(raw).split(",") if n] if isinstance(raw, str) else []


def request_reasons(events: Iterable[Mapping], shed: str) -> list[str]:
    """The reasons of the reference source's requests for shed, in order."""
    return [str(e.get("reason", "")) for e in events if e.get("event") == "request" and e.get("shed") == shed]


def answers_since(events: Sequence[Mapping], shed: str, start: int) -> list[dict]:
    """The reference source's answers posted from event `start` on to a
    request for shed (made before start or after): a window in which no
    source answer may have supplied the values (G10's server-only and
    gate-only restarts)."""
    events = list(events)
    ids = {e.get("id") for e in events if e.get("event") == "request" and e.get("shed") == shed and e.get("id")}
    return [dict(e) for e in events[start:] if e.get("event") == "answer" and e.get("id") in ids]


def held_names(got: Mapping[str, tuple[str, str]]) -> list[str]:
    """The gate credentials `shed network show` says are held."""
    return sorted(n for n, (state, _) in got.items() if state == "held")


def delivery_steps(record: Mapping) -> dict[str, str]:
    """A delivery record's step states (stage1, clone, stage2, install)."""
    steps = record.get("steps") or {}
    return {k: str((v or {}).get("state", "")) for k, v in steps.items() if isinstance(v, Mapping)}


SETTLED_STEPS = ("done", "skipped", "failed")


# --- the fake upstream's running identity -------------------------------------------------

FAKE_EXE = "shed-fake-upstream"

# Run on the Firecracker host as root (`sudo -n python3 -c`, the port as
# argv[1]): every process listening on the TCP port, as JSON (pid, the real
# path of its executable, argv). No value is read: the fake's argv names
# its value files, never a value.
FAKE_LISTENERS_SOURCE = r'''
import json, os, re, subprocess, sys
port = sys.argv[1]
out = subprocess.run(["ss", "-Hltnp", "sport = :" + port], capture_output=True, text=True)
if out.returncode != 0:
    print(json.dumps({"error": "ss exited %d" % out.returncode})); sys.exit(0)
res = []
for pid in sorted({int(p) for p in re.findall(r"pid=(\d+)", out.stdout)}):
    try:
        exe = os.path.realpath("/proc/%d/exe" % pid)
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0")[:-1]]
    except OSError as e:
        print(json.dumps({"error": "pid %d: %s" % (pid, e.strerror)})); sys.exit(0)
    res.append({"pid": pid, "exe": exe, "argv": argv})
print(json.dumps({"listeners": res}))
'''


def fake_listeners_command(port: int) -> str:
    import shlex

    return "sudo -n python3 -c " + shlex.quote(FAKE_LISTENERS_SOURCE) + " " + str(int(port))


def parse_fake_listeners(text: str) -> tuple[Optional[list[dict]], Optional[str]]:
    """(listeners, None) or (None, why) from FAKE_LISTENERS_SOURCE's line."""
    for line in reversed((text or "").splitlines()):
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(doc, dict) and "listeners" in doc:
            return [p for p in doc["listeners"] if isinstance(p, dict)], None
        if isinstance(doc, dict) and "error" in doc:
            return None, str(doc["error"])
    return None, "no answer"


def go_flags(args: Sequence[str]) -> Optional[dict[str, str]]:
    """A Go flag set's string flags (`-x v`, `--x v`, `-x=v`, `--x=v`);
    None when an argument is not a flag or a flag has no value."""
    out: dict[str, str] = {}
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-") or a in ("-", "--"):
            return None
        name = a.lstrip("-")
        if "=" in name:
            k, v = name.split("=", 1)
            out[k] = v
            i += 1
            continue
        if i + 1 >= len(args):
            return None
        out[name] = args[i + 1]
        i += 2
    return out


def fake_identity_problem(listeners: Sequence[Mapping], upstream: "Upstream") -> Optional[str]:
    """Why what listens on the fake's port is not this suite's fake upstream
    (None when it is): exactly one process, running shed-fake-upstream
    `serve` with --dir, --listen, --token-file and --model-key-file naming
    the configured directory, address and value files (absolute paths,
    compared as given), and serving the shorthand's host when --git-hosts
    is given. Checked before any value file is written."""
    if len(listeners) != 1:
        pids = sorted(int(p.get("pid", 0)) for p in listeners)
        return f"{len(listeners)} processes listen on port {upstream.port} ({pids}), not one fake upstream"
    p = listeners[0]
    pid, exe = p.get("pid"), str(p.get("exe") or "")
    argv = [str(a) for a in p.get("argv") or []]
    if os.path.basename(exe) != FAKE_EXE:
        return f"pid {pid} on port {upstream.port} runs {exe or '(unknown)'}, not {FAKE_EXE}"
    if len(argv) < 2 or argv[1] != "serve":
        return f"pid {pid} is not `{FAKE_EXE} serve`"
    flags = go_flags(argv[2:])
    if flags is None:
        return f"pid {pid}'s arguments are not flags only"
    want = {"dir": upstream.dir, "listen": upstream.target, "token-file": upstream.token_file,
            "model-key-file": upstream.model_key_file}
    for k, v in want.items():
        got = flags.get(k)
        if got is None:
            return f"pid {pid} runs without --{k}"
        if k != "listen" and not os.path.isabs(got):
            return f"pid {pid}'s --{k} {got!r} is not an absolute path"
        if (got if k == "listen" else os.path.normpath(got)) != v:
            return f"pid {pid}'s --{k} is {got!r}, not {v!r}"
    hosts = flags.get("git-hosts")
    if hosts is not None and CLONE_HOST not in hosts.split(","):
        return f"pid {pid} serves git hosts {hosts!r}, without {CLONE_HOST} (the shorthand case's)"
    return None


# --- the server's own environment (P6) -----------------------------------------------------

# The guest paths of the P6 case: where git writes its trace (with the
# env file's variables, when a clone is given them) and where the seeded
# install hook writes its environment (fakeupstream.SeedHookEnvFile).
ENV_TRACE = "/home/shed/.gc-envtrace.json"
HOOK_ENV = "/home/shed/.gc-hook-env"
ENV_SENTINEL_VAR = "GC_ENV_SENTINEL"


def server_env_text(token_sentinel: str, sentinel: str) -> str:
    """The P6 case's env_file: a server-only GitHub token and a sentinel,
    and git's trace2 told to write both (GIT_TRACE2_ENV_VARS) to ENV_TRACE
    in the guest, so a clone given the server's environment records them
    there (the positive control) and one without it writes no trace."""
    for v in (token_sentinel, sentinel):
        if not re.fullmatch(r"[A-Za-z0-9_]{16,}", v):
            raise ValueError("a sentinel is word characters only, 16 or more")
    return (f"GITHUB_TOKEN={token_sentinel}\n{ENV_SENTINEL_VAR}={sentinel}\n"
            f"GIT_TRACE2_EVENT={ENV_TRACE}\nGIT_TRACE2_ENV_VARS={ENV_SENTINEL_VAR},GITHUB_TOKEN\n")


def with_env_file(config_text: str, path: str) -> str:
    """The P6 case's copy of the config: env_file set to path, nothing else
    changed."""
    if not os.path.isabs(path):
        raise ValueError(f"{path!r} is not an absolute path")
    doc = yaml.safe_load(config_text) or {}
    doc["env_file"] = path
    return yaml.safe_dump(doc, sort_keys=False)


def without_users(config_text: str, dev_user: str = "dev") -> str:
    """P13's first phase: the config with no user list, so every accepted
    key is the implicit user: the developer's keys and GitHub login (user
    dev, `identity.developer_users`) go back to auth.ssh beside any key
    source it still has, and every other user's key is dropped. Refused for
    a config with an account service, or one that would leave no key
    source (the developer's entry would stop working)."""
    doc = yaml.safe_load(config_text) or {}
    auth = doc.get("auth")
    if not isinstance(auth, dict) or not isinstance(auth.get("users"), dict):
        raise ValueError("the config has no auth.users")
    if auth.get("directory"):
        raise ValueError("the config takes its users from an account service")
    ssh = dict(auth.get("ssh") or {})
    dev = auth["users"].get(dev_user)
    if isinstance(dev, dict):
        keys = [str(k.get("key")) for k in dev.get("keys") or [] if isinstance(k, Mapping) and k.get("key")]
        if keys:
            ssh["authorized_keys"] = list(dict.fromkeys(list(ssh.get("authorized_keys") or []) + keys))
        if dev.get("github"):
            ssh["github_users"] = list(dict.fromkeys(list(ssh.get("github_users") or []) + [str(dev["github"])]))
    if not ssh.get("authorized_keys") and not ssh.get("github_users") and not ssh.get("authorized_keys_file"):
        raise ValueError(f"no key source would be left: the user list has no {dev_user!r} with a key or a GitHub "
                         f"login, and auth.ssh has none")
    auth["ssh"] = ssh
    del auth["users"]
    return yaml.safe_dump(doc, sort_keys=False)


# --- server mounts on an admin's gated shed (P6) ---------------------------------------------

GUEST_HOME = "/home/shed"


def server_mounts(config_text: str) -> dict[str, tuple[str, str]]:
    """The config's top-level `mounts:`: name -> (source, guest target),
    the target's `~` as the guest's home."""
    doc = yaml.safe_load(config_text) or {}
    out: dict[str, tuple[str, str]] = {}
    for name, m in (doc.get("mounts") or {}).items():
        if not isinstance(m, Mapping):
            continue
        target = str(m.get("target") or "")
        if target == "~" or target.startswith("~/"):
            target = GUEST_HOME + target[1:]
        if target:
            out[str(name)] = (str(m.get("source") or ""), os.path.normpath(target))
    return out


def mount_points(mountinfo: str) -> set[str]:
    """Every mount point of /proc/self/mountinfo (its fifth field, octal
    escapes decoded)."""
    out = set()
    for line in mountinfo.splitlines():
        f = line.split(" ")
        if len(f) > 4:
            out.add(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), f[4]))
    return out


def mounts_problem(selection, names: Sequence[str] = ()) -> Optional[str]:
    """Why a shed record's stored `mounts` is not exactly names (none when
    empty): `{"mode": "selected", "names": [...]}` (mode all, or none
    stored, gives every server mount)."""
    if not isinstance(selection, Mapping):
        return f"no stored mount selection ({selection!r}): a shed with none stored gets every server mount"
    got = sorted(selection.get("names") or [])
    if selection.get("mode") != "selected" or got != sorted(names):
        return f"the stored mounts are {dict(selection)}, not {{'mode': 'selected', 'names': {sorted(names)}}}"
    return None


DELIVERY_PATHS = (HOSTS_YML, GIT_CONFIG, ENV_FILE, "/home/shed/.gitconfig", "/home/shed/.docker/config.json")


def pick_mount(mounts: Mapping[str, tuple[str, str]],
               exists: Optional[Mapping[str, Optional[bool]]] = None) -> Optional[str]:
    """A mount to name on a gated shed: the first by name whose target
    neither holds nor is under a delivery path (a mount there is another
    file system, which the delivery writer refuses), else the first. With
    exists (each mount's name to whether its source directory exists on the
    server's host), only a mount whose source exists is picked: one whose
    source is absent is skipped by the server, so naming it would prove
    nothing. None: no mount qualifies."""
    def clear(t: str) -> bool:
        return not any(p == t or p.startswith(t + "/") or t.startswith(p + "/") for p in DELIVERY_PATHS)
    names = sorted(n for n in mounts if exists is None or exists.get(n) is True)
    return next((n for n in names if clear(mounts[n][1])), names[0] if names else None)


def unknown_mount_sources(exists: Mapping[str, Optional[bool]]) -> list[str]:
    """The mounts whose source could not be checked on the host (None):
    the case cannot tell a skipped mount from a missing one, so it fails."""
    return sorted(n for n, e in exists.items() if e is None)


# --- the fake upstream's files -----------------------------------------------------------


def parse_jsonl(text: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        try:
            v = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(v, dict):
            out.append(v)
    return out


def received_ok(entries: Sequence[Mapping], value: str, kinds: Iterable[str]) -> list[str]:
    """The positive control: the kinds (basic, token, bearer, x-api-key)
    value was not received in with outcome ok (empty: all). It returns
    kinds, never a value."""
    got = {str(e.get("kind")) for e in entries if e.get("value") == value and e.get("outcome") == "ok"}
    return [k for k in kinds if k not in got]


def outcomes_since(entries: Sequence[Mapping], start: int, route: Optional[str] = None) -> list[str]:
    """The outcomes of the fake's requests logged after the first start
    entries."""
    return [str(e.get("outcome", "")) for e in entries[start:] if route is None or e.get("route") == route]


# --- values -------------------------------------------------------------------------------


def new_values() -> dict[str, str]:
    """A fresh pair of test values (letters and digits, 33 bytes: inside
    P5's 16 to 1,024 of [A-Za-z0-9._~+/=-], neither inside the other)."""
    from . import delivery as dl

    while True:
        v = {GITHUB: dl.new_sentinel(), MODEL: dl.new_sentinel()}
        if v[GITHUB] not in v[MODEL] and v[MODEL] not in v[GITHUB]:
            return v


def new_marker() -> str:
    """A fresh string in the placeholder's format (G3), for the guest
    search's planted positive controls: not a placeholder any shed holds."""
    import secrets

    return "shedgate_" + "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(32))


# --- the negative control ----------------------------------------------------------------

LEAK_SHOWN = "NEGATIVE CONTROL: LEAK SHOWN"
INVALID = "NEGATIVE CONTROL: INVALID"


def control_verdict(baseline_hits: Optional[int], control_hits: Optional[int], problems: Sequence[str] = (),
                    control: str = "substitution") -> tuple[str, dict]:
    """M12 (plan 045 P-F), judged by the transition: with the switch off the
    search found the sentinel 0 times, with it on more than 0. Anything
    else (a search that did not finish, a baseline that found it, a control
    that did not) is INVALID. The first line, and the verdict file's body."""
    valid = baseline_hits == 0 and control_hits is not None and control_hits > 0 and not problems
    first = LEAK_SHOWN if valid else INVALID
    return first, {"control": control, "leak_shown": valid, "baseline_hits": baseline_hits,
                   "control_hits": control_hits, "problems": list(problems)}


# --- alice's delivery machine ---------------------------------------------------------------


@dataclass
class SourceSetup:
    """alice's delivery machine for a run: what the reference source
    connects as, and how to start one with this suite's gate flags."""

    ident: object      # delivery.SourceIdentity
    machine: object    # busclient.FakeMachine
    work: str
    token_file: str
    model_key_file: str
    n: int = 0

    def start(self, *, gate: bool = True, versions: Optional[str] = None, label: str = "source",
              wait: bool = True, host_map: Mapping[str, str] = HOST_MAP):
        """The reference source as alice's delivery machine, answering an
        empty canned answer plus (gate=True) this suite's two gate
        credentials from token_file and model_key_file, their hosts mapped
        by host_map."""
        from pathlib import Path

        from . import delivery as dl

        self.n += 1
        lbl = f"{self.n:03d}-{label}"
        items = Path(self.work) / f"{lbl}.items.json"
        items.write_text(json.dumps(dl.canned([], ())), encoding="utf-8")
        items.chmod(0o600)
        argv = dl.refsource_argv(dl.ref_source_binary(), self.ident, items_file=str(items))
        if gate:
            argv += gate_flags(self.token_file, self.model_key_file, versions=versions, host_map=host_map)
        elif versions is not None:
            argv += ["--versions", versions]
        src = dl.RefSource(argv, Path(self.work), label=lbl)
        if wait:
            try:
                src.wait_stream()
            except BaseException:
                src.stop()
                raise
        return src


def write_private(path: str, text: str) -> None:
    """Write a 0600 file (created 0600: the value is never readable by
    another user, not even for a moment)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, 0o600)


@contextmanager
def alice_source(users, ssh_host: Optional[str], work: str, values: Mapping[str, str], *,
                 who=None, tag: str = "gatecred",
                 after_bind: Optional[Callable[[], None]] = None) -> Iterator[SourceSetup]:
    """alice's delivery machine (as test_delivery.py makes it): a
    credentials certificate, a fake machine bound as her source, the
    server's endpoint on loopback (an ssh forward for a remote server), and
    the value files the reference source reads (values: github, model).
    Her source goes back to her default machine afterwards. `who` makes it
    another user's (anything with user, host, api() and enrol(), as
    identity.Identity has). after_bind runs as soon as the binding route
    has answered, before anything else (the hosted hand-off reads the
    API's states there)."""
    from pathlib import Path
    import uuid

    from . import delivery as dl
    from .busclient import FakeMachine, ensure_source, rest_source
    alice = who if who is not None else users.alice
    os.makedirs(work, mode=0o700, exist_ok=True)
    certs = Path(work) / "certs"
    certs.mkdir(mode=0o700, exist_ok=True)
    ns = f"itest-gc-{uuid.uuid4().hex[:8]}"
    api = alice.api()
    cert = alice.enrol("credentials", certs / "machine")
    machine = FakeMachine(alice.user, alice.host, cert, tag=tag)
    default = FakeMachine(alice.user, alice.host, cert)
    token_file, key_file = os.path.join(work, "github-token"), os.path.join(work, "model-key")
    write_private(token_file, values[GITHUB])
    write_private(key_file, values[MODEL])
    try:
        ensure_source(api, machine, ns)
        if after_bind is not None:
            after_bind()
        with dl.loopback_endpoint(cert.https_port, cert.pin, ssh_host) as url:
            ca = dl.write_ca(Path(work) / "server-ca.pem", alice.host, cert.https_port, cert.pin)
            ident = dl.SourceIdentity(url=url, ca_file=str(ca), cert_file=str(cert.cert_path),
                                      key_file=str(cert.key_path), machine_id=machine.id, machine_name=machine.name)
            yield SourceSetup(ident=ident, machine=machine, work=work, token_file=token_file, model_key_file=key_file)
    finally:
        try:
            rest_source(alice.api(), default, ns)
        finally:
            for f in (token_file, key_file):
                try:
                    os.unlink(f)
                except FileNotFoundError:
                    pass


# --- the host sweeps' counts -------------------------------------------------------------
#
# Lines holding any needle, per file, on the server's host as root. The
# needles go on standard input and reach grep through a pipe (`-f <(...)`,
# printf being bash's builtin): never in an argument (the ssh command line,
# sudo's log, a process listing) nor in a file. Bash 3.2 suffices (no
# mapfile), as on a Mac.

COUNT_SCRIPT = r"""set -u
needles=()
while IFS= read -r x || [ -n "$x" ]; do needles+=("$x"); done
[ "${#needles[@]}" -ge 1 ] || { echo "no needles arrived" >&2; exit 6; }
for x in "${needles[@]}"; do [ -n "$x" ] || { echo "an empty needle" >&2; exit 6; }; done
pats() { printf '%s\n' "${needles[@]}"; }
for f in "$@"; do
  if [ -f "$f" ]; then
    c=$(grep -acF -f <(pats) -- "$f"); rc=$?
    if [ "$rc" -le 1 ]; then echo "COUNT ${c:-0} $f"; else echo "UNREADABLE $f"; fi
  else
    echo "ABSENT $f"
  fi
done
echo COUNT-DONE
"""


def count_command(files: Sequence[str], sudo: bool = True) -> str:
    """The command counting, in each file, the lines that hold a needle
    (`count_input` on its standard input); no needle is in it."""
    import shlex

    if not files:
        raise ValueError("nothing to count in")
    return (("sudo -n " if sudo else "") + "bash -c " + shlex.quote(COUNT_SCRIPT) + " _ "
            + " ".join(shlex.quote(f) for f in files))


def count_input(needles: Sequence[str]) -> str:
    if not needles:
        raise ValueError("no needles")
    for n in needles:
        if not n or "\n" in n or "\r" in n:
            raise ValueError("a needle is empty or holds a line break")
    return "".join(f"{n}\n" for n in needles)


def parse_counts(stdout: str, files: Sequence[str]) -> Optional[dict[str, Optional[int]]]:
    """count_command's counts per file (None: absent or unreadable); None
    when it did not finish."""
    lines = (stdout or "").splitlines()
    if "COUNT-DONE" not in lines:
        return None
    got: dict[str, Optional[int]] = {f: None for f in files}
    for line in lines:
        tag, _, rest = line.partition(" ")
        if tag == "COUNT":
            n, _, f = rest.partition(" ")
            if f in got and n.isdigit():
                got[f] = int(n)
    return got


# --- the account service as the source (plan 048 §5.3) -------------------------------------
#
# The hosted cases (`test_gate_credentials.py` section 7) run under the
# directory source: the server's users come from the reference account
# service (`bin/test/shed-directory-ref`) on the server's host, started by
# `fixtures.pubrules start` (its control directory `<dir>/control`, its
# standard error `<dir>/service.err`: SHED_ITEST_DIRECTORY_CONTROL and
# SHED_ITEST_DIRECTORY_LOG, paths on that host). alice is a person there,
# answered by the service: her entry in `deliveries.json` carries the run's
# synthetic values, as items and as gate credentials. The control directory
# holds values by design, so it must be private (0700, not a link) and lie
# outside every directory the host sweeps read (`HostedControl`).

HOSTED_SOURCE = {"kind": "service"}
# A shed's permanent id, as a request names it (the reference service logs
# it, refserver DeliveryRequestLine: lowercase letters and digits).
SHED_ID_RE = re.compile(r"[a-z0-9]+")


def hosted_config_problems(config_text: str) -> list[str]:
    """What the server's config lacks for the hosted cases: its users from
    an account service (auth.directory, fixtures.pubrules auth-block) and a
    delivery.refresh_interval the server takes."""
    try:
        doc = yaml.safe_load(config_text) or {}
    except yaml.YAMLError as e:
        return [f"the config does not parse: {e}"]
    out = []
    directory = (doc.get("auth") or {}).get("directory") if isinstance(doc.get("auth"), Mapping) else None
    if not isinstance(directory, Mapping) or not directory.get("url"):
        out.append("the config has no auth.directory: its users do not come from an account service "
                   "(python -m fixtures.pubrules auth-block)")
    try:
        refresh_interval(config_text)
    except ValueError as e:
        out.append(str(e))
    return out


def _wire_fingerprint(kind: str, content: bytes) -> str:
    """The reference source's fingerprint (refsource gate.go fingerprint)."""
    import hashlib

    return "ref-" + hashlib.sha256(kind.encode() + b"\x00" + content).hexdigest()[:24]


def _file_item(name: str, provider: str, path: str, content: str) -> dict:
    import base64

    data = content.encode()
    return {"name": name, "provider": provider, "kind": "file", "stage": 1, "base": "home", "path": path,
            "mode": "0600", "content": base64.b64encode(data).decode("ascii"),
            "fingerprint": _wire_fingerprint("file", data)}


def gate_rules(name: str, host_map: Mapping[str, str] = HOST_MAP, login: str = LOGIN) -> list[dict]:
    """A credential's rules as the reference source writes them (refsource
    gate.go builtins), every host through host_map."""
    h = lambda x: host_map.get(x, x)  # noqa: E731
    if name == GITHUB:
        return ([{"host": h(x), "header": "Authorization", "scheme": "basic", "username": login}
                 for x in ("github.com", "gist.github.com")]
                + [{"host": h(x), "header": "Authorization", "scheme": "bearer"}
                   for x in ("api.github.com", "codeload.github.com", "uploads.github.com")])
    if name == MODEL:
        return [{"host": h("api.anthropic.com"), "header": "x-api-key", "scheme": "raw"}]
    raise ValueError(f"no rules for {name!r}")


# test_hosted_binding_changed's new binding: github's rules plus a basic
# rule on github.com, a host the gatecred rule set allows, the gate sends to
# the fake, and the fake serves as a git host (its default git hosts) and
# judges (Basic, any user: received.jsonl names the host). The run's own
# rules map github.com away (HOST_MAP), so the rule is new. A rule on the
# model key could not be judged: the fake reads x-api-key on its model
# hosts only (internal/gate/fakeupstream), and no model host is unbound.
CHANGED_HOST = CLONE_HOST
CHANGED_CREDENTIAL = GITHUB


def changed_github_rules(host_map: Mapping[str, str] = HOST_MAP, login: str = LOGIN) -> list[dict]:
    return gate_rules(GITHUB, host_map, login) + [
        {"host": CHANGED_HOST, "header": "Authorization", "scheme": "basic", "username": login}]


def received_since(entries: Sequence[Mapping], start: int, host: str) -> list[tuple[str, str, str]]:
    """(kind, outcome, value) of what the fake received at host past the
    first start entries (a mark taken before the request): never the
    history before it."""
    return [(str(e.get("kind")), str(e.get("outcome")), str(e.get("value", "")))
            for e in list(entries)[start:] if str(e.get("host", "")).lower() == host]


def hosted_answer(values: Mapping[str, str], names: Sequence[str] = CREDENTIALS, *,
                  rules: Optional[Mapping[str, Sequence[Mapping]]] = None,
                  host_map: Mapping[str, str] = HOST_MAP, login: str = LOGIN) -> dict:
    """alice's entry in deliveries.json: the reference source's items for
    names (github: gh's hosts.yml and the git config; the model key: its env
    variable), each holding the real value as the desktop's do, and the
    same names as gate credentials (rules: a name's rules in place of
    gate_rules'). The service answers a create or provision with both, a
    start or refresh with the gate alone. No name: `gate: []` and no item,
    a person with nothing marked (A3)."""
    from .directory import delivery_answer

    unknown = sorted(set(names) - set(CREDENTIALS))
    if unknown:
        raise ValueError(f"no such credentials {unknown}")
    items: list[dict] = []
    gate: list[dict] = []
    for name in CREDENTIALS:
        if name not in names:
            continue
        value = values[name]
        if name == GITHUB:
            host = host_map.get("github.com", "github.com")
            hosts_yml = (f"{host}:\n    users:\n        {login}:\n            oauth_token: {value}\n"
                         f"    git_protocol: https\n    oauth_token: {value}\n    user: {login}\n")
            git = "".join(f"[credential \"https://{host_map.get(x, x)}\"]\n\thelper =\n\thelper = !gh auth git-credential\n"
                          for x in ("github.com", "gist.github.com"))
            items += [_file_item("github", "github", ".config/gh/hosts.yml", hosts_yml),
                      _file_item("git-config", "git-config", ".config/git/config", git)]
        else:
            items.append({"name": "api-keys." + MODEL_VAR.lower(), "provider": "api-keys", "kind": "env",
                          "variable": MODEL_VAR, "value": value,
                          "fingerprint": _wire_fingerprint("env", value.encode())})
        r = (rules or {}).get(name)
        gate.append({"name": name, "value": value,
                     "rules": [dict(x) for x in (r if r is not None else gate_rules(name, host_map, login))]})
    return delivery_answer(items, gate=gate)


def private_dir_problem(ls_line: str, path: str) -> Optional[str]:
    """Why `ls -ld -- path`'s line does not show a private directory (None
    when it does): a directory, not a link, mode 0700 (`drwx------`), with
    no ACL (`+`); a trailing `.` (an SELinux context) or `@` (macOS extended
    attributes) is allowed."""
    mode = (ls_line or "").split(" ", 1)[0]
    if not mode:
        return f"{path} could not be listed"
    if mode[0] == "l":
        return f"{path} is a symbolic link: the control directory must be a directory of its own"
    if mode[0] != "d":
        return f"{path} is not a directory"
    if mode[1:10] != "rwx------":
        return f"{path} is mode {mode[1:10]}, not rwx------ (0700): it holds the run's values"
    if mode[10:] not in ("", ".", "@"):
        return f"{path} carries an access list ({mode}): it holds the run's values"
    return None


Runner = Callable[..., object]  # (command, *, input=None, timeout=...) -> a text CompletedProcess


class HostedControl:
    """The reference account service's control directory and log on the
    server's host (`[fc]` over the run's ssh to that host, `[vz]` on this
    Mac): run(command, *, input=None, timeout=...) runs one shell command
    there and returns a text CompletedProcess (`test_gate_credentials.Sut.
    host`). Anything secret (a value) goes on standard input, never in a
    command. Every file is written whole: a new temporary file beside it,
    0600, renamed over it (`pubrules.write_command`)."""

    DELIVERIES, OUTAGE, NO_DELIVERIES = "deliveries.json", "outage", "no-deliveries"

    def __init__(self, run: Runner, control: str, log: str) -> None:
        for what, p in (("SHED_ITEST_DIRECTORY_CONTROL", control), ("SHED_ITEST_DIRECTORY_LOG", log)):
            if not p.startswith("/") or "\n" in p:
                raise ValueError(f"{what}={p!r} is not an absolute path on the server's host")
        self.run, self.control, self.log_path = run, os.path.normpath(control), os.path.normpath(log)

    def _run(self, command: str, what: str, *, input: Optional[str] = None, expect: Optional[str] = None,
             timeout: float = 60):
        r = self.run(command, input=input, timeout=timeout)
        if r.returncode != 0 or (expect is not None and expect not in (r.stdout or "").split()):
            raise AssertionError(f"the account service's control: {what}: exit {r.returncode}: "
                                 f"{((r.stdout or '') + (r.stderr or '')).strip()[-300:]}")
        return r

    def file(self, name: str) -> str:
        return os.path.join(self.control, name)

    # -- where it is --

    def placement_problem(self, swept: Iterable[str]) -> Optional[str]:
        """Why the control directory may not hold the run's values (None:
        it may): private (`private_dir_problem`) and, as named and resolved
        on its host, in no swept directory nor over one; the log readable."""
        import shlex

        from .pubrules import resolve_command

        r = self.run(resolve_command([self.control]) + "; ls -ld -- " + shlex.quote(self.control), timeout=30)
        lines = (r.stdout or "").splitlines()
        if r.returncode != 0 or len(lines) != 2:
            return (f"the control directory {self.control} cannot be read on the server's host: exit "
                    f"{r.returncode}: {(r.stderr or '').strip()[-200:]}")
        problem = private_dir_problem(lines[1], self.control)
        if problem:
            return problem
        swept = [d for d in swept if d]
        for p in dict.fromkeys((self.control, os.path.normpath(lines[0]))):
            problem = swept_dirs_problem(p, swept, "the account service's control directory")
            if problem:
                return problem
        r = self.run(f"test -f {shlex.quote(self.log_path)} && test -r {shlex.quote(self.log_path)}", timeout=30)
        if r.returncode != 0:
            return f"the account service's log {self.log_path} is not a readable file on the server's host"
        return None

    # -- what it serves --

    def deliveries(self) -> dict:
        """deliveries.json as it is ({} when absent)."""
        import shlex

        f = shlex.quote(self.file(self.DELIVERIES))
        r = self._run(f"if [ -e {f} ]; then cat -- {f}; else echo ABSENT; fi", "reading deliveries.json")
        if r.stdout.strip() == "ABSENT":
            return {}
        try:
            doc = json.loads(r.stdout)
        except json.JSONDecodeError as e:
            raise AssertionError(f"deliveries.json on the server's host is not JSON: {e.msg}") from None
        if not isinstance(doc, dict):
            raise AssertionError("deliveries.json on the server's host is not one JSON object")
        return doc

    def _write(self, name: str, data: str) -> None:
        from .pubrules import write_command

        self._run(write_command(self.file(name)), f"writing {name}", input=data, expect="WROTE")

    def _remove(self, name: str) -> None:
        from .pubrules import remove_command

        self._run(remove_command(self.file(name)), f"removing {name}", expect="REMOVED")

    def put(self, user: str, entry) -> None:
        """user's entry (`hosted_answer`, `directory.NO_SOURCE`, any
        `directory` entry), every other person's kept: the file read,
        changed and written whole."""
        from .directory import deliveries_document

        doc = self.deliveries()
        doc[user] = entry
        self._write(self.DELIVERIES, deliveries_document(doc).decode())

    def drop(self, user: str) -> None:
        """user's entry gone (no source for them), every other kept; the
        file removed when no entry is left."""
        from .directory import deliveries_document

        doc = self.deliveries()
        if user not in doc:
            return
        del doc[user]
        if doc:
            self._write(self.DELIVERIES, deliveries_document(doc).decode())
        else:
            self._remove(self.DELIVERIES)

    def remove_leftovers(self) -> list[str]:
        """Remove every temporary file a write of this control left in the
        control directory (`.<name>.<hex>.tmp`, as `pubrules.write_command`
        names them: a write cut short before its rename); the names
        removed."""
        import shlex

        globs = " ".join(shlex.quote(self.control) + f"/.{shlex.quote(n)}.*.tmp"
                         for n in (self.DELIVERIES, self.OUTAGE, self.NO_DELIVERIES))
        r = self._run(f"for f in {globs}; do [ -e \"$f\" ] || [ -L \"$f\" ] || continue; "
                      f"rm -f -- \"$f\" && printf 'LEFTOVER %s\\n' \"${{f##*/}}\"; done; echo SWEPT",
                      "removing the writes' temporary files", expect="SWEPT")
        return [ln.split(" ", 1)[1] for ln in r.stdout.splitlines() if ln.startswith("LEFTOVER ")]

    def outage(self, on: bool) -> None:
        """Every lookup of the service fails (503) while on: deliveries
        and the user list's pulls (the list's trust time runs)."""
        if on:
            self._write(self.OUTAGE, "")
        else:
            self._remove(self.OUTAGE)

    def deny(self, client_ids: Sequence[str]) -> None:
        """These servers may not ask for deliveries (403 INSUFFICIENT_SCOPE,
        which a server remembers for five minutes); empty: every server
        may."""
        if client_ids:
            self._write(self.NO_DELIVERIES, "".join(f"{c}\n" for c in client_ids))
        else:
            self._remove(self.NO_DELIVERIES)

    # -- what it saw --

    def log(self) -> str:
        import shlex

        return self._run(f"cat -- {shlex.quote(self.log_path)}", "reading the account service's log").stdout

    def requests(self, shed_id: str) -> list[str]:
        """The reasons of the requests the service parsed for the shed with
        this id, in order (`directory.request_reasons`)."""
        from .directory import request_reasons

        if not SHED_ID_RE.fullmatch(shed_id or ""):
            raise ValueError(f"shed id {shed_id!r}: lowercase letters and digits")
        return request_reasons(self.log(), shed_id)


# A tick that failed, as the server logs it (shed-server's log, via
# log.Printf), for one shed by its name:
#   internal/delivery/hosted.go (hostedSource.Ask), before the call:
#     delivery: request <id> (refresh) for shed "<name>" for user "<user>": asking the account service, deadline <t>
#   internal/delivery/values.go (RequestValues), its outcome (an outage's
#   503, or a token renewal that failed, is HostedOffline: source_offline):
#     delivery: request <id> for shed "<name>" for user "<user>": no answer (source_offline)
#   internal/gatecred/lifecycle/lifecycle.go (requestOnce), the tick's end:
#     shed <name>: the refresh request for its gate credentials got no answer
# All three are written whether the call reached the service or the token
# it needed could not be had, so they show a failed tick at any token age.
_ASKING_RE = re.compile(r'delivery: request (\S+) \(([a-z_]+)\) for shed "([^"]*)"(?: for user "[^"]*")?: '
                        r'asking the account service')
_TICK_FAILED_RE = re.compile(r"(?:^| )shed (\S+): the refresh request for its gate credentials got no answer$")
_NO_ANSWER_RE = re.compile(r'delivery: request (\S+) for shed "([^"]*)"(?: for user "[^"]*")?: no answer \(([a-z_]+)\)')


def failed_refresh_ticks(log: str, shed: str) -> tuple[list[str], int]:
    """In the server's log, the ids of refresh requests for shed (by name)
    that got no answer (source_offline), and how many of shed's refresh
    ticks the lifecycle logged as unanswered."""
    asked, offline = set(), []
    failed = 0
    for line in log.splitlines():
        m = _ASKING_RE.search(line)
        if m and m.group(2) == "refresh" and m.group(3) == shed:
            asked.add(m.group(1))
            continue
        m = _NO_ANSWER_RE.search(line)
        if m and m.group(2) == shed and m.group(3) == "source_offline" and m.group(1) in asked:
            offline.append(m.group(1))
            continue
        m = _TICK_FAILED_RE.search(line)
        if m and m.group(1) == shed:
            failed += 1
    return offline, failed


def hosted_service_problem(config_text: str, control: str, log: str, listeners: Optional[Sequence[Mapping]],
                           running_pid: Optional[int]) -> Optional[str]:
    """Why the reference service whose control directory and log are named
    is not the one the server under test is linked to (None when it is):
    the server's auth.directory.url must be the service's loopback issuer,
    the control directory `<dir>/control` and the log `<dir>/service.err`
    (fixtures.pubrules' layout), exactly one process on the issuer's port,
    shed-directory-ref serving this control directory on that address
    (`pubrules.service_problem`), and the service's pid file naming it.
    Checked before anything is written into the control directory."""
    from . import pubrules as PR

    try:
        doc = yaml.safe_load(config_text) or {}
    except yaml.YAMLError as e:
        return f"the server's config does not parse: {e}"
    auth = doc.get("auth") if isinstance(doc, Mapping) else None
    directory = auth.get("directory") if isinstance(auth, Mapping) else None
    url = str(directory.get("url") or "").strip() if isinstance(directory, Mapping) else ""
    m = PR.ISSUER_RE.fullmatch(url)
    if not m:
        return (f"the server's auth.directory.url {url!r} is not a reference service on loopback "
                f"(http://127.0.0.1:<port>, fixtures.pubrules)")
    control = os.path.normpath(control)
    if os.path.basename(control) != PR.CONTROL_NAME:
        return f"SHED_ITEST_DIRECTORY_CONTROL={control!r} is not <dir>/{PR.CONTROL_NAME} (fixtures.pubrules start)"
    settings = PR.Settings(control=control, issuer=url, server_name="hosted")
    if os.path.normpath(log) != settings.err:
        return (f"SHED_ITEST_DIRECTORY_LOG={log!r} is not the standard error of the service of {control!r} "
                f"({settings.err})")
    if listeners is None:
        return f"the processes on the server's service port {settings.port} could not be read"
    problem = PR.service_problem(listeners, settings)
    if problem:
        return f"{problem}: the service at the server's auth.directory.url {url} is not the one named"
    pid = listeners[0].get("pid")
    if running_pid is None or int(running_pid) != int(pid or 0):
        return (f"the service's pid file {settings.pidfile} names {running_pid!r}, not pid {pid} on the server's "
                f"service port {settings.port}")
    return None


def verify_hosted_service(config_text: str, control: str, log: str, ssh_host: Optional[str]) -> Optional[str]:
    """hosted_service_problem with what the server's host shows: the
    listeners on the port of the server's auth.directory.url and the live
    pid in the named service's pid file (ssh_host None: this Mac)."""
    from . import pubrules as PR

    try:
        doc = yaml.safe_load(config_text) or {}
        url = str(((doc.get("auth") or {}).get("directory") or {}).get("url") or "").strip()
    except (yaml.YAMLError, AttributeError):
        return hosted_service_problem(config_text, control, log, None, None)
    if not PR.ISSUER_RE.fullmatch(url) or os.path.basename(os.path.normpath(control)) != PR.CONTROL_NAME:
        return hosted_service_problem(config_text, control, log, None, None)
    svc = PR.Service(PR.Host(ssh_host), PR.Settings(control=os.path.normpath(control), issuer=url,
                                                     server_name="hosted"))
    try:
        listeners = svc.listeners(mac=ssh_host is None)
        running = svc.running()
    except PR.ServiceError as e:
        return f"the account service on the server's host cannot be verified: {e}"
    return hosted_service_problem(config_text, control, log, listeners, running)


def hosted_problems(backend: str, env: Mapping[str, str] = os.environ) -> list[str]:
    """Why the hosted cases (and their negative control) cannot run against
    backend here: the backend's own settings, and each variable of the
    directory source that is unset. Empty when they can."""
    from .identity import directory_source_missing

    out = []
    missing = missing_settings(backend, env)
    if missing:
        out.append(f"[{backend}] is not set up here: set {', '.join(missing)}")
    dm = directory_source_missing(env)
    if dm:
        out.append(f"the account service is not set up here: set {', '.join(dm)}")
    return out


# --- command line ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fixtures.gatecred")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("server-config", help="print the network block the server's config needs")
    sc.add_argument("--ca", required=True, help="the fake upstream's ca.pem")
    sc.add_argument("--upstream", required=True, help="the fake upstream's address:port")
    sc.add_argument("--dir", default="/nonexistent", help="(unused here) the fake upstream's directory")
    sc.add_argument("--gate-user", help="[fc] network.gate.user: a user of the scratch server's own (not shed-gate)")
    sc.add_argument("--refresh", help="also delivery.refresh_interval (plan 048's account service cases: 1m)")
    sub.add_parser("host-map", help="print the reference source's --gate-host-map value")
    sub.add_parser("variables", help="print the variables each backend needs")
    me = sub.add_parser("mapped-env", help="print this suite's variables as the gated suite's (export lines), "
                                           "for fixtures.pubrules")
    me.add_argument("--backend", choices=BACKENDS, required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "server-config":
            with open(a.ca, encoding="utf-8") as f:
                pem = f.read()
            up = parse_upstream(a.upstream, a.dir if a.dir.startswith("/") else "/nonexistent")
            if not _pem_blocks(pem):
                raise ValueError(f"{a.ca} holds no certificate")
            sys.stdout.write(network_yaml(pem, up, gate_user=a.gate_user, refresh=a.refresh))
        elif a.cmd == "host-map":
            print(host_map_arg())
        elif a.cmd == "variables":
            for b in BACKENDS:
                print(f"[{b}] " + " ".join(required(b)))
        elif a.cmd == "mapped-env":
            import shlex

            missing = missing_settings(a.backend)
            if missing:
                raise ValueError(f"unset: {', '.join(missing)}")
            for k, v in sorted(mapped_env(a.backend).items()):
                print(f"export {k}={shlex.quote(v)}")
    except (OSError, ValueError) as e:
        print(f"fixtures.gatecred: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

