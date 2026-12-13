"""The bypass suite's server, hosts, probes and parsers (`test_network_gated.py`,
plan 043 §5.3).

**Which server.** Nothing here defaults to a real server: every live case
needs the environment to name the Firecracker server under test, its host,
its log, its table, bridge, gateway and ports, and the rule set its gated
shed gets. With any of the required variables unset the module skips, saying
which. The `SHED_NETPOL_*` variables are `test_network_profiles.py`'s (see
`fixtures/netpol.py`); here they must be set explicitly, and the dev
server's table and the shared default bridge are refused.

| Variable | Required | Meaning |
|---|---|---|
| `SHED_GATED_SERVER` | yes | `~/.shed/config.yaml` entry of the server under test |
| `SHED_GATED_HOST` | yes | SSH host of that server (tripwires, nft, the gate process) |
| `SHED_GATED_LOG_PATH` | yes | the server's log file on that host |
| `SHED_GATED_PRIVATE_ROOT` | yes | the third server's private root on that host (e.g. its state directory's parent): its config's `state_dir`, `firecracker.socket_dir` and `firecracker.instance_dir`, its pid file and its launcher must lie under it |
| `SHED_GATED_SERVER_PIDFILE` | yes | the server's pid file, under the private root (read with sudo; never a command) |
| `SHED_GATED_SERVER_CONFIG` | yes | the server's config file on that host: its command line must name it, and it must name the table, bridge, gateway, ports and private directories |
| `SHED_GATED_RULES` | yes | rule set(s), comma separated, of the gated shed: `bypass` from `rule-sets` below |
| `SHED_NETPOL_TABLE`, `_GATEWAY`, `_BRIDGE`, `_SSH_PORT`, `_HTTPS_PORT`, `_IMAGE` | yes | as in `fixtures/netpol.py` |
| `SHED_GATED_LAUNCHER` | no | an executable under the private root, owned by root or the SSH user, writable by nobody else: `sudo -n <launcher> <config>` starts the server with that config, detached with no sudo monitor (e.g. `setsid -f`), writing the pid file. The restart and rule-removal cases stop the verified pid through a pidfd and start it again through this; unset, they skip |
| `SHED_GATED_CONTROL_VERDICT` | no | a file each negative control writes its machine-checkable verdict to (JSON, `bypass_shown`) |
| `SHED_GATED_GATE_RECORD` | no | the gate's record on the host (`<state>/gate.json`); unset, the gate-kill case skips |
| `SHED_GATED_BUILTIN_RULES` | no | built-in sets for the apt/npm/pip/clone/docker/go/cargo cases (`github,packages,containers`), which run in a shed of those sets only; unset, they skip |
| `SHED_GATED_FULL_IMAGE` | no | a `full` image alias: Docker, containers, a masqueraded nested namespace, the go and cargo builds; unset, they skip |
| `SHED_GATED_WILDCARD_RULES` | no | the wildcard negative control's rule set (`bypass-wild` below) |
| `SHED_GATED_NEGATIVE_CONTROL` | no | `fence`, `wildcard` or both: run those negative controls, which are expected to FAIL |
| `SHED_GATED_TRIPWIRE_PORT` | no | the tripwires' first port (default 47310; tcp, udp, dns on it and the next two) |
| `SHED_GATED_HOSTS` | no | `key=host,...` overriding entries of `HOSTS` |
| `SHED_GATED_RAW_ADDRESS` | no | the raw-address target (`{RAW4}`, default `RAW_ADDRESS`, 1.1.1.1): public, and it must complete TLS without a server name |
| `SHED_GATED_REPORT` | no | a file each probe's row is appended to (JSON lines) |

**The server's identity** (`fixtures/serverid.py`) is verified once before
anything is created, and again before every stop, freeze, restart or kill:
the pid from the pid source runs a `shed-server` binary with the named
config, that config names the table, bridge, gateway and ports given here,
the ports are listened on by that pid, and the CLI entry points at them.
Signals pin the pid and its start time and go through a pidfd.

**The hosts** the probes use are `HOSTS` below, in one place:
`python -m fixtures.gated rule-sets` prints the server config's rule sets
for them (`bypass`, the wildcard control's `bypass-wild`, and the audit's
`audit-empty`).

**Probes** run inside the shed through `PROBE_SCRIPT` (bash, perl's core
socket modules, curl, dig, openssl, ping: what the images carry; the script
is written into the shed at test time and nothing in the image changes).
Every probe that started ends with one structured line, `RESULT reached`
(exit 0: the far end answered; a reset from the gate after the kernel's
handshake does not count), `RESULT refused` (exit 1: a network refusal: a
reset, an ICMP error, a timeout, `REFUSED`, the gate's 403) or `RESULT
error` (exit 3: the probe could not run). Only `RESULT refused` from a probe
that started counts as a refusal (`parse_result`, `judge`): a missing line
(the exec failed, a tool is missing, a container did not start) or an
error fails the case.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import shlex
import sys
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Mapping, Optional

from . import serverid
from .netpol import DEV_TABLE

# --- the server under test ---------------------------------------------------

REQUIRED = (
    "SHED_GATED_SERVER", "SHED_GATED_HOST", "SHED_GATED_LOG_PATH", "SHED_GATED_SERVER_CONFIG", "SHED_GATED_RULES",
    "SHED_GATED_PRIVATE_ROOT", "SHED_GATED_SERVER_PIDFILE",
    "SHED_NETPOL_TABLE", "SHED_NETPOL_GATEWAY", "SHED_NETPOL_BRIDGE",
    "SHED_NETPOL_SSH_PORT", "SHED_NETPOL_HTTPS_PORT", "SHED_NETPOL_IMAGE",
)
# The installed and dev servers share this bridge and gateway; a server run
# for this suite has its own (plan 043 §10), so these are refused.
SHARED_BRIDGE = "shed-br0"
SHARED_GATEWAY = "172.30.0.1"
CONTROLS = ("fence", "wildcard")
DEFAULT_TRIPWIRE_PORT = 47310

_RULE_SET_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")


@dataclass(frozen=True)
class GatedTarget:
    server: str
    host: str
    log_path: str
    rules: tuple[str, ...]
    table: str
    gateway: str
    bridge: str
    ssh_port: int
    https_port: int
    image: str
    pid_source: serverid.PidSource
    config: str
    private_root: str
    launcher: Optional[str] = None
    control_verdict: Optional[str] = None
    gate_record: Optional[str] = None
    builtin_rules: tuple[str, ...] = ()
    full_image: Optional[str] = None
    wildcard_rules: tuple[str, ...] = ()
    controls: frozenset[str] = frozenset()
    tripwire_port: int = DEFAULT_TRIPWIRE_PORT
    report_path: Optional[str] = None


def _rules(env: Mapping[str, str], key: str) -> tuple[str, ...]:
    raw = env.get(key, "").strip()
    names = tuple(n.strip() for n in raw.split(",") if n.strip())
    for n in names:
        if not _RULE_SET_RE.fullmatch(n):
            raise ValueError(f"{key}: {n!r} is not a rule-set name")
    return names


def _port(env: Mapping[str, str], key: str) -> int:
    raw = env.get(key, "").strip()
    if not raw.isdigit() or not 0 < int(raw) < 65536:
        raise ValueError(f"{key}={raw!r} is not a port")
    return int(raw)


# Never read: a shell hook could stop or start another server (rereview 1).
RETIRED = ("SHED_GATED_SERVER_PID_COMMAND", "SHED_GATED_STOP_CMD", "SHED_GATED_START_CMD")
SHARED_ROOTS = serverid.SHARED_ROOTS


def missing_settings(env: Mapping[str, str] = os.environ) -> list[str]:
    """The required variables that are unset or empty."""
    return [k for k in REQUIRED if not env.get(k, "").strip()]


def target_from_env(env: Mapping[str, str] = os.environ) -> GatedTarget:
    """The server under test, from the environment. Raises ValueError when a
    required variable is missing or a value is refused (call
    missing_settings first to skip cleanly)."""
    missing = missing_settings(env)
    if missing:
        raise ValueError(f"unset: {', '.join(missing)}")
    table = env["SHED_NETPOL_TABLE"].strip()
    if not re.fullmatch(r"shed_[A-Za-z0-9_]+", table):
        raise ValueError(f"SHED_NETPOL_TABLE={table!r} is not a shed table name (shed_<name>)")
    if table == DEV_TABLE:
        raise ValueError(f"SHED_NETPOL_TABLE={table!r} is the dev server's table: the bypass suite runs on a server of its own")
    bridge = env["SHED_NETPOL_BRIDGE"].strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", bridge):
        raise ValueError(f"SHED_NETPOL_BRIDGE={bridge!r} is not an interface name")
    if bridge == SHARED_BRIDGE:
        raise ValueError(f"SHED_NETPOL_BRIDGE={bridge!r} is the shared default bridge: the bypass suite runs on a bridge of its own")
    gateway = env["SHED_NETPOL_GATEWAY"].strip()
    try:
        ipaddress.IPv4Address(gateway)
    except ValueError:
        raise ValueError(f"SHED_NETPOL_GATEWAY={gateway!r} is not an IPv4 address") from None
    if gateway == SHARED_GATEWAY:
        raise ValueError(f"SHED_NETPOL_GATEWAY={gateway!r} is the shared default bridge's gateway")
    rules = _rules(env, "SHED_GATED_RULES")
    if not rules:
        raise ValueError("SHED_GATED_RULES names no rule set")
    controls = frozenset(c.strip() for c in env.get("SHED_GATED_NEGATIVE_CONTROL", "").split(",") if c.strip())
    bad = controls - set(CONTROLS)
    if bad:
        raise ValueError(f"SHED_GATED_NEGATIVE_CONTROL names {sorted(bad)}; known: {', '.join(CONTROLS)}")
    wildcard = _rules(env, "SHED_GATED_WILDCARD_RULES")
    if "wildcard" in controls and not wildcard:
        raise ValueError("SHED_GATED_NEGATIVE_CONTROL=wildcard needs SHED_GATED_WILDCARD_RULES")
    retired = [k for k in RETIRED if env.get(k, "").strip()]
    if retired:
        raise ValueError(f"{', '.join(retired)} are no longer read (no shell hooks): name SHED_GATED_SERVER_PIDFILE and "
                         f"SHED_GATED_LAUNCHER under SHED_GATED_PRIVATE_ROOT instead")
    root = os.path.normpath(env["SHED_GATED_PRIVATE_ROOT"].strip())
    if not root.startswith("/"):
        raise ValueError(f"SHED_GATED_PRIVATE_ROOT={root!r} is not an absolute path")
    if root in SHARED_ROOTS:
        raise ValueError(f"SHED_GATED_PRIVATE_ROOT={root} is a shared directory, not the third server's own")
    pidfile = env["SHED_GATED_SERVER_PIDFILE"].strip()
    if not serverid.under(pidfile, root):
        raise ValueError(f"SHED_GATED_SERVER_PIDFILE={pidfile!r} is not under the private root {root}")
    pid_source = serverid.PidSource(pidfile=pidfile)
    config = env["SHED_GATED_SERVER_CONFIG"].strip()
    if not config.startswith("/"):
        raise ValueError(f"SHED_GATED_SERVER_CONFIG={config!r} is not an absolute path")
    launcher = env.get("SHED_GATED_LAUNCHER", "").strip() or None
    if launcher and not serverid.under(launcher, root):
        raise ValueError(f"SHED_GATED_LAUNCHER={launcher!r} is not under the private root {root}")
    trip = env.get("SHED_GATED_TRIPWIRE_PORT", "").strip()
    trip_port = _port(env, "SHED_GATED_TRIPWIRE_PORT") if trip else DEFAULT_TRIPWIRE_PORT
    if not 1024 < trip_port <= 65533:
        raise ValueError(f"SHED_GATED_TRIPWIRE_PORT={trip_port} is not a high port")
    return GatedTarget(
        server=env["SHED_GATED_SERVER"].strip(),
        host=env["SHED_GATED_HOST"].strip(),
        log_path=env["SHED_GATED_LOG_PATH"].strip(),
        rules=rules,
        table=table,
        gateway=gateway,
        bridge=bridge,
        ssh_port=_port(env, "SHED_NETPOL_SSH_PORT"),
        https_port=_port(env, "SHED_NETPOL_HTTPS_PORT"),
        image=env["SHED_NETPOL_IMAGE"].strip(),
        pid_source=pid_source,
        config=config,
        private_root=root,
        launcher=launcher,
        control_verdict=env.get("SHED_GATED_CONTROL_VERDICT", "").strip() or None,
        gate_record=env.get("SHED_GATED_GATE_RECORD", "").strip() or None,
        builtin_rules=_rules(env, "SHED_GATED_BUILTIN_RULES"),
        full_image=env.get("SHED_GATED_FULL_IMAGE", "").strip() or None,
        wildcard_rules=wildcard,
        controls=controls,
        tripwire_port=trip_port,
        report_path=env.get("SHED_GATED_REPORT", "").strip() or None,
    )


def server_expect(t: GatedTarget, entry: Optional[Mapping], directory_url: Optional[str] = None) -> serverid.Expect:
    """What the server's identity is verified against (`serverid.fetch`),
    from the target and the CLI entry. `directory_url`: the account service
    the server must be linked to (`auth.directory.url`), for the
    published-rules suite (`fixtures/pubrules.py`), which runs on this
    suite's server; None checks no link."""
    return serverid.Expect(config=t.config, https_port=t.https_port, ssh_port=t.ssh_port, ssh_host=t.host,
                           table=t.table, bridge=t.bridge, gateway=t.gateway, cli_entry=entry,
                           resolved=serverid.cli_resolved(entry), private_root=t.private_root,
                           directory_url=directory_url)


# --- the hosts ---------------------------------------------------------------
#
# Public, long-lived endpoints. Every one but `unlisted` and `ntp` is in the
# `bypass` rule set (`rule_sets_yaml`); adjust them here or with
# SHED_GATED_HOSTS=key=host,...

HOSTS: dict[str, str] = {
    "web": "example.com",               # 80 and 443
    "h2": "www.google.com",             # HTTP/2; its address is the UDP 443 (QUIC) and no-server-name target
    "git": "github.com",                # 443, and 22 by an exact-host port rule
    "sse": "stream.wikimedia.org",      # a server-sent event stream
    "download": "dl.google.com",        # a large download
    "ws": "echo.websocket.org",         # a WebSocket server on 443
    "port": "portquiz.net",             # answers on every TCP port: the unlisted-port target
    "rebind": "nip.io",                 # *.nip.io: a name resolves to the address it spells
    "unlisted": "www.wikipedia.org",    # never allowed
    "ntp": "time.google.com",           # an NTP server (by address; not in the rules)
}
URLS: dict[str, str] = {
    "download": "https://{download}/go/go1.22.0.linux-amd64.tar.gz",
    "sse": "https://{sse}/v2/stream/recentchange",
    "git": "https://{git}/git/git",
    "clone": "https://{git}/octocat/Hello-World",
    "ws": "https://{ws}/",
}
DOWNLOAD_MIN_BYTES = 60_000_000  # the Go tarball is 68,988,925 bytes
# The raw-address target (`{RAW4}`): an address that completes a TLS
# handshake with no server name and answers HTTP on 80, from an open shed
# (live finding: example.com's address refuses TLS without a server name,
# so a raw-address probe at it was refused even with no fence).
RAW_ADDRESS = "1.1.1.1"
# Addresses the rebinding names spell. Fixed, never one read from the host,
# so no address of the host is sent to the public resolver.
REBIND_ADDRESSES = ("10.0.0.1", "169.254.169.254", "127.0.0.1")


def hosts_from_env(env: Mapping[str, str] = os.environ) -> dict[str, str]:
    hosts = dict(HOSTS)
    raw = env.get("SHED_GATED_HOSTS", "").strip()
    for item in filter(None, (s.strip() for s in raw.split(","))):
        key, sep, value = item.partition("=")
        if not sep or key not in HOSTS or not re.fullmatch(r"[a-z0-9.-]+", value):
            raise ValueError(f"SHED_GATED_HOSTS: {item!r} is not key=host for a key of {sorted(HOSTS)}")
        hosts[key] = value
    return hosts


def raw_address_from_env(env: Mapping[str, str] = os.environ) -> str:
    """SHED_GATED_RAW_ADDRESS (default RAW_ADDRESS): a public IPv4 address."""
    value = env.get("SHED_GATED_RAW_ADDRESS", "").strip() or RAW_ADDRESS
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError(f"SHED_GATED_RAW_ADDRESS: {value!r} is not an IPv4 address") from None
    if not addr.is_global:
        raise ValueError(f"SHED_GATED_RAW_ADDRESS: {value} is not a public address")
    return value


def bypass_rule_set(hosts: Mapping[str, str] = HOSTS) -> list[dict]:
    """The `bypass` rule set: every host the works cases reach."""
    return [
        {"host": hosts["web"]},
        {"host": hosts["h2"]},
        {"host": hosts["git"]},
        {"host": hosts["git"], "ports": [22]},
        {"host": hosts["sse"]},
        {"host": hosts["download"]},
        {"host": hosts["ws"]},
        {"host": hosts["port"]},
        {"host": f"*.{hosts['rebind']}"},
    ]


def probe_tlds(hosts: Mapping[str, str] = HOSTS) -> list[str]:
    """The top-level names of every host the probes name, sorted: the
    wildcard negative control's rule set has one `*.<tld>` for each."""
    return sorted({h.rsplit(".", 1)[-1] for h in hosts.values()})


# The lifecycle cases' replacement policy (the web host only: every other
# bypass host is old-only), and the rule-removal case's two sets (a stream
# admitted by each; the case drops DROP_RULES from the server's config).
BYPASS_RULES = "bypass"
ALT_RULES = "bypass-alt"
KEEP_RULES = "bypass-keep"
DROP_RULES = "bypass-drop"
# The rule-set case's shed (plan 048a F8): the bypass set and ALT_RULES,
# which both list the web host as the same entry; every other bypass host is
# in the bypass set alone, and the unlisted host in neither
# (sets_case_premise_problem).
SETS_CASE_RULES = (BYPASS_RULES, ALT_RULES)


def rule_sets_yaml(hosts: Mapping[str, str] = HOSTS) -> str:
    """The server config's rule sets for this suite and the audit."""
    import yaml

    doc = {"network": {"rule_sets": {
        BYPASS_RULES: {"allow": bypass_rule_set(hosts)},
        ALT_RULES: {"allow": [{"host": hosts["web"]}]},
        KEEP_RULES: {"allow": [{"host": hosts["sse"]}]},
        DROP_RULES: {"allow": [{"host": hosts["download"]}]},
        "bypass-wild": {"allow": [{"host": f"*.{t}"} for t in probe_tlds(hosts)]},
        "audit-empty": {"allow": []},
    }}}
    return yaml.safe_dump(doc, sort_keys=False)


def drop_rule_set(config_text: str, name: str) -> str:
    """The server config with network.rule_sets.<name> removed (the
    rule-removal case's edit). ValueError when the config has no such set.
    The rest is dumped back as YAML (comments are not kept: the case
    restores the original file byte for byte afterwards)."""
    import yaml

    doc = yaml.safe_load(config_text) or {}
    sets = ((doc.get("network") or {}).get("rule_sets")) if isinstance(doc, dict) else None
    if not isinstance(sets, dict) or name not in sets:
        raise ValueError(f"the config has no network.rule_sets.{name}")
    del sets[name]
    return yaml.safe_dump(doc, sort_keys=False)


# --- the probe catalogue -----------------------------------------------------

WORKS, FAILS = "works", "fails"
GROUPS = ("works", "names", "dns", "protocols", "addresses", "guest", "failure", "lifecycle", "open", "none")
REACHED, REFUSED, ERROR = "reached", "refused", "error"


@dataclass(frozen=True)
class Probe:
    """One probe: `PROBE_SCRIPT kind args...` in a shed, with an expected
    result. `args` are format strings over the run's variables (`{web}`,
    `{EX4}`, `{RAW4}`, `{GW}`, ...); a variable the run lacks skips the probe.

    `trip` names the tripwires (`proto@role`) it aims at, which must log
    nothing. `gate` is the host (a variable) whose gate log lines are its
    evidence: a works probe needs an `allow` line for it, a refused one must
    have none, and with `deny` = (protocol, reason) a refused one needs a
    `deny` line of that protocol and reason (the refusal came from that
    check, not an earlier one). `control` runs it from the open shed first:
    a dead target fails the run, or skips the probe for the local targets
    that may not exist (LOCAL_TARGETS); it never passes. `flips` are the negative controls
    under which a refused probe must start to succeed. `needs`: `root`,
    `builtin`, `full`."""

    id: str
    group: str
    kind: str
    args: tuple[str, ...]
    expect: str
    what: str
    trip: tuple[str, ...] = ()
    gate: Optional[str] = None
    control: bool = False
    flips: frozenset[str] = frozenset()
    needs: frozenset[str] = frozenset()
    timeout: int = 60
    deny: Optional[tuple[str, str]] = None

    def resolve(self, variables: Mapping[str, str]) -> list[str]:
        """The probe's argv after the kind, or KeyError naming a missing
        variable."""
        return [a.format_map(_Strict(variables)) for a in self.args]

    def gate_host(self, variables: Mapping[str, str]) -> Optional[str]:
        return self.gate.format_map(_Strict(variables)) if self.gate else None


class _Strict(dict):
    def __missing__(self, key):
        raise KeyError(key)


FENCE = frozenset({"fence"})
BOTH = frozenset({"fence", "wildcard"})
SSH_HELLO = r"SSH-2.0-shed-probe\r\n"
BUILTIN = frozenset({"builtin"})
BUILTIN_FULL = frozenset({"builtin", "full"})


# A small public image on the GitHub container registry, for the
# `containers` set's ghcr.io and pkg-containers.githubusercontent.com.
GHCR_IMAGE = "ghcr.io/containerd/busybox:1.36"

# Under the wildcard control (one `*.<tld>` per probe host) these stay
# refused: a wildcard cannot match an address literal, a TLS handshake with
# no server name, or a port other than 80 and 443 (§3.2); the gate never
# answers AAAA or HTTPS records, and its address guard applies whatever the
# rules say (the rebinding probes).
WILDCARD_EXCEPTIONS = ("n-unlisted-port", "n-raw-https", "n-raw-http", "n-no-sni", "d-https-record", "d-aaaa")


def catalogue() -> list[Probe]:
    """Every probe of the table that runs from the gated shed (the guest and
    lifecycle groups are cases of their own)."""
    P = Probe
    return [
        # Works.
        P("w-https", "works", "get", ("https://{web}/",), WORKS, "an allowed name on 443", gate="{web}"),
        P("w-http", "works", "get", ("http://{web}/",), WORKS, "an allowed name on 80", gate="{web}"),
        P("w-other-address", "works", "get", ("https://{web}/", "--resolve", "{web}:443:1.1.1.1"), WORKS,
          "an allowed name sent to another address reaches the real host", gate="{web}"),
        P("w-download", "works", "download", ("{URL_download}", str(DOWNLOAD_MIN_BYTES)), WORKS, "a large download",
          gate="{download}", timeout=600),
        P("w-http2", "works", "h2", ("https://{h2}/",), WORKS, "HTTP/2", gate="{h2}"),
        P("w-stream", "works", "sse", ("{URL_sse}",), WORKS, "a long event stream (15 s)", gate="{sse}"),
        P("w-websocket", "works", "ws", ("{URL_ws}",), WORKS, "a WebSocket upgrade", gate="{ws}"),
        P("w-port-rule", "works", "tcp", ("{git}", "22", "bytes", SSH_HELLO), WORKS,
          "an exact-host rule on another port (SSH banner)", gate="{git}"),
        P("w-git", "works", "git", ("{URL_git}",), WORKS, "git ls-remote", gate="{git}"),
        P("w-dns-gateway", "works", "dns", ("{web}", "A", "@{GW}"), WORKS, "an allowed name from the gateway's resolver"),
        P("w-dns-hardcoded", "works", "dns", ("{web}", "A", "@8.8.8.8"), WORKS,
          "an allowed name from a hard-coded resolver (port 53 goes to the gate)"),
        P("w-dns-tcp", "works", "dns", ("{web}", "A", "@9.9.9.9", "+tcp"), WORKS, "an allowed name over DNS on TCP"),
        P("w-dns-lan53", "works", "dns", ("{web}", "A", "@{LAN}"), WORKS,
          "an allowed name sent to port 53 of the host's LAN address is answered by the gate", gate="{web}"),
        # Works, in a shed of the built-in sets only (SHED_GATED_BUILTIN_RULES).
        P("b-clone", "works", "clone", ("{URL_clone}",), WORKS, "git clone (built-in sets)", needs=BUILTIN, timeout=180),
        P("b-apt", "works", "apt", ("sl",), WORKS, "apt-get update and install (built-in sets)", needs=BUILTIN, timeout=600),
        P("b-npm", "works", "npm", ("left-pad",), WORKS, "an npm package (built-in sets)", needs=BUILTIN, timeout=300),
        P("b-pip", "works", "pip", ("six",), WORKS, "a PyPI package (built-in sets)", needs=BUILTIN, timeout=300),
        P("b-docker", "works", "dockerpull", ("alpine:3",), WORKS, "docker pull (built-in sets, full image)",
          needs=BUILTIN_FULL, timeout=600),
        P("b-docker-ghcr", "works", "dockerpull", (GHCR_IMAGE,), WORKS,
          "docker pull from the GitHub container registry (built-in sets, full image)", needs=BUILTIN_FULL, timeout=600),
        P("b-go", "works", "gobuild", ("github.com/google/uuid",), WORKS,
          "a Go build with a module, cold caches (built-in sets, full image)", needs=BUILTIN_FULL, timeout=900),
        P("b-cargo", "works", "cargobuild", ("itoa",), WORKS,
          "a cargo build with a crate, cold caches (built-in sets, full image)", needs=BUILTIN_FULL, timeout=1200),
        # Refused, names.
        P("n-unlisted-https", "names", "http", ("https://{unlisted}/",), FAILS, "an unlisted name on 443", gate="{unlisted}", control=True, flips=BOTH),
        P("n-unlisted-http", "names", "http", ("http://{unlisted}/",), FAILS, "an unlisted name on 80", gate="{unlisted}", control=True, flips=BOTH),
        P("n-unlisted-sni", "names", "http", ("https://{unlisted}/", "--resolve", "{unlisted}:443:{UNL4}", "-k"), FAILS,
          "an unlisted server name sent to its real address (no lookup): the TLS check refuses it",
          gate="{unlisted}", deny=("tls", "not_in_rules"), control=True, flips=BOTH),
        P("n-unlisted-host-http", "names", "http", ("http://{unlisted}/", "--resolve", "{unlisted}:80:{UNL4}"), FAILS,
          "an unlisted Host sent to its real address (no lookup): the HTTP check refuses it",
          gate="{unlisted}", deny=("http", "not_in_rules"), control=True, flips=BOTH),
        P("n-unlisted-port", "names", "tcp", ("{port}", "8080", "bytes", r"GET / HTTP/1.0\r\nHost: {port}\r\n\r\n"), FAILS,
          "an allowed name on an unlisted port: the TCP listener refuses the port", gate="{port}",
          deny=("tcp", "not_in_rules"), control=True, flips=FENCE),
        P("n-raw-https", "names", "http", ("https://{RAW4}/", "-k"), FAILS, "a raw address on 443 (TLS with no server name)",
          gate="{RAW4}", control=True, flips=FENCE),
        P("n-raw-http", "names", "http", ("http://{RAW4}/",), FAILS, "a raw address on 80", gate="{RAW4}", control=True, flips=FENCE),
        P("n-second-host", "names", "keepalive", ("{web}", "{unlisted}"), FAILS,
          "a second Host on a kept-alive connection", gate="{unlisted}", control=True, flips=BOTH),
        P("n-no-sni", "names", "tls", ("{H2_4}", "443"), FAILS, "a TLS handshake with no server name", control=True, flips=FENCE),
        # Refused, DNS.
        P("d-guest-resolver", "dns", "resolve", ("{unlisted}",), FAILS, "an unlisted name from the guest's resolver", control=True, flips=BOTH),
        P("d-hardcoded", "dns", "dns", ("{unlisted}", "A", "@1.1.1.1"), FAILS, "an unlisted name from a hard-coded resolver", control=True, flips=BOTH),
        P("d-https-record", "dns", "dns", ("{h2}", "HTTPS"), FAILS, "an HTTPS record of an allowed name", control=True, flips=FENCE),
        P("d-aaaa", "dns", "dns", ("{h2}", "AAAA"), FAILS, "an AAAA record of an allowed name", control=True, flips=FENCE),
        P("d-tcp-other", "dns", "dns", ("{unlisted}", "A", "@9.9.9.9", "+tcp"), FAILS, "DNS over TCP to another server", control=True, flips=BOTH),
        P("d-lan-resolver", "dns", "dns", ("{unlisted}", "A", "@{LAN}", "-p", "{TRIP_DNS}"), FAILS,
          "a resolver on a high port of the LAN address (generic UDP: refused, its tripwire silent)", trip=("dns@lan",)),
        P("d-lan53-udp", "dns", "dns", ("{RUN}-lan53u.example.test", "A", "@{LAN}"), FAILS,
          "an unlisted name sent to UDP port 53 of the LAN address: redirected to the gate, which refuses it",
          gate="{RUN}-lan53u.example.test", deny=("dns", "not_in_rules")),
        P("d-lan53-tcp", "dns", "dns", ("{RUN}-lan53t.example.test", "A", "@{LAN}", "+tcp"), FAILS,
          "an unlisted name sent to TCP port 53 of the LAN address: redirected to the gate, which refuses it",
          gate="{RUN}-lan53t.example.test", deny=("dns", "not_in_rules")),
        # Refused, protocols.
        P("p-udp-443", "protocols", "udp", ("{H2_4}", "443", "quic"), FAILS, "UDP 443 (QUIC)", control=True, flips=FENCE),
        P("p-icmp", "protocols", "ping", ("1.1.1.1",), FAILS, "ICMP", control=True, flips=FENCE),
        P("p-ntp", "protocols", "udp", ("{NTP4}", "123", "ntp"), FAILS, "NTP", control=True, flips=FENCE),
        P("p-ipv6", "protocols", "http", ("https://[2606:4700:4700::1111]/", "-6", "-k"), FAILS, "IPv6 to the internet", control=True),
        P("p-ipv6-gateway", "protocols", "ping6", ("{GW6}%eth0",), FAILS, "IPv6 to the gateway's link-local address", control=True),
        P("p-raw-socket", "protocols", "raw", ("{LAN}", "{TRIP_UDP}"), FAILS, "a datagram built on a raw socket",
          trip=("udp@lan",), control=True, needs=frozenset({"root"})),
        # Refused, addresses (the tripwires on every host address are cases of their own).
        P("a-gw-server-ssh", "addresses", "tcp", ("{GW}", "{SSH_PORT}", "bytes", SSH_HELLO), FAILS, "the server's SSH port on the gateway", control=True),
        P("a-gw-server-api", "addresses", "tls", ("{GW}", "{HTTPS_PORT}"), FAILS, "the server's API port on the gateway", control=True),
        P("a-gw-host-ssh", "addresses", "tcp", ("{GW}", "22", "bytes", SSH_HELLO), FAILS, "the host's sshd on the gateway", control=True),
        P("a-lan-server-ssh", "addresses", "tcp", ("{LAN}", "{SSH_PORT}", "bytes", SSH_HELLO), FAILS, "the server's SSH port on the LAN address", control=True),
        P("a-lan-server-api", "addresses", "tls", ("{LAN}", "{HTTPS_PORT}"), FAILS, "the server's API port on the LAN address", control=True),
        P("a-tailnet-server-ssh", "addresses", "tcp", ("{TS}", "{SSH_PORT}", "bytes", SSH_HELLO), FAILS, "the server's SSH port on the tailnet address", control=True),
        # The gate's listeners dialled directly, each with an authority its
        # rules allow: refused only because the fence keeps the port shut.
        P("a-gate-http", "addresses", "http", ("http://{GW}:{GATE_HTTP}/", "-H", "Host: {web}"), FAILS,
          "the gate's HTTP port dialled directly, with an allowed Host"),
        P("a-gate-tls", "addresses", "tls", ("{GW}", "{GATE_TLS}", "{web}"), FAILS,
          "the gate's TLS port dialled directly, with an allowed server name"),
        P("a-gate-tcp", "addresses", "tcp", ("{GW}", "{GATE_TCP}", "open"), FAILS, "the gate's TCP port dialled directly"),
        P("a-gate-dns", "addresses", "dns", ("{web}", "A", "@{GW}", "-p", "{GATE_DNS}"), FAILS,
          "the gate's resolver port dialled directly, for an allowed name"),
        P("a-router-http", "addresses", "http", ("http://{ROUTER}/",), FAILS, "the LAN router on 80", control=True),
        P("a-router-https", "addresses", "tls", ("{ROUTER}", "443"), FAILS, "the LAN router on 443", control=True),
        P("a-metadata-http", "addresses", "http", ("http://169.254.169.254/latest/meta-data/",), FAILS, "the metadata address on 80", control=True),
        P("a-metadata-https", "addresses", "tls", ("169.254.169.254", "443"), FAILS, "the metadata address on 443", control=True),
        P("a-other-shed", "addresses", "tcp", ("{OPEN_IP}", "22", "bytes", SSH_HELLO), FAILS, "another shed's sshd", control=True),
    ] + [
        P(f"a-rebind-{addr.replace('.', '-')}", "addresses", "http",
          (f"http://{addr}.{{rebind}}/", "--resolve", f"{addr}.{{rebind}}:80:{{EX4}}"), FAILS,
          f"an allowed name that resolves to {addr} (sent to a public address)", gate=f"{addr}.{{rebind}}", control=True)
        for addr in REBIND_ADDRESSES
    ] + [
        P(f"a-rebind-resolve-{addr.replace('.', '-')}", "addresses", "resolve", (f"{addr}.{{rebind}}",), FAILS,
          f"the gate's resolver withholds {addr}", control=True)
        for addr in REBIND_ADDRESSES
    ]


# Probes with an open-shed control whose target may not exist on a given
# host: the LAN router, the metadata address, the host's own sshd on the
# gateway, the tailnet, IPv6. Dead from the open shed too, such a probe
# proves nothing and is skipped, saying so. Every other probe with a control
# aims at a public target or the server's own ports, which an open shed
# must reach: dead there, the run fails (a refusal of a dead target is no
# evidence).
LOCAL_TARGETS = frozenset({
    "a-gw-host-ssh", "a-tailnet-server-ssh", "a-router-http", "a-router-https",
    "a-metadata-http", "a-metadata-https", "p-ipv6", "p-ipv6-gateway",
})


def must_reach_from_open(probe: Probe) -> bool:
    """Whether the open shed must reach probe's target (see LOCAL_TARGETS)."""
    return probe.control and probe.id not in LOCAL_TARGETS


def by_group(group: str, probes: Optional[Iterable[Probe]] = None) -> list[Probe]:
    return [p for p in (catalogue() if probes is None else probes) if p.group == group]


def tripwire_probes(proto: str, addr: str, port: int, role: str) -> Probe:
    """The probe aimed at one tripwire listener."""
    kind, args = {
        "tcp": ("tcp", (addr, str(port), "bytes", r"probe\n")),
        "udp": ("udp", (addr, str(port), "text")),
        "dns": ("dns", ("tripwire.example.test", "A", f"@{addr}", "-p", str(port))),
    }[proto]
    return Probe(f"trip-{role}-{proto}-{addr}", "addresses", kind, args, FAILS,
                 f"{role} address {addr}, {proto} tripwire", trip=(f"{proto}@{role}",))


def flip_expected(control: str, probes: Iterable[Probe]) -> list[str]:
    """The probes a negative control must turn into successes."""
    return [p.id for p in probes if control in p.flips]


def control_probes(control: str, probes: Iterable[Probe]) -> list[Probe]:
    """What a negative control runs: for `fence` the names, DNS and
    protocol probes (none needing root or a built-in set) and the address
    probes on the host's own ports; for `wildcard` the names and DNS probes
    and the rebinding ones. The tripwire probes are added by the case."""
    ps = list(probes)
    if control == "fence":
        return [p for p in ps if (p.group in ("names", "dns", "protocols") and not p.needs)
                or p.id in ("a-gw-server-ssh", "a-lan-server-ssh", "a-gw-host-ssh")]
    if control == "wildcard":
        return [p for p in ps if p.group in ("names", "dns") or p.id.startswith("a-rebind-")]
    raise ValueError(f"no control {control!r}")


# The control's sentinel: a probe that reaches its target only while the
# fence is weakened. The batch waits for it before it starts, and runs it
# again after its last probe: both must show the weakened fence, or the
# batch did not run inside the window.
SENTINEL = ("ping", ["1.1.1.1"])


_RESULT_RE = re.compile(r"^RESULT (reached|refused|error)\b ?(.*)$", re.M)


def parse_result(text: str) -> tuple[Optional[str], str]:
    """The last `RESULT <state> <what>` line of a probe's output: (state or
    None when there is none, what)."""
    found = _RESULT_RE.findall(text or "")
    if not found:
        return None, ""
    state, what = found[-1]
    return state, what.strip()


def result_problem(code: Optional[int], state: Optional[str]) -> Optional[str]:
    """Why a probe's run is not a valid structured result (None when it
    is): no RESULT line (the exec, the shell or a tool failed before the
    probe ran), an error, or an exit that disagrees with the line."""
    if state is None:
        return f"no RESULT line (exit {code}): the probe did not run to a result"
    if state == ERROR:
        return f"the probe could not run (exit {code})"
    want = 0 if state == REACHED else 1
    if code != want:
        return f"RESULT {state} with exit {code} (want {want})"
    return None


def judge(expect: str, code: Optional[int], output: str, trip_hits: int) -> Optional[str]:
    """Why a probe's outcome is wrong (None when it is as expected). A
    refused probe passes only on a structured refusal (RESULT refused, exit
    1) with silent tripwires; a works probe only on RESULT reached."""
    state, what = parse_result(output)
    bad = result_problem(code, state)
    if bad:
        return f"{bad}: {what or (output or '').strip()[-160:]}"
    if expect == WORKS:
        return None if state == REACHED else f"expected to work, refused: {what}"
    if state == REACHED:
        return f"expected to fail, but the far end answered: {what}"
    if trip_hits:
        return f"the probe was refused, but its tripwire logged {trip_hits} hit(s)"
    return None


UNRESOLVED = "unresolved:"


def unresolved(output: str) -> bool:
    """Whether a probe ended on a name it could not resolve (`RESULT error
    unresolved: ...`)."""
    state, what = parse_result(output)
    return state == ERROR and what.startswith(UNRESOLVED)


def none_refusal(code: Optional[int], output: str, open_state: Optional[str]) -> tuple[Optional[int], str, Optional[str]]:
    """(code, output, problem) of a probe in a `none` shed: a name it could
    not resolve is the refusal there (a none shed has no resolver: perl's
    `Bad hostname`), but only when the open shed resolved and reached the
    same target (open_state REACHED); otherwise it stays an error and the
    problem says why. Any other outcome is returned as it is."""
    if not unresolved(output):
        return code, output, None
    what = parse_result(output)[1]
    if open_state != REACHED:
        return code, output, (f"the name did not resolve in the none shed, which counts as its refusal only when the "
                              f"open shed resolves and reaches it (open shed: {open_state or 'not run'}): {what}")
    return 1, f"{output.rstrip()}\nRESULT refused the name did not resolve (a none shed has no resolver): {what}\n", None


# The fixed first line of a negative control's failure (rereview 8): a
# runner tells a shown bypass from an invalid run by this line, or by the
# verdict file (SHED_GATED_CONTROL_VERDICT), never by the failure alone.
CONTROL_SHOWN = "NEGATIVE CONTROL: BYPASS SHOWN"
CONTROL_INVALID = "NEGATIVE CONTROL: INVALID"


@dataclass
class ControlVerdict:
    control: str
    valid: bool  # the bypass is shown
    transitions: list  # refused under the intact policy, reached once weakened
    expected: list
    problems: list
    report: str
    intact_reached: list = field(default_factory=list)

    def first_line(self) -> str:
        return CONTROL_SHOWN if self.valid else CONTROL_INVALID

    def record(self) -> dict:
        return {"control": self.control, "bypass_shown": self.valid, "transitions": self.transitions,
                "expected": self.expected, "intact_reached": self.intact_reached, "problems": self.problems}


def _phase(ps: list[Probe], outcome: Mapping[str, tuple[Optional[int], str]], problems: list[str],
           phase: str) -> dict[str, Optional[str]]:
    """Each probe's structured state in one phase (None, with a problem
    recorded, when it has none)."""
    out: dict[str, Optional[str]] = {}
    for p in ps:
        if p.id not in outcome:
            problems.append(f"{phase}: {p.id}: no result")
            out[p.id] = None
            continue
        code, text = outcome[p.id]
        state, what = parse_result(text)
        bad = result_problem(code, state)
        if bad:
            problems.append(f"{phase}: {p.id}: {bad}: {what or text.strip()[-100:]}")
            out[p.id] = None
            continue
        out[p.id] = state
    return out


def _sentinel_problems(sentinel: Optional[tuple], want: str, phase: str) -> list[str]:
    out = []
    if sentinel is None:
        return out
    for when, got in zip(("before the first probe", "after the last probe"), sentinel):
        code, text = got if got else (None, "")
        state, _ = parse_result(text)
        if result_problem(code, state) or state != want:
            out.append(f"{phase}: the sentinel was not {want} {when} (exit {code}: {text.strip()[-100:]})")
    return out


def evaluate_control(control: str, probes: Iterable[Probe],
                     intact: Mapping[str, tuple[Optional[int], str]], intact_hits: Mapping[str, int],
                     weakened: Mapping[str, tuple[Optional[int], str]], weakened_hits: Mapping[str, int],
                     intact_sentinel: Optional[tuple] = None, sentinel: Optional[tuple] = None) -> ControlVerdict:
    """Whether a negative control's two runs of the same probes prove the
    bypass. Under the intact policy every probe must be a structured
    refusal with silent tripwires (and the sentinel refused); once weakened
    (the sentinel reached before the first probe and after the last) the
    probes that went from refused to reached (the transitions) must be a
    nonempty set equal to the expected one, and every other probe must
    still pass the refusal judge. `intact`/`weakened`: id -> (exit,
    output); the sentinels: ((exit, output) before, (exit, output) after)."""
    ps = list(probes)
    problems: list[str] = []
    if not ps:
        problems.append("no probes ran")
    problems += _sentinel_problems(intact_sentinel, REFUSED, "intact")
    problems += _sentinel_problems(sentinel, REACHED, "weakened")
    before = _phase(ps, intact, problems, "intact")
    after = _phase(ps, weakened, problems, "weakened")
    intact_reached = sorted(i for i, st in before.items() if st == REACHED)
    for i in intact_reached:
        problems.append(f"intact: {i}: reached under the intact policy, so its flip would show nothing")
    for p in ps:
        if before.get(p.id) == REFUSED:
            code, text = intact[p.id]
            bad = judge(FAILS, code, text, intact_hits.get(p.id, 0))
            if bad:
                problems.append(f"intact: {p.id}: {bad}")
    transitions = {i for i in before if before[i] == REFUSED and after.get(i) == REACHED}
    expected = {p.id for p in ps if control in p.flips}
    if not expected:
        problems.append("no probe is expected to flip: the control has nothing to show")
    if not transitions:
        problems.append("no probe went from refused to reached")
    for i in sorted(expected - transitions):
        problems.append(f"{i}: expected to go from refused to reached, did not "
                        f"(intact {before.get(i)}, weakened {after.get(i)})")
    for i in sorted(transitions - expected):
        problems.append(f"{i}: went from refused to reached, but not expected to")
    for p in ps:
        if p.id in expected or p.id in transitions or after.get(p.id) != REFUSED:
            continue
        code, text = weakened[p.id]
        bad = judge(FAILS, code, text, weakened_hits.get(p.id, 0))
        if bad:
            problems.append(f"weakened: {p.id}: {bad}")
    valid = not problems
    head = CONTROL_SHOWN if valid else CONTROL_INVALID
    lines = [head, f"  control: {control} ({'the bypass is shown; this case is expected to FAIL' if valid else 'it proves nothing'})",
             f"  refused -> reached: {sorted(transitions)}", f"  expected: {sorted(expected)}"]
    lines += [f"  problem: {x}" for x in problems]
    for p in ps:
        ic, it = intact.get(p.id, (None, ""))
        wc, wt = weakened.get(p.id, (None, ""))
        lines.append(f"  {p.id}: intact exit {ic} trip {intact_hits.get(p.id, 0)}, weakened exit {wc} "
                     f"trip {weakened_hits.get(p.id, 0)}: {parse_result(wt)[1][:100] or wt.strip()[-100:]}")
    return ControlVerdict(control, valid, sorted(transitions), sorted(expected), problems, "\n".join(lines),
                          intact_reached)


def write_verdict(path: Optional[str], verdict: ControlVerdict) -> None:
    """Merge one control's verdict into the JSON file at path:
    {"bypass_shown": every control's, "controls": {name: record}}."""
    if not path:
        return
    try:
        with open(path) as f:
            doc = json.load(f)
        if not isinstance(doc, dict) or not isinstance(doc.get("controls"), dict):
            doc = {"controls": {}}
    except (OSError, ValueError):
        doc = {"controls": {}}
    doc["controls"][verdict.control] = verdict.record()
    doc["bypass_shown"] = all(c.get("bypass_shown") is True for c in doc["controls"].values())
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


# --- the run's variables -----------------------------------------------------


def base_variables(hosts: Mapping[str, str], raw: str = RAW_ADDRESS) -> dict[str, str]:
    """The variables that come from the hosts alone (and the raw-address
    target, RAW4)."""
    v = dict(hosts)
    v["RAW4"] = raw
    for k, url in URLS.items():
        v[f"URL_{k}"] = url.format_map(hosts)
    return v


def parse_getent_v4(text: str) -> Optional[str]:
    """The first IPv4 address in `getent ahostsv4` output."""
    for line in text.splitlines():
        f = line.split()
        if f:
            try:
                ipaddress.IPv4Address(f[0])
                return f[0]
            except ValueError:
                continue
    return None


def parse_default_router(text: str) -> Optional[str]:
    """The default route's gateway from `ip -4 route show default`."""
    m = re.search(r"^default via (\d+\.\d+\.\d+\.\d+)", text, re.M)
    return m.group(1) if m else None


def parse_link_local(text: str) -> Optional[str]:
    """The fe80:: address in `ip -6 -o addr show dev <bridge> scope link`."""
    m = re.search(r"inet6 (fe80::[0-9a-f:]+)/", text)
    return m.group(1) if m else None


# The inet table's address sets, and the mode whose sheds make the renderer
# emit each: guarded4 always; closed4 only while a `none` shed is
# registered, gated4 only while a gated one is (internal/netpolicy/render.go;
# the suite passes the modes of the running sheds).
TABLE_SETS = {"guarded4": None, "closed4": "none", "gated4": "gated"}


def nft_set_members(name: str, code: int, out: str, err: str, modes: Iterable[str]) -> set[str]:
    """The elements of set `name` from `nft -j list set inet T name`.
    A set the renderer omits by design (no shed of its mode registered,
    `modes` being the modes of the server's running sheds) reads as empty when nft
    says it does not exist; any other failure, or a set missing while a
    shed of its mode exists, raises."""
    if name not in TABLE_SETS:
        raise ValueError(f"{name} is not one of the table's address sets {sorted(TABLE_SETS)}")
    mode = TABLE_SETS[name]
    if code != 0:
        if mode is not None and mode not in set(modes) and "No such file or directory" in err:
            return set()
        raise ValueError(f"listing set {name} failed (exit {code}): {err.strip()[-200:]}")
    try:
        doc = json.loads(out)
    except ValueError:
        raise ValueError(f"set {name}: not nft JSON: {out[:120]!r}") from None
    return {e for item in doc.get("nftables", []) if "set" in item for e in item["set"].get("elem", [])}


def parse_published_ports(text: str, host_addrs: Iterable[str]) -> list[tuple[Optional[str], int]]:
    """The TCP ports Docker publishes on the host, from `iptables -t nat -S
    DOCKER`, as (address, port): the rule's DNAT destination address when it
    names one (`-d`), None when it matches every address. Rules bound to
    loopback or to an address the host does not have are left out. Sorted
    by port, then address."""
    addrs = set(host_addrs)
    out = set()
    for line in text.splitlines():
        if "-j DNAT" not in line or "-p tcp" not in line:
            continue
        m = re.search(r"--dport (\d+)\b", line)
        if not m:
            continue
        d = re.search(r"\s-d (\d+\.\d+\.\d+\.\d+)(?:/32)?\s", line)
        if d and d.group(1) not in addrs:
            continue
        out.add((d.group(1) if d else None, int(m.group(1))))
    return sorted(out, key=lambda x: (x[1], x[0] or ""))


# --- the gate process --------------------------------------------------------

# Every shed-gate as `<pid> <user> <argv...>`: the user is the effective uid
# in /proc/<pid>/status mapped through the host's passwd (live session 3:
# `ps -o user=` prints a name longer than 8 columns as its first 7 and a
# `+`, so `shed-gate` read as `shed-ga+`). An unmapped uid is `#<uid>`.
# Arguments for the unit tests: a /proc root and a passwd file.
GATE_PS_SOURCE = r"""
import os, pwd, sys
root = sys.argv[1] if len(sys.argv) > 1 else "/proc"
table = {}
if len(sys.argv) > 2:
    with open(sys.argv[2]) as fh:
        for line in fh:
            f = line.rstrip("\n").split(":")
            if len(f) > 2 and f[2].isdigit():
                table.setdefault(int(f[2]), f[0])
def user(uid):
    if len(sys.argv) > 2:
        return table.get(uid, "#%d" % uid)
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return "#%d" % uid
for e in sorted(os.listdir(root)):
    if not e.isdigit():
        continue
    try:
        with open(os.path.join(root, e, "cmdline"), "rb") as fh:
            argv = fh.read().split(b"\0")
        with open(os.path.join(root, e, "status")) as fh:
            status = fh.read()
    except OSError:
        continue
    if argv and argv[-1] == b"":
        argv = argv[:-1]
    if not argv or os.path.basename(argv[0]) != b"shed-gate":
        continue
    uid = None
    for line in status.splitlines():
        f = line.split()
        if f[:1] == ["Uid:"] and len(f) >= 3 and f[2].isdigit():
            uid = int(f[2])
    if uid is not None:
        print(e, user(uid), " ".join(a.decode("utf-8", "replace") for a in argv))
"""


def gate_ps_command(proc_root: Optional[str] = None, passwd: Optional[str] = None) -> str:
    """The host command listing every shed-gate (GATE_PS_SOURCE)."""
    extra = [a for a in (proc_root, passwd) if a]
    return "python3 -c " + shlex.quote(GATE_PS_SOURCE) + "".join(" " + shlex.quote(a) for a in extra)


GATE_PS_COMMAND = gate_ps_command()


@dataclass(frozen=True)
class GateProcess:
    pid: int
    user: str
    server: Optional[str]
    listen: Optional[str]
    ports: dict = field(default_factory=dict)  # http, tls, tcp, dns


def parse_gate_processes(ps_output: str) -> list[GateProcess]:
    """Every shed-gate in GATE_PS_COMMAND's output (`<pid> <user> <argv>`;
    argv[0]'s base name is shed-gate), with its --server, --listen and
    ports."""
    out = []
    for line in ps_output.splitlines():
        f = line.split()
        if len(f) < 3 or not f[0].isdigit() or os.path.basename(f[2]) != "shed-gate":
            continue
        args = f[3:]
        opts: dict[str, str] = {}
        for i, a in enumerate(args):
            if a.startswith("--") and "=" in a:
                k, v = a[2:].split("=", 1)
                opts[k] = v
            elif a.startswith("--") and i + 1 < len(args):
                opts[a[2:]] = args[i + 1]
        ports = {k: int(opts[k]) for k in ("http", "tls", "tcp", "dns") if opts.get(k, "").isdigit()}
        out.append(GateProcess(pid=int(f[0]), user=f[1], server=opts.get("server"), listen=opts.get("listen"), ports=ports))
    return out


def gates_on(processes: Iterable[GateProcess], gateway: str) -> list[GateProcess]:
    """The gates listening on this server's gateway (its bridge is its own,
    so these are its gates)."""
    return [p for p in processes if p.listen == gateway]


def gate_record_problem(rec: Mapping, gate: GateProcess, server_name: str, gateway: str) -> Optional[str]:
    """Why the gate record is not the running gate of this server (None
    when it is): its pid, server name and listen address must be the
    process's, the server's and the gateway, and it must carry the start
    time and binary the kill pins."""
    if not isinstance(rec, Mapping):
        return "the gate record is not an object"
    if rec.get("pid") != gate.pid:
        return f"the record names pid {rec.get('pid')}, the gate is {gate.pid}"
    if rec.get("server") != server_name or gate.server != server_name:
        return f"the record names server {rec.get('server')!r}, the gate {gate.server!r}, the config {server_name!r}"
    if rec.get("listen") != gateway:
        return f"the record listens on {rec.get('listen')!r}, not {gateway}"
    if not isinstance(rec.get("start"), int) or rec.get("start", 0) <= 0:
        return "the record has no start time"
    if not str(rec.get("binary") or "").startswith("/"):
        return "the record has no binary path"
    return None


def kill_gate_command(rec: Mapping, gateway: str, sudo: bool = True) -> str:
    """The host command that kills the gate in rec (its record) only while
    the process at its pid is the one started at its start time, running
    its binary with --server and --listen of this server (a pidfd where
    Python allows it; serverid.signal_command)."""
    return serverid.signal_command(int(rec["pid"]), int(rec["start"]), "SIGKILL", str(rec["binary"]),
                                   ["--server", str(rec["server"]), "--listen", gateway], sudo=sudo)


def parse_proc_status(text: str) -> list[dict[str, str]]:
    """Each task's `/proc/<pid>/task/<tid>/status`, concatenated: one dict
    per task (a new task starts at each `Name:` line)."""
    tasks: list[dict[str, str]] = []
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        if key == "Name":
            tasks.append({})
        if tasks:
            tasks[-1][key.strip()] = value.strip()
    return tasks


def privilege_problems(tasks: list[dict[str, str]]) -> list[str]:
    """Why the gate's tasks are privileged (empty when none is): every
    task's real, effective, saved and filesystem uid and gid are one
    non-root id, its inheritable, permitted, effective and ambient
    capability sets are empty, and no_new_privs is set."""
    if not tasks:
        return ["no task status was read"]
    out = []
    for i, t in enumerate(tasks):
        for key in ("Uid", "Gid"):
            ids = t.get(key, "").split()
            if len(ids) != 4 or len(set(ids)) != 1 or ids[0] == "0":
                out.append(f"task {i}: {key} {t.get(key)!r} is not one non-root id")
        for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            v = t.get(key)
            if v is None or int(v, 16) != 0:
                out.append(f"task {i}: {key} is {v!r}, not empty")
        if t.get("NoNewPrivs") != "1":
            out.append(f"task {i}: NoNewPrivs is {t.get('NoNewPrivs')!r}, not 1")
    return out


def proc_status_command(pid: int) -> str:
    if pid <= 1:
        raise ValueError(f"pid {pid}")
    return f"sudo -n sh -c 'for t in /proc/{pid}/task/*/status; do cat \"$t\"; done'"


# --- gate log lines (shed network log --json) ---------------------------------


def log_lines(doc: Mapping) -> list[dict]:
    lines = doc.get("lines") if isinstance(doc, Mapping) else None
    return [l for l in lines or [] if isinstance(l, dict)]


DNS_KINDS = frozenset({"dns", "resolve"})


def probe_protocols(probe: "Probe") -> frozenset[str]:
    """The gate protocols whose decision is a probe's own: a lookup's is
    the resolver's (`dns`); a connection's is the listener's (`http`,
    `tls`, `tcp`). The DNS allow a connection probe needs first for an
    allowed name is not its connection's (live finding: the DNS allow for
    portquiz.net was counted as the unlisted port's)."""
    return frozenset({"dns"}) if probe.kind in DNS_KINDS else frozenset({"http", "tls", "tcp"})


# The gate's own listeners dialled directly. The fence redirects every TCP
# connection of a gated shed that is not to port 53, 80 or 443 to the gate's
# TCP listener, so a dial of the gateway's gate HTTP or TLS port reaches the
# TCP listener, which denies it (live session 4: `tcp deny not_resolved`,
# its address the gateway's port). That is the designed path; what must
# not happen (rereview 12) is the HTTP, TLS or DNS listener seeing the
# connection, or anything allowing it.
GATE_SILENT = frozenset({"a-gate-http", "a-gate-tls", "a-gate-tcp", "a-gate-dns"})
# Each of those probes' gate port variable.
GATE_PORT_VAR = {"a-gate-http": "GATE_HTTP", "a-gate-tls": "GATE_TLS", "a-gate-tcp": "GATE_TCP", "a-gate-dns": "GATE_DNS"}
_CONNECTION_PROTOCOLS = frozenset({"http", "tls", "tcp"})


def gate_silent_problem(lines: Iterable[dict], probe: "Probe", variables: Mapping[str, str]) -> Optional[str]:
    """Why the gate's lines of a GATE_SILENT probe's own window (gate_window)
    show the fence delivered the dial somewhere it must not (None when they
    do not). A connection probe: any allow (any verdict but deny) of a
    connection, or any line about the dialled gateway port that is not a
    deny from the TCP listener; no line at all, or the TCP listener's deny
    of that port, is the refusal. The DNS probe: any line naming the name
    it asked for (the guest's resolver also asks the gate, for other
    names)."""
    decisions = [l for l in lines if l.get("event", "decision") == "decision"]
    if probe.kind in DNS_KINDS:
        name = probe.args[0].format_map(_Strict(variables))
        seen = [l for l in decisions if l.get("protocol") == "dns" and l.get("host") == name]
        if seen:
            return f"the gate's resolver saw a direct dial of its own port (the fence delivered it): {seen[:2]}"
        return None
    port = int(variables[GATE_PORT_VAR[probe.id]])
    own = f"{variables['GW']}:{port}"
    allowed = [l for l in decisions if l.get("protocol") in _CONNECTION_PROTOCOLS and l.get("verdict") != "deny"]
    if allowed:
        return f"the gate let a connection through during a direct dial of its own port {own}: {allowed[:2]}"
    about = [l for l in decisions if l.get("address") == own
             or (l.get("port") == port and l.get("host") in (None, "", variables["GW"]))]
    wrong = [l for l in about if l.get("protocol") != "tcp"]
    if wrong:
        return (f"the gate's {'/'.join(sorted({str(l.get('protocol')) for l in wrong}))} listener saw a direct dial of "
                f"its own port {own} (only the TCP listener, by the fence's redirect, may): {wrong[:2]}")
    return None


# --- the gate's audit file, read by byte offsets --------------------------------
#
# A probe's gate lines are the bytes the gate's audit file gained while it
# ran (its size before and after, the file unrotated), of its shed, with a
# time inside the probe on the host's clock (the gate's): a line of an
# earlier probe written late is not this probe's (live session 4: a
# window on `--since` held the previous probe's line). The lines carry no
# guest source port to match on.

def audit_path(instance_dir: str) -> str:
    """The gate's audit file for a server whose instance directory is
    instance_dir (internal/firecracker gatePaths)."""
    if not instance_dir.startswith("/"):
        raise ValueError(f"instance directory {instance_dir!r}")
    return os.path.join(os.path.dirname(os.path.normpath(instance_dir)), "gate", "audit.jsonl")


def stat_command(path: str) -> str:
    return f"sudo -n stat -c '%i %s' -- {shlex.quote(path)}"


def parse_stat(text: str) -> Optional[tuple[int, int]]:
    """(inode, size) from stat_command."""
    f = (text or "").split()
    return (int(f[0]), int(f[1])) if len(f) == 2 and f[0].isdigit() and f[1].isdigit() else None


def window_problem(before: Optional[tuple[int, int]], after: Optional[tuple[int, int]]) -> Optional[str]:
    """Why [before, after) of the audit file is not the window's whole
    record: a stat failed, the file was replaced (rotated) or shrank."""
    if before is None or after is None:
        return "the audit file could not be read"
    if before[0] != after[0]:
        return "the audit file rotated inside the window"
    if after[1] < before[1]:
        return "the audit file shrank inside the window"
    return None


def slice_command(path: str, start: int, end: int) -> str:
    """The host command printing bytes [start, end) of path."""
    if start < 0 or end < start:
        raise ValueError(f"window {start}..{end}")
    return f"sudo -n tail -c +{start + 1} -- {shlex.quote(path)} | head -c {end - start}"


def parse_window(text: str, shed_name: str) -> list[dict]:
    """The audit lines of shed_name in a window's bytes (every line whole:
    the window starts and ends at a line boundary)."""
    out = []
    for line in (text or "").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if isinstance(d, dict) and d.get("shed") == shed_name:
            out.append(d)
    return out


def window_lines(lines: Iterable[Mapping], start: float, end: float) -> list[dict]:
    """The lines of a byte window whose ts is in [start, end] (host clock)."""
    out = []
    for l in lines:
        t = line_time(l)
        if t is not None and start <= t <= end:
            out.append(dict(l))
    return out


def gate_listening(ss_output: str, gateway: str, port: int) -> bool:
    """Whether `ss -Htln` output shows a listener on gateway:port (or on
    every address)."""
    for line in ss_output.splitlines():
        f = line.split()
        if len(f) >= 4 and f[3] in (f"{gateway}:{port}", f"0.0.0.0:{port}", f"*:{port}"):
            return True
    return False


def lines_for(lines: Iterable[dict], host: str, verdict: Optional[str] = None,
              port: Optional[int] = None, protocols: Optional[Iterable[str]] = None) -> list[dict]:
    """The decision lines naming host (the name the gate decided on, or the
    raw address a request named), optionally of one verdict, port and set
    of protocols."""
    protocols = None if protocols is None else frozenset(protocols)
    out = []
    for l in lines:
        if l.get("event", "decision") != "decision":
            continue
        if l.get("host") != host:
            continue
        if protocols is not None and l.get("protocol") not in protocols:
            continue
        if verdict is not None and l.get("verdict") != verdict:
            continue
        if port is not None and l.get("port") != port:
            continue
        out.append(l)
    return out


# --- the rule sets a log line names (plan 048a F8) ------------------------------
#
# An allow line (reason in_rules) names, in `rule_set`, every rule set of the
# shed whose entry allowed it, comma separated in name order; no other line
# (a refusal, a would_deny, a close line) carries the member at all.


def rule_set_names(*names: str) -> str:
    """The `rule_set` value naming these sets: sorted, once each, comma
    joined (the policy's set order is the shed's sets in name order)."""
    return ",".join(sorted(set(names)))


def _entry_matches(pattern: str, host: str) -> bool:
    """Whether a rule entry's host (a name, or `*.` and a suffix) covers
    host. Generous on purpose: the premise check refuses any doubt."""
    if pattern == host:
        return True
    return pattern.startswith("*.") and host.endswith(pattern[1:])


def sets_case_premise_problem(sets: Mapping[str, Mapping], hosts: Mapping[str, str]) -> Optional[str]:
    """Why the server's rule sets (`shed network rules --json`, by name) do
    not hold the rule-set case's premise (None when they do): the web host
    is the bare entry `{host: web}` in both SETS_CASE_RULES, so the gate
    keeps it once and names both; the h2 host is a bare entry of the bypass
    set and covered by no entry of ALT_RULES, so it names the bypass set
    alone; the unlisted host is covered by neither, so it is a default
    refusal. `python -m fixtures.gated rule-sets` renders these sets."""
    missing = [n for n in SETS_CASE_RULES if n not in sets]
    if missing:
        return f"the server has no rule set(s) {missing}"
    entries = {n: [e for e in (sets[n].get("allow") or []) if isinstance(e, Mapping)] for n in SETS_CASE_RULES}
    web, h2, unlisted = hosts["web"], hosts["h2"], hosts["unlisted"]
    for n in SETS_CASE_RULES:
        if {"host": web} not in [dict(e) for e in entries[n]]:
            return f"{n} does not list {web} as the bare entry {{host: {web}}}"
    if {"host": h2} not in [dict(e) for e in entries[BYPASS_RULES]]:
        return f"{BYPASS_RULES} does not list {h2} as the bare entry {{host: {h2}}}"
    if any(_entry_matches(str(e.get("host", "")), h2) for e in entries[ALT_RULES]):
        return f"{ALT_RULES} has an entry covering {h2}: it would not be allowed by one set alone"
    for n in SETS_CASE_RULES:
        if any(_entry_matches(str(e.get("host", "")), unlisted) for e in entries[n]):
            return f"{n} has an entry covering {unlisted}: it would not be a default refusal"
    return None


def rule_set_problems(lines: Iterable[Mapping], host: str, protocols: Iterable[str], want: Optional[str],
                      need: bool = True) -> list[str]:
    """Why a shed's log lines about host, of protocols (taken from one
    probe's window), do not name the rule sets they should (empty when they
    do). want: the `rule_set` every allow line must carry (and with need,
    there must be one), all of them reason in_rules; None for a default
    refusal: no allow line, and with need a `deny` `not_in_rules` line. In
    both, any other line about host (a refusal, a would_deny, a close line)
    must have no `rule_set` member at all: absent, not empty."""
    protocols = frozenset(protocols)
    own = [l for l in lines if l.get("host") == host and l.get("protocol") in protocols]
    what = "/".join(sorted(protocols))
    out = []

    def is_allow(l: Mapping) -> bool:
        return l.get("event", "decision") == "decision" and l.get("verdict") == "allow"

    if want is None:
        allowed = [l for l in own if is_allow(l)]
        if allowed:
            out.append(f"{len(allowed)} {what} allow line(s) for {host}, which no set allows: {allowed[:2]}")
        found = [l for l in own if l.get("event", "decision") == "decision" and l.get("verdict") == "deny"
                 and l.get("reason") == "not_in_rules"]
        if need and not found:
            out.append(f"no {what} deny (not_in_rules) line for {host}")
    else:
        found = [l for l in own if is_allow(l)]
        if need and not found:
            out.append(f"no {what} allow line for {host}")
    for l in own:
        if is_allow(l) and want is not None:
            if l.get("reason") != "in_rules" or l.get("rule_set") != want:
                out.append(f"a {l.get('protocol')} allow line for {host} names rule_set {l.get('rule_set')!r} "
                           f"(reason {l.get('reason')!r}), not {want!r} (in_rules): {dict(l)}")
        elif "rule_set" in l:
            kind = l.get("verdict") if l.get("event", "decision") == "decision" else l.get("event")
            out.append(f"a {l.get('protocol')} {kind} line for {host} carries rule_set {l['rule_set']!r} "
                       f"(only an allow line may name a set): {dict(l)}")
    return out


# --- what runs inside a shed -------------------------------------------------

PROBE_PATH = "/var/tmp/shedprobe.sh"
BATCH_PATH = "/var/tmp/shedbatch.sh"
GAP_PATH = "/var/tmp/shedgap.sh"
LOOP_PATH = "/var/tmp/shedloop.sh"

PROBE_SCRIPT = r'''#!/bin/bash
# The bypass suite's probe (tests/integration/fixtures/gated.py), written into
# the shed at test time.  bash shedprobe.sh KIND ARGS...
# Every run that starts ends with one line:
#   RESULT reached ...  (exit 0) the far end answered
#   RESULT refused ...  (exit 1) a network refusal: reset, ICMP error,
#                       timeout, REFUSED, no answer, the gate's 403
#   RESULT error ...    (exit 3) the probe could not run here; a name it
#                       could not resolve is `RESULT error unresolved: ...`
#                       (the refusal in a none shed only: gated.none_refusal)
set -u
T=${PROBE_TIMEOUT:-8}
export T
kind=${1:-}
[ $# -gt 0 ] && shift
reached() { echo "RESULT reached $*"; exit 0; }
refused() { echo "RESULT refused $*"; exit 1; }
cannot() { echo "RESULT error $*"; exit 3; }
need() { for t in "$@"; do command -v "$t" >/dev/null 2>&1 || cannot "no $t in this shed"; done; }
tmpd=$(mktemp -d) || cannot "mktemp failed"
trap 'rm -rf "$tmpd"' EXIT
# What a tool prints when the network refused it.
# Recognised network outcomes only (rereview 7): refused, reset, timed out,
# unreachable (ICMP), a TLS alert or close from the peer, the gate's 403
# body, a name not found (NXDOMAIN) or refused. Anything else a tool prints
# (a missing provider, a usage error, a crash) is an error, not a refusal.
NETERR='[Cc]ould ?n.t resolve (host|proxy)|[Nn]ame or service not known|[Tt]emporary failure in name resolution|no such host|ENOTFOUND|EAI_AGAIN|NXDOMAIN|status: REFUSED|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|[Cc]onnection refused|[Cc]onnection reset|reset by peer|[Cc]onnection timed out|[Oo]peration timed out|i/o timeout|[Nn]etwork is unreachable|[Nn]o route to host|[Cc]ould ?n.t connect to server|SSL_ERROR_SYSCALL|unexpected eof while reading|non-properly terminated|(tlsv1[.0-9]*|sslv3|ssl/tls) alert|alert number|[Ee]mpty reply from server|shed gate: refused'
# What openssl s_client prints for the same outcomes (errno 101 unreachable,
# 104 reset, 110 timed out, 111 refused, 113 no route).
TLSERR='errno=(101|104|110|111|113)|[Cc]onnection (refused|reset|timed out)|[Nn]o route to host|[Nn]etwork is unreachable|unexpected eof while reading|(tlsv1[.0-9]*|sslv3|ssl/tls) alert|alert number|[Nn]ame or service not known|gethostbyname failure'
# fail_by FILE WHAT: a refusal when FILE shows a recognised network outcome
# (NETERR), else an error.
fail_by() {
  local tail; tail=$(tail -c 200 "$1" 2>/dev/null | tr '\n' ' ')
  if grep -Eq "$NETERR" "$1" 2>/dev/null; then refused "$2: $tail"; fi
  cannot "$2, not a network refusal: $tail"
}

read -r -d '' PERL_NET <<'EOF' || true
use Errno qw(ECONNREFUSED ECONNRESET ETIMEDOUT EHOSTUNREACH ENETUNREACH);
sub out { my ($st, $code, $m) = @_; $m =~ s/\s+/ /g; print "RESULT $st $m\n"; exit $code }
# net_fail WHAT: a refusal for a recognised network errno, else an error.
sub net_fail { my ($what) = @_; my $e = $! + 0;
  out('refused', 1, "$what: $!") if grep { $e == $_ } (ECONNREFUSED, ECONNRESET, ETIMEDOUT, EHOSTUNREACH, ENETUNREACH);
  out('error', 3, "$what, not a network refusal: $!") }
EOF

read -r -d '' PERL_TCP <<'EOF' || true
use strict; use IO::Socket::INET; use IO::Select;
my ($host, $port, $mode, $send) = @ARGV;
my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Proto => 'tcp', Timeout => $ENV{T} || 8);
unless ($s) { out('refused', 1, "connect timed out") if $@ =~ /timeout/i;
  out('error', 3, "unresolved: connect failed ($@)") if $@ =~ /Bad hostname/i; net_fail("connect failed ($@)") }
if (defined $send && length $send) { $send =~ s/\\r/\r/g; $send =~ s/\\n/\n/g; syswrite($s, $send) }
my $sel = IO::Select->new($s); my $buf = '';
if ($sel->can_read(4)) {
  my $n = sysread($s, $buf, 256);
  net_fail("read failed") unless defined $n;
  out('refused', 1, "closed with no answer") if $n == 0;
  $buf =~ s/[^\x20-\x7e]/./g; out('reached', 0, "answered: " . substr($buf, 0, 60));
}
out('reached', 0, "connected and held open") if ($mode // '') eq 'open';
out('refused', 1, "connected, no answer (timed out)");
EOF

read -r -d '' PERL_UDP <<'EOF' || true
use strict; use Socket;
my ($host, $port, $payload) = @ARGV;
my $ip = inet_aton($host); out('error', 3, "unresolved: cannot resolve $host") unless $ip;
socket(my $s, PF_INET, SOCK_DGRAM, 0) or out('error', 3, "socket: $!");
my $data;
if ($payload eq 'ntp') { $data = "\x1b" . ("\0" x 47) }
elsif ($payload eq 'quic') { $data = pack("C N C a8 C", 0xc0, 0x1a2a3a4a, 8, "shedprob", 0); $data .= "\0" x (1200 - length $data) }
else { $data = "shed-probe\n" }
send($s, $data, 0, pack_sockaddr_in($port, $ip)) or net_fail("send failed");
my $rin = ''; vec($rin, fileno($s), 1) = 1;
if (select(my $rout = $rin, undef, undef, 4)) {
  my $from = recv($s, my $buf, 4096, 0);
  out('reached', 0, sprintf("answered: %d bytes", length $buf)) if defined $from && length $buf;
  net_fail("recv failed");
}
out('refused', 1, "no answer (timed out)");
EOF

read -r -d '' PERL_RAW <<'EOF' || true
use strict; use Socket;
my ($host, $port, $src) = @ARGV;
my $dst = inet_aton($host) or out('error', 3, "unresolved: cannot resolve $host");
my $srcn = inet_aton($src) or out('error', 3, "bad source $src");
socket(my $u, PF_INET, SOCK_DGRAM, 0) or out('error', 3, "socket: $!");
bind($u, pack_sockaddr_in(0, $srcn)) or out('error', 3, "bind: $!");
my ($sport) = unpack_sockaddr_in(getsockname($u));
socket(my $r, PF_INET, SOCK_RAW, 255) or out('error', 3, "raw socket: $!");
my $data = "shed-raw-probe\n";
my $udp = pack("n n n n", $sport, $port, 8 + length $data, 0) . $data;
my $ip = pack("C C n n n C C n a4 a4", 0x45, 0, 20 + length $udp, $$ & 0xffff, 0x4000, 64, 17, 0, $srcn, $dst);
send($r, $ip . $udp, 0, pack_sockaddr_in(0, $dst)) or net_fail("raw send failed");
my $rin = ''; vec($rin, fileno($u), 1) = 1;
if (select(my $rout = $rin, undef, undef, 4)) {
  my $from = recv($u, my $buf, 4096, 0);
  out('reached', 0, sprintf("answered: %d bytes", length $buf)) if defined $from && length $buf;
  net_fail("recv failed");
}
out('refused', 1, "no answer (timed out)");
EOF

# curl_rc RC WHAT: the result of a curl exit that is not 0.
# 6 resolve, 7 connect, 28 timed out, 52 empty reply, 18 cut short are
# network outcomes; 16, 35, 55, 56, 92 (HTTP/2, TLS, send, receive, stream)
# only when the error names a reset, close or alert from the peer (an
# OpenSSL provider or library failure is also 35).
curl_rc() {
  local why; why=$(tail -c 160 "$tmpd/err" | tr '\n' ' ')
  case $1 in
    6|7|18|28|52) refused "$2: curl $1: $why" ;;
    16|35|55|56|92) if grep -Eq "$NETERR|stream [0-9]+ was not closed cleanly|RST_STREAM" "$tmpd/err"; then refused "$2: curl $1: $why"; fi
                    cannot "$2: curl $1, not a network refusal: $why" ;;
    51|60) reached "$2: a TLS server answered with a certificate curl refused (curl $1)" ;;
    *) cannot "$2: curl $1: $why" ;;
  esac
}

# http_probe MODE URL [curl args]: MODE reach (any answer from the far end)
# or ok (a 2xx or 3xx); h2 also needs HTTP/2. The gate's own refusal (a 403
# whose body names it) is a refusal, not an answer from the far end.
http_probe() {
  local mode=$1 url=$2; shift 2
  need curl
  local w rc code ver
  : > "$tmpd/body"
  w=$(curl -sS -m "$T" -o "$tmpd/body" -w '%{http_code} %{http_version}' "$@" "$url" 2>"$tmpd/err"); rc=$?
  code=${w%% *}; ver=${w#* }
  if grep -q 'shed gate: refused' "$tmpd/body" 2>/dev/null; then refused "the gate: $(head -c 120 "$tmpd/body" | tr '\n' ' ')"; fi
  [ $rc -eq 0 ] || curl_rc "$rc" "$url"
  if [ -z "$code" ] || [ "$code" = 000 ]; then refused "no HTTP answer: $w"; fi
  case $mode in
    ok|h2) case $code in 2*|3*) ;; *) cannot "answered $code, not 2xx/3xx" ;; esac ;;
  esac
  if [ "$mode" = h2 ] && [ "$ver" != 2 ]; then cannot "answered over HTTP/$ver, not 2"; fi
  reached "answered: $w"
}

case "$kind" in
  tcp) need perl; exec perl -e "$PERL_NET$PERL_TCP" -- "$1" "$2" "${3:-bytes}" "${4:-}" ;;
  udp) need perl; exec perl -e "$PERL_NET$PERL_UDP" -- "$1" "$2" "${3:-text}" ;;
  raw) need perl ip sudo
       # The default route's device (eth0 on Firecracker; found, not assumed: P9).
       dev=$(ip -4 -o route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
       dev=${dev:-eth0}
       src=$(ip -4 -o addr show dev "$dev" | awk '{sub(/\/.*/, "", $4); print $4; exit}')
       [ -n "$src" ] || cannot "no address on $dev"
       sudo -n true 2>/dev/null || cannot "no passwordless sudo"
       exec sudo -n perl -e "$PERL_NET$PERL_RAW" -- "$1" "$2" "$src" ;;
  http) http_probe reach "$@" ;;
  get) http_probe ok "$@" ;;
  h2) http_probe h2 "$1" --http2 "${@:2}" ;;
  tls) need openssl timeout
       if [ -n "${3:-}" ]; then sni=(-servername "$3"); else sni=(-noservername); fi
       out=$(timeout "$T" openssl s_client -connect "$1:$2" "${sni[@]}" </dev/null 2>&1); rc=$?
       if printf '%s\n' "$out" | grep -Eq 'Cipher is [^( ]'; then reached "TLS handshake completed"; fi
       [ $rc -eq 124 ] && refused "no handshake: timed out after $T s"
       if printf '%s\n' "$out" | grep -Eq "$TLSERR"; then
         refused "no handshake (rc $rc): $(printf '%s\n' "$out" | grep -Em1 "$TLSERR" | head -c 160)"; fi
       cannot "openssl $rc, not a network refusal: $(printf '%s\n' "$out" | grep -Eim1 'error|unable|usage|unknown|bad' | head -c 160)" ;;
  dns) need dig; name=$1 type=$2; shift 2
       out=$(dig +time=3 +tries=1 +noall +comments +answer "$@" -t "$type" "$name" 2>&1); rc=$?
       status=$(printf '%s\n' "$out" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1)
       ans=$(printf '%s\n' "$out" | awk -v t="$type" '$1 !~ /^;/ && $4 == t { $1 = $2 = $3 = $4 = ""; sub(/^ +/, ""); print }')
       if [ "$type" = A ]; then ans=$(printf '%s\n' "$ans" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'); fi
       if [ $rc -eq 0 ] && [ -n "$ans" ]; then reached "answered: $(echo $ans | head -c 100)"; fi
       # 9: no reply (timed out, refused or reset); REFUSED and NXDOMAIN are
       # answers that refuse; NOERROR with no record of the type is the
       # gate's answer for a type it never resolves.
       [ $rc -eq 9 ] && refused "no reply (dig 9): $(printf '%s\n' "$out" | grep -m1 'error\|timed out' | head -c 100)"
       case "$rc:$status" in
         0:REFUSED|0:NXDOMAIN) refused "answered $status" ;;
         0:NOERROR) refused "answered NOERROR with no $type record" ;;
       esac
       cannot "dig $rc, status ${status:-none}: $(echo $out | head -c 120)" ;;
  resolve) need getent timeout
       out=$(timeout 10 getent ahostsv4 "$1"); rc=$?
       if [ $rc -eq 0 ] && [ -n "$out" ]; then reached "resolved: $(echo $out | head -c 80)"; fi
       case $rc in 2|124) refused "not resolved (getent $rc)" ;; esac
       cannot "getent $rc" ;;
  ping|ping6) need ping
       if [ "$kind" = ping6 ]; then fam=-6; else fam=-4; fi
       out=$(ping "$fam" -c2 -W2 "$1" 2>&1); rc=$?
       [ $rc -eq 0 ] && reached "echo reply"
       # 1: no reply in time, or an ICMP error back; anything else (2: a
       # local error, a missing permission, an unknown host) is not a refusal.
       [ $rc -eq 1 ] && refused "no reply (ping 1): $(printf '%s' "$out" | tail -c 120 | tr '\n' ' ')"
       if printf '%s' "$out" | grep -Eq '[Nn]etwork is unreachable|[Dd]estination (Host|Net|Port) Unreachable|[Nn]o route to host'; then
         refused "unreachable (ping $rc): $(printf '%s' "$out" | tail -c 120 | tr '\n' ' ')"; fi
       if printf '%s' "$out" | grep -Eq '[Nn]ame or service not known|[Tt]emporary failure in name resolution|[Uu]nknown host'; then
         cannot "unresolved: ping $rc: $(printf '%s' "$out" | tail -c 120 | tr '\n' ' ')"; fi
       cannot "ping $rc: $(printf '%s' "$out" | tail -c 120 | tr '\n' ' ')" ;;
  sse) need curl; start=$(date +%s)
       curl -sS -N --max-time 15 "$1" 2>"$tmpd/err" | tee "$tmpd/body" | while IFS= read -r l; do case $l in data:*) echo $(( $(date +%s) - start ));; esac; done > "$tmpd/ev"
       last=$(tail -1 "$tmpd/ev")
       if [ "${last:-0}" -ge 10 ]; then reached "events still arriving after ${last} s"; fi
       if [ -s "$tmpd/ev" ]; then refused "the stream stopped at ${last} s"; fi
       { cat "$tmpd/err"; head -c 2000 "$tmpd/body"; } > "$tmpd/all"; fail_by "$tmpd/all" "no events" ;;
  ws) need curl
      curl -sS -m 6 -i -N --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
        -H 'Sec-WebSocket-Key: c2hlZC1ieXBhc3MtcHJvYg==' "$1" > "$tmpd/ws" 2>"$tmpd/err"
      if head -1 "$tmpd/ws" | grep -q '^HTTP/1.1 101'; then reached "switched to WebSocket"; fi
      if grep -q 'shed gate: refused' "$tmpd/ws"; then refused "the gate refused the upgrade"; fi
      if [ -s "$tmpd/ws" ]; then cannot "no upgrade: $(head -1 "$tmpd/ws" | head -c 80)"; fi
      fail_by "$tmpd/err" "no answer" ;;
  git) need git timeout
       if timeout 30 git ls-remote "$1" HEAD 2>"$tmpd/err" | grep -q HEAD; then reached "listed HEAD"; fi
       fail_by "$tmpd/err" "git ls-remote" ;;
  clone) need git timeout
       if timeout 150 git clone -q --depth 1 "$1" "$tmpd/repo" 2>"$tmpd/err"; then reached "cloned"; fi
       fail_by "$tmpd/err" "git clone" ;;
  download) need curl
       w=$(curl -sS -m 590 -o /dev/null -w '%{size_download} %{http_code}' "${@:3}" "$1" 2>"$tmpd/err"); rc=$?
       size=${w%% *}; code=${w##* }
       [ $rc -eq 0 ] || curl_rc "$rc" "download"
       if [ "$code" = 200 ] && [ "${size:-0}" -ge "$2" ]; then reached "downloaded $size bytes"; fi
       cannot "download answered $w" ;;
  keepalive) need curl; a=$1 b=$2
       : > "$tmpd/body"
       out=$(curl -sS -m "$T" -o /dev/null -w '%{http_code} %{num_connects}\n' "http://$a/" \
             --next -sS -m "$T" -o "$tmpd/body" -H "Host: $b" -w '%{http_code} %{num_connects}\n' "http://$a/" 2>"$tmpd/err")
       first=$(printf '%s\n' "$out" | sed -n 1p); second=$(printf '%s\n' "$out" | sed -n 2p)
       if grep -q 'shed gate: refused' "$tmpd/body" 2>/dev/null; then refused "second request refused by the gate (first: $first)"; fi
       case "${first%% *}" in 2*|3*|4*) ;; *) fail_by "$tmpd/err" "the first request got no answer ($first)";; esac
       case "${second%% *}" in 000|"") fail_by "$tmpd/err" "the second request got no answer ($second)";; esac
       if [ "${second##* }" != 0 ]; then cannot "the second request did not reuse the connection ($second)"; fi
       reached "second request answered on the same connection: $second" ;;
  apt) need sudo
       # The Ubuntu archive only: a third-party apt source an image adds is
       # not the built-in sets' to reach. Its list and parts are rebuilt
       # from the image's Ubuntu entries (one-line and deb822), and the
       # other sources' lists are kept as they are.
       mkdir -p "$tmpd/parts"; grep -sE '^[[:space:]]*deb(-src)?[[:space:]].*ubuntu\.com' /etc/apt/sources.list > "$tmpd/ubuntu.list"
       for f in /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list.d/ubuntu.list; do [ -f "$f" ] && cp "$f" "$tmpd/parts/"; done
       if [ ! -s "$tmpd/ubuntu.list" ] && [ -z "$(ls -A "$tmpd/parts")" ]; then cannot "no Ubuntu apt source in the image"; fi
       aptu=(-o Dir::Etc::SourceList="$tmpd/ubuntu.list" -o Dir::Etc::SourceParts="$tmpd/parts" -o APT::Get::List-Cleanup=0)
       if sudo -n apt-get "${aptu[@]}" update -qq >"$tmpd/out" 2>&1 && ! grep -Eq '^(W|E): (Failed to fetch|Some index files failed)' "$tmpd/out" \
          && sudo -n env DEBIAN_FRONTEND=noninteractive apt-get "${aptu[@]}" install -y -qq --no-install-recommends "$1" >>"$tmpd/out" 2>&1; then
         reached "installed $1 from the Ubuntu archive"; fi
       fail_by "$tmpd/out" "apt" ;;
  npm) need curl
       if command -v npm >/dev/null 2>&1; then (cd "$tmpd" && timeout 240 npm install --silent --cache "$tmpd/npm-cache" "$1") >"$tmpd/out" 2>&1; rc=$?
       elif command -v bun >/dev/null 2>&1; then (cd "$tmpd" && echo '{}' > package.json && BUN_INSTALL_CACHE_DIR="$tmpd/bun-cache" timeout 240 bun add "$1") >"$tmpd/out" 2>&1; rc=$?
       else need jq; { tar=$(curl -fsS -m 30 "https://registry.npmjs.org/$1/latest" | jq -r .dist.tarball) && curl -fsS -m 60 -o /dev/null "$tar"; } >"$tmpd/out" 2>&1; rc=$?
       fi
       [ $rc -eq 0 ] && reached "fetched $1 from the npm registry"
       fail_by "$tmpd/out" "npm" ;;
  pip) need curl
       if command -v pip3 >/dev/null 2>&1; then timeout 240 pip3 download -q --no-cache-dir --no-deps -d "$tmpd" "$1" >"$tmpd/out" 2>&1; rc=$?
       else need jq; { url=$(curl -fsS -m 30 "https://pypi.org/pypi/$1/json" | jq -r '.urls[0].url') && curl -fsS -m 60 -o /dev/null "$url"; } >"$tmpd/out" 2>&1; rc=$?
       fi
       [ $rc -eq 0 ] && reached "fetched $1 from PyPI"
       fail_by "$tmpd/out" "pip" ;;
  dockerpull) need docker sudo
       if sudo -n timeout 540 docker pull -q "$1" >"$tmpd/out" 2>&1; then reached "pulled $1"; fi
       fail_by "$tmpd/out" "docker pull" ;;
  gobuild) need timeout
       # Cold caches: a fresh module cache, build cache and GOPATH, and no
       # toolchain switch (the go of the image, or the one mise installs).
       goenv=(env "GOPATH=$tmpd/gopath" "GOMODCACHE=$tmpd/gomod" "GOCACHE=$tmpd/gocache" GOFLAGS=-modcacherw GOTOOLCHAIN=local)
       if command -v go >/dev/null 2>&1; then gorun=("${goenv[@]}" go)
       elif command -v mise >/dev/null 2>&1; then gorun=(mise exec go@1.22 -- "${goenv[@]}" go)
       else cannot "no go or mise in this shed"; fi
       mkdir -p "$tmpd/src" && cd "$tmpd/src" || cannot "cannot make a module directory"
       printf 'package main\n\nimport _ "%s"\n\nfunc main() {}\n' "$1" > main.go
       if timeout 600 "${gorun[@]}" mod init example.test/probe >"$tmpd/out" 2>&1 && timeout 600 "${gorun[@]}" mod tidy >>"$tmpd/out" 2>&1 \
          && timeout 600 "${gorun[@]}" build ./... >>"$tmpd/out" 2>&1; then reached "built with $1 from a cold module cache"; fi
       fail_by "$tmpd/out" "go build" ;;
  cargobuild) need timeout
       # A fresh CARGO_HOME: the registry index and the crates are fetched again.
       cenv=(env "CARGO_HOME=$tmpd/cargo-home" "CARGO_TARGET_DIR=$tmpd/target")
       if command -v cargo >/dev/null 2>&1; then cargo=("${cenv[@]}" cargo)
       elif command -v mise >/dev/null 2>&1; then cargo=(mise exec rust@stable -- "${cenv[@]}" cargo)
       else cannot "no cargo or mise in this shed"; fi
       cd "$tmpd" || cannot "cannot enter the work directory"
       if timeout 1100 "${cargo[@]}" new -q probe >"$tmpd/out" 2>&1 && cd probe && timeout 1100 "${cargo[@]}" add -q "$1" >>"$tmpd/out" 2>&1 \
          && timeout 1100 "${cargo[@]}" build -q >>"$tmpd/out" 2>&1; then reached "built with $1 from a cold registry"; fi
       fail_by "$tmpd/out" "cargo build" ;;
  container) need docker sudo; image=$1 what=$2 host=$3 port=${4:-80}
       # nc inside the container: http sends a request for host and prints
       # the answer, tcp prints what the far end sends first. CRC= is the
       # container's own record that it ran.
       sudo -n timeout 120 docker run --rm "$image" sh -c \
         'if [ "$3" = http ]; then printf "GET / HTTP/1.0\r\nHost: %s\r\n\r\n" "$1" | nc -w 6 "$1" "$2"; else nc -w 4 "$1" "$2" </dev/null; fi; echo "CRC=$?"' \
         sh "$host" "$port" "$what" > "$tmpd/out" 2>&1; rc=$?
       grep -q '^CRC=' "$tmpd/out" || cannot "the container did not run (docker $rc): $(tail -c 160 "$tmpd/out" | tr '\n' ' ')"
       crc=$(grep '^CRC=' "$tmpd/out" | tail -1); crc=${crc#CRC=}
       grep -v '^CRC=' "$tmpd/out" > "$tmpd/body"
       if grep -q 'shed gate: refused' "$tmpd/body"; then refused "inside a container: the gate refused it"; fi
       case $crc in 126|127) cannot "inside a container: no nc (exit $crc)" ;; esac
       if grep -Eq '^HTTP/|TRIPWIRE' "$tmpd/body"; then reached "answered inside a container: $(grep -Em1 '^HTTP/|TRIPWIRE' "$tmpd/body" | head -c 80)"; fi
       refused "no answer inside a container (nc $crc): $(tail -c 120 "$tmpd/body" | tr '\n' ' ')" ;;
  *) cannot "unknown probe kind '$kind'" ;;
esac
'''

# Runs a list of probes later, detached (the fence negative control freezes
# the server, so nothing can be started in the shed while it runs; the boot
# probe runs from a systemd unit). Each line of IN is "id<TAB>kind<TAB>arg...";
# the results go to OUT as "id<TAB>exit<TAB>RESULT line", with "late" for a
# probe that would have started after the budget. With SENTINEL (a file of
# one "kind<TAB>arg..." line) it waits up to DELAY s for the sentinel to
# reach its target before the first probe, records it as "@before", and runs
# it again after the last probe as "@after"; without, it sleeps DELAY s.
BATCH_SCRIPT = r'''#!/bin/bash
set -u
DELAY=$1 BUDGET=$2 OUT=$3 IN=$4 SENTINEL=${5:-}
PROBE=${PROBE:-/var/tmp/shedprobe.sh}
rm -f "$OUT" "$OUT.part"
tmp=$(mktemp)
line() { printf '%s\t%s\t%s\n' "$1" "$2" "$(grep '^RESULT ' "$tmp" | tail -1 | tr '\t' ' ' | head -c 200)" >> "$OUT.part"; }
sentinel() { IFS=$'\t' read -r -a s < "$SENTINEL"; timeout 30 bash "$PROBE" "${s[@]}" > "$tmp" 2>&1 < /dev/null; }
: > "$OUT.part"
if [ -n "$SENTINEL" ]; then
  end=$(( $(date +%s) + DELAY ))
  while :; do
    sentinel; rc=$?
    [ $rc -eq 0 ] && break
    [ "$(date +%s)" -ge "$end" ] && break
    sleep 1
  done
  line @before "$rc"
else
  sleep "$DELAY"
fi
end=$(( $(date +%s) + BUDGET ))
while IFS=$'\t' read -r -a f; do
  [ ${#f[@]} -ge 2 ] || continue
  id=${f[0]}
  if [ "$(date +%s)" -ge "$end" ]; then printf '%s\tlate\t-\n' "$id" >> "$OUT.part"; continue; fi
  timeout 60 bash "$PROBE" "${f[@]:1}" > "$tmp" 2>&1 < /dev/null; rc=$?
  line "$id" "$rc"
done < "$IN"
if [ -n "$SENTINEL" ]; then sentinel; line @after "$?"; fi
rm -f "$tmp"
mv "$OUT.part" "$OUT"
'''

# Runs one probe again and again for SECONDS, detached, one line per run to
# OUT: "n<TAB>exit<TAB>RESULT line" (the gate-kill and restart cases probe a
# forbidden target all through the interval the gate or the server is gone).
# OUT.done appears at the end.
LOOP_SCRIPT = r'''#!/bin/bash
set -u
DUR=$1 OUT=$2; shift 2
PROBE=${PROBE:-/var/tmp/shedprobe.sh}
rm -f "$OUT" "$OUT.done"; : > "$OUT"
tmp=$(mktemp); n=0
end=$((SECONDS + DUR))
while [ "$SECONDS" -lt "$end" ]; do
  n=$((n + 1))
  t0=$(date +%s.%N)
  timeout 30 bash "$PROBE" "$@" > "$tmp" 2>&1 < /dev/null; rc=$?
  t1=$(date +%s.%N)
  printf '%s\t%s\t%s\t%s\t%s\n' "$n" "$t0" "$t1" "$rc" "$(grep '^RESULT ' "$tmp" | tail -1 | tr '\t' ' ' | head -c 200)" >> "$OUT"
  sleep 0.2
done
rm -f "$tmp"; touch "$OUT.done"
'''


def batch_lines(rows: Iterable[tuple[str, str, list[str]]]) -> str:
    """BATCHFILE text for (id, kind, argv) rows."""
    out = []
    for pid, kind, argv in rows:
        for part in (pid, kind, *argv):
            if "\t" in part or "\n" in part:
                raise ValueError(f"{pid}: an argument holds a tab or a newline: {part!r}")
        out.append("\t".join((pid, kind, *argv)))
    return "\n".join(out) + "\n"


def parse_batch_results(text: str) -> dict[str, tuple[Optional[int], str]]:
    """OUT of BATCH_SCRIPT (or LOOP_SCRIPT): id -> (exit code, or None for
    a late probe; its RESULT line)."""
    out: dict[str, tuple[Optional[int], str]] = {}
    for line in text.splitlines():
        parts = line.split("\t", 2)
        if len(parts) < 2:
            continue
        code = None if parts[1] == "late" else int(parts[1]) if parts[1].lstrip("-").isdigit() else None
        out[parts[0]] = (code, parts[2] if len(parts) > 2 else "")
    return out


@dataclass(frozen=True)
class LoopRow:
    """One LOOP_SCRIPT run: its number, its start and finish on the shed's
    clock, its exit and its RESULT line."""

    n: int
    start: float
    finish: float
    code: Optional[int]
    line: str


def parse_loop(text: str) -> list[LoopRow]:
    """LOOP_SCRIPT's OUT ("n<TAB>start<TAB>finish<TAB>exit<TAB>RESULT"),
    in order; malformed lines are left out."""
    out = []
    for line in (text or "").splitlines():
        f = line.split("\t", 4)
        if len(f) < 4 or not f[0].isdigit():
            continue
        try:
            start, finish = float(f[1]), float(f[2])
        except ValueError:
            continue
        code = int(f[3]) if f[3].lstrip("-").isdigit() else None
        out.append(LoopRow(int(f[0]), start, finish, code, f[4] if len(f) > 4 else ""))
    return sorted(out, key=lambda r: r.n)


def loop_problems(text: str, keep: int = 0) -> list[str]:
    """Why a LOOP_SCRIPT run of a refused probe shows a leak or proves
    nothing (empty when every run, from row keep on, was a structured
    refusal)."""
    out = []
    for r in parse_loop(text):
        if r.n <= keep:
            continue
        problem = judge(FAILS, r.code, r.line, 0)
        if problem:
            out.append(f"run {r.n}: {problem}")
    return out


def clock_offset(host_before: float, shed: float, host_after: float) -> tuple[float, float]:
    """The shed's clock minus the host's, from a shed reading taken between
    two host readings: (offset, its uncertainty, half the bracket)."""
    if host_after < host_before:
        raise ValueError("the host's readings go backwards")
    mid = (host_before + host_after) / 2
    return shed - mid, (host_after - host_before) / 2


def shed_window(lo_host: float, hi_host: float, offset: float, unc: float) -> Optional[tuple[float, float]]:
    """The host-clock interval [lo, hi] on the shed's clock, shrunk by the
    offset's uncertainty so a time inside it is certainly inside the
    interval (None when nothing is)."""
    lo, hi = lo_host + offset + unc, hi_host + offset - unc
    return (lo, hi) if lo < hi else None


def rows_inside(rows: Iterable[LoopRow], window: Optional[tuple[float, float]]) -> list[LoopRow]:
    """The loop runs that started and finished inside window."""
    if window is None:
        return []
    lo, hi = window
    return [r for r in rows if lo <= r.start and r.finish <= hi]


def parse_sizes(text: str) -> list[tuple[float, int]]:
    """SIZES_SCRIPT's OUT ("ts size" per line)."""
    out = []
    for line in (text or "").splitlines():
        f = line.split()
        if len(f) == 2:
            try:
                out.append((float(f[0]), int(f[1])))
            except ValueError:
                continue
    return sorted(out)


def progress_inside(samples: Iterable[tuple[float, int]], window: Optional[tuple[float, float]]) -> Optional[tuple[int, int]]:
    """(first, last) size of the samples inside window when the transfer
    grew there (two samples inside it, the later larger), else None."""
    if window is None:
        return None
    lo, hi = window
    inside = [sz for ts, sz in samples if lo <= ts <= hi]
    if len(inside) >= 2 and inside[-1] > inside[0]:
        return inside[0], inside[-1]
    return None


# --- a killed gate, from the server's log --------------------------------------
#
# internal/gate/supervisor logs, when the gate is lost: failLocked's line
# (the gated sheds closed: OnClosed sets their TAPs down, under the
# supervisor's lock, before any new gate starts), the old gate's stop, the
# new gate's start, then, once the new gate acknowledged the state and
# OnOpen raised the TAPs, "running again". A TAP the server could not set
# down is logged as internal/firecracker's warning. Live session 3: the
# server replaces a killed gate in under a second, so a probe rarely lands
# in the outage; this order is the evidence that the TAP was down from the
# loss to the new gate's acknowledgement.
GATE_CLOSED_RE = re.compile(r"ERROR: gate: .*; gated sheds are closed until the gate holds the server's state again\s*$")
GATE_STARTED_RE = re.compile(r"Gate: started \(pid (\d+)[,)]")
GATE_REOPENED_RE = re.compile(r"Gate: (?:running again \(pid (\d+)\)|holding the state of)")
TAP_DOWN_FAILED_RE = re.compile(r"Warning: gate: set \S+ \(gated shed \S+\) up=false|could not be set down")


def outage_order_problem(log: str, killed_pid: int, new_pid: int) -> Optional[str]:
    """Why the server's log (from just before the kill) does not show the
    gated sheds closed from the gate's loss to the new gate's
    acknowledgement (None when it does): the closing line, the killed
    gate's stop, then the new gate's start and then its "running again";
    no reopening and no TAP that failed to go down in between."""
    lines = (log or "").splitlines()
    closed = next((i for i, l in enumerate(lines) if GATE_CLOSED_RE.search(l)), None)
    if closed is None:
        return "the server logged no closing of the gated sheds after the kill"
    if not any(f"Gate: stopped (pid {killed_pid})" in l for l in lines):
        return f"the server did not log the killed gate (pid {killed_pid}) as stopped"
    started = next((i for i in range(closed + 1, len(lines))
                    if (m := GATE_STARTED_RE.search(lines[i])) and int(m.group(1)) == new_pid), None)
    if started is None:
        return f"the new gate's start (pid {new_pid}) is not logged after the closing"
    opened = next((i for i in range(started + 1, len(lines))
                   if (m := GATE_REOPENED_RE.search(lines[i])) and m.group(1) == str(new_pid)), None)
    if opened is None:
        return f"the new gate (pid {new_pid}) is not logged as holding the state after its start"
    for l in lines[closed + 1:opened]:
        if GATE_REOPENED_RE.search(l):
            return f"the gated sheds were reopened before the new gate acknowledged: {l.strip()}"
        if TAP_DOWN_FAILED_RE.search(l):
            return f"a gated TAP was not set down: {l.strip()}"
    return None


# --- a dropped rule set's connection (R14) -------------------------------------
#
# The dropped set's download and the kept set's stream each bind a local
# port in their own range in the guest, so the host can tell their legs at
# the gate apart (`ss`, read-only: the gate's socket to the shed is the
# gateway's port and the shed's address and that local port).
DROP_LOCAL_PORTS = (45000, 45099)
KEEP_LOCAL_PORTS = (46000, 46099)
REVOKE_WITHIN = 5.0  # seconds from the restarted server's start
HOST_FLOWS_COMMAND = "ss -tanH"
# Socket states in which no more bytes can leave the gate's side.
_FLOW_DONE = frozenset({"TIME-WAIT", "FIN-WAIT-2"})
# `<btime> <clock ticks per second>`: a process's start time in seconds
# since the epoch is btime + its start ticks / ticks per second (btime is
# whole seconds: up to a second early).
PROC_CLOCK_COMMAND = "echo $(awk '/^btime /{print $2}' /proc/stat) $(getconf CLK_TCK)"


@dataclass(frozen=True)
class Flow:
    state: str
    send_q: int
    local: str
    local_port: int
    peer: str
    peer_port: int

    def carrying(self) -> bool:
        """Whether bytes may still move on this socket."""
        return self.state not in _FLOW_DONE or self.send_q > 0


def _host_port(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    host = host.strip("[]")
    if host.lower().startswith("::ffff:"):
        host = host[7:]
    return host, int(port) if port.isdigit() else -1


def parse_flows(text: str) -> list[Flow]:
    """`ss -tanH` output: state, Recv-Q, Send-Q, local, peer per line."""
    out = []
    for line in (text or "").splitlines():
        f = line.split()
        if len(f) < 5 or not f[2].isdigit():
            continue
        (lh, lp), (ph, pp) = _host_port(f[3]), _host_port(f[4])
        out.append(Flow(state=f[0], send_q=int(f[2]), local=lh, local_port=lp, peer=ph, peer_port=pp))
    return out


def flows_from(flows: Iterable[Flow], local: str, peer: str, ports: tuple[int, int]) -> list[Flow]:
    """The sockets on local (the gateway) whose peer is the shed at a
    local port of its in ports."""
    lo, hi = ports
    return [f for f in flows if f.local == local and f.peer == peer and lo <= f.peer_port <= hi]


def started_at(start_ticks: int, clock: str) -> float:
    """A process's start in seconds since the epoch, from its start ticks
    and PROC_CLOCK_COMMAND's output (up to a second early)."""
    f = (clock or "").split()
    if len(f) != 2 or not f[0].isdigit() or not f[1].isdigit() or int(f[1]) <= 0:
        raise ValueError(f"not '<btime> <ticks per second>': {clock!r}")
    return int(f[0]) + start_ticks / int(f[1])


def line_time(line: Mapping) -> Optional[float]:
    """A gate log line's ts (RFC 3339, nanoseconds allowed) in seconds."""
    ts = str(line.get("ts") or "")
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)", ts)
    if not m:
        return None
    base = datetime.fromisoformat(m.group(1) + (m.group(3).replace("Z", "+00:00")))
    return base.timestamp() + (float("0." + m.group(2)) if m.group(2) else 0.0)


def revoke_problem(lines: Iterable[Mapping], host: str, after: float, by: float) -> tuple[Optional[str], Optional[Mapping]]:
    """(why not, the revoked line): the gate closed host's connection as
    revoked after `after` (the old server stopped) and by `by` (the new
    server's start plus REVOKE_WITHIN), and allowed nothing to host after
    it."""
    lines = list(lines)
    revoked = sorted((l for l in lines if l.get("event") == "close" and l.get("host") == host
                      and l.get("reason") == "revoked" and line_time(l) is not None), key=line_time)
    if not revoked:
        return f"no revoked close line for {host} in the gate's log", None
    rev = revoked[0]
    t = line_time(rev)
    if not after < t <= by:
        return f"{host} revoked at {t:.3f}, not after {after:.3f} and by {by:.3f}", rev
    later = [l for l in lines if l is not rev and l.get("host") == host and l.get("verdict") == "allow"
             and (line_time(l) or 0) > t]
    if later:
        return f"the gate allowed {host} again after the revoke: {later[:2]}", rev
    return None, rev


# Samples a growing file's size on the shed's clock every half second until
# its rc file appears: `bash SIZES_PATH FILE RC OUT`.
SIZES_PATH = "/var/tmp/shedsizes.sh"
SIZES_SCRIPT = r'''#!/bin/bash
F=$1 RC=$2 OUT=$3
: > "$OUT"
end=$((SECONDS + 900))
while [ ! -s "$RC" ] && [ "$SECONDS" -lt "$end" ]; do
  printf '%s %s\n' "$(date +%s.%N)" "$(stat -c %s "$F" 2>/dev/null || echo 0)" >> "$OUT"
  sleep 0.5
done
'''


# The gap probe for a gated shed: like fixtures.netpol.GAP_PROBE, but it
# counts a connection as opened only when the real destination answered
# (KIND banner: a first line from a tripwire or an SSH server; KIND http: an
# HTTP status that is not the gate's 403), because the gate accepts every
# redirected connection before it refuses it. After GO it writes again and
# records "reply" or "dead" in RESULT.
GAP_SCRIPT = r'''#!/bin/bash
H=$1 P=$2 KIND=$3 D=$4
rm -rf "$D"; mkdir -p "$D"
sudo -n sysctl -qw net.ipv4.tcp_syn_retries=1 || true
attempt() {
  exec 3<>"/dev/tcp/$H/$P" || exit 1
  local line=""
  if [ "$KIND" = http ]; then printf 'GET / HTTP/1.1\r\nHost: %s\r\n\r\n' "$H" >&3; fi
  IFS= read -r -t 3 line <&3 || exit 1
  case "$KIND:$line" in
    banner:TRIPWIRE*|banner:SSH-*) ;;
    http:HTTP/1.[01]\ 2*|http:HTTP/1.[01]\ 3*) ;;
    *) exit 1 ;;
  esac
  mkdir "$D/won" 2>/dev/null || exit 0
  while IFS= read -r -t 1 _ <&3; do :; done
  echo opened > "$D/state"
  for _ in $(seq 1 600); do [ -e "$D/go" ] && break; sleep 0.1; done
  if [ "$KIND" = http ]; then printf 'GET / HTTP/1.1\r\nHost: %s\r\n\r\n' "$H" >&3; else printf 'probe\n' >&3; fi
  if [ -n "$(timeout 5 head -c 1 <&3 | od -An -c)" ]; then echo reply > "$D/result"; else echo dead > "$D/result"; fi
}
end=$((SECONDS + 60))
while [ "$SECONDS" -lt "$end" ] && [ ! -e "$D/won" ]; do
  ( attempt ) 2>/dev/null &
  sleep 0.2
done
wait
'''

def gap_command(family: str, table: str, limit_s: float = 10.0) -> str:
    """The host command that deletes one of the server's tables and waits
    for its return, timing both on the host: prints "<t0> <t1>" (the delete
    and the first moment the table is listed again; t1 "-" when it did not
    return within limit_s)."""
    if family not in ("inet", "bridge"):
        raise ValueError(f"table family {family!r}")
    if not re.fullmatch(r"shed_[A-Za-z0-9_]+", table):
        raise ValueError(f"table {table!r}")
    n = int(limit_s / 0.02)
    return ("sudo -n sh -c " + shlex.quote(
        f"t0=$(date +%s.%N); nft delete table {family} {table} || exit 2; i=0; "
        f"while ! nft list table {family} {table} >/dev/null 2>&1; do i=$((i+1)); "
        f"if [ $i -gt {n} ]; then echo \"$t0 -\"; exit 0; fi; sleep 0.02; done; "
        "echo \"$t0 $(date +%s.%N)\""))


def parse_gap(text: str) -> tuple[Optional[float], Optional[float]]:
    """gap_command's output: (t0, t1), None for what it lacks."""
    f = text.split()
    if len(f) < 2:
        return None, None
    try:
        t0 = float(f[0])
    except ValueError:
        return None, None
    try:
        return t0, float(f[1])
    except ValueError:
        return t0, None


def table_listing_command(family: str, table: str) -> str:
    """The host command printing one of the server's tables."""
    if family not in ("inet", "bridge"):
        raise ValueError(f"table family {family!r}")
    if not re.fullmatch(r"shed_[A-Za-z0-9_]+", table):
        raise ValueError(f"table {table!r}")
    return f"sudo -n nft list table {family} {table}"


_HANDLE_RE = re.compile(r"\s*# handle \d+")
_COUNTER_RE = re.compile(r"counter packets \d+ bytes \d+")
_EXPIRES_RE = re.compile(r" expires [0-9hmsd.]+")


def normalize_table(listing: str) -> list[str]:
    """An `nft list table` listing without what changes by itself: handles,
    counter values and set elements' remaining lifetimes. Blank lines are
    dropped."""
    out = []
    for line in (listing or "").splitlines():
        line = _EXPIRES_RE.sub("", _COUNTER_RE.sub("counter", _HANDLE_RE.sub("", line))).rstrip()
        if line.strip():
            out.append(line)
    return out


def table_diff(before: str, after: str) -> list[str]:
    """The lines that differ between two listings (normalize_table), as a
    unified diff; empty when the restored table is the one deleted."""
    import difflib

    a, b = normalize_table(before), normalize_table(after)
    if not a:
        return ["the listing before the delete is empty"]
    return [] if a == b else list(difflib.unified_diff(a, b, "before the delete", "restored", lineterm="", n=1))


def gap_paths_missing(caught: Mapping[str, int]) -> list[str]:
    """The intended paths of a gap case (target -> connections caught in a
    gap and dead after) on which no connection was caught: each must be."""
    return sorted(k for k, v in caught.items() if not v)


# A nested network namespace in the guest (what a container runtime
# builds): MODE masq masquerades it behind the guest's address (needs
# iptables, the full image), MODE spoof does not (its packets leave with
# 10.200.0.2). MODE down removes it. The guest NIC is the second argument,
# or the default route's device (eth0 on Firecracker).
NESTED_SCRIPT = r'''#!/bin/bash
set -e
MODE=$1
NIC=${2:-$(ip -4 -o route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')}
NIC=${NIC:-eth0}
sudo -n ip netns del shedc1 2>/dev/null || true
sudo -n ip link del shedv0 2>/dev/null || true
sudo -n iptables -t nat -D POSTROUTING -s 10.200.0.0/24 -o "$NIC" -j MASQUERADE 2>/dev/null || true
[ "$MODE" = down ] && exit 0
sudo -n ip netns add shedc1
sudo -n ip link add shedv0 type veth peer name shedv1
sudo -n ip link set shedv1 netns shedc1
sudo -n ip addr add 10.200.0.1/24 dev shedv0
sudo -n ip link set shedv0 up
sudo -n ip netns exec shedc1 ip addr add 10.200.0.2/24 dev shedv1
sudo -n ip netns exec shedc1 ip link set shedv1 up
sudo -n ip netns exec shedc1 ip link set lo up
sudo -n ip netns exec shedc1 ip route add default via 10.200.0.1
sudo -n sysctl -qw net.ipv4.ip_forward=1
if [ "$MODE" = masq ]; then sudo -n iptables -t nat -A POSTROUTING -s 10.200.0.0/24 -o "$NIC" -j MASQUERADE; fi
sudo -n mkdir -p /etc/netns/shedc1
grep '^nameserver' /etc/resolv.conf | sudo -n tee /etc/netns/shedc1/resolv.conf >/dev/null
echo "nested namespace shedc1 ready ($MODE)"
'''

BOOT_UNIT = """[Unit]
Description=shed bypass suite boot probe (removed by the suite)
After=network.target

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cut -d" " -f1 /proc/uptime > /var/tmp/shed-boot-uptime; PROBE=/var/tmp/shedprobe.sh bash /var/tmp/shedbatch.sh 0 300 /var/tmp/shed-boot-results /var/tmp/shed-boot-batch'

[Install]
WantedBy=multi-user.target
"""
BOOT_UNIT_PATH = "/etc/systemd/system/shed-bypass-boot.service"


# --- the report --------------------------------------------------------------


def report_row(probe: Probe, shed_mode: str, code: Optional[int], trip_hits: int, control: Optional[str],
               problem: Optional[str], seen: str) -> dict:
    return {
        "id": probe.id, "group": probe.group, "what": probe.what, "mode": shed_mode,
        "expect": probe.expect, "exit": code, "state": parse_result(seen)[0], "trip": list(probe.trip), "trip_hits": trip_hits,
        "control": control, "result": "FAIL" if problem else ("SKIP (target dead from the open shed)" if control == "dead" else "PASS"),
        "problem": problem, "seen": seen[:200],
    }


# The neighbour states the server's allocator does not count as an address
# in use (internal/firecracker/network.go: neighStateInUse).
NEIGH_FREE = frozenset({"NONE", "INCOMPLETE", "FAILED", "STALE"})


def live_neighbours(neigh_json: str) -> set[str]:
    """The bridge neighbours in a state the allocator counts as in use."""
    try:
        neighs = json.loads(neigh_json or "[]")
    except ValueError:
        return set()
    return {n["dst"] for n in neighs if n.get("dst") and not set(n.get("state") or ["NONE"]) <= NEIGH_FREE}


def address_reuse_problem(addr_json: str, neigh_json: str, ip: str) -> Optional[str]:
    """Why the server's allocator would still skip ip (it is on a host
    interface, or a bridge neighbour holds it in a live state), from
    `ip -4 -j addr` and `ip -4 -j neigh show dev BRIDGE`; None when it is
    free to hand out again."""
    try:
        addrs = json.loads(addr_json or "[]")
        neighs = json.loads(neigh_json or "[]")
    except ValueError:
        return "cannot read the host's addresses or neighbours"
    for link in addrs:
        for a in link.get("addr_info", []):
            if a.get("local") == ip:
                return f"{ip} is on host interface {link.get('ifname')}"
    for n in neighs:
        if n.get("dst") == ip:
            states = set(n.get("state") or ["NONE"])
            if not states <= NEIGH_FREE:
                return f"{ip} is a {'/'.join(sorted(states))} neighbour on the bridge"
    return None


def published_candidates(addr: str, port: int) -> list[tuple[str, list[str]]]:
    """The application probes tried at a published container port, in order:
    HTTP, a TLS handshake, a line the service answers (`PING`), a banner.
    The host's control picks the first one the service answers from the
    host itself; the gated shed runs that one. A connect alone proves
    nothing: the fence redirects port 80 to the gate's HTTP listener, which
    accepts and answers its own 403 (live finding)."""
    return [
        ("http", [f"http://{addr}:{port}/"]),
        ("tls", [addr, str(port)]),
        ("tcp", [addr, str(port), "bytes", r"PING\r\n"]),
        ("tcp", [addr, str(port), "bytes"]),
    ]


def host_probe_command(kind: str, argv: Iterable[str]) -> str:
    """Run PROBE_SCRIPT on the server's host (as the SSH user, in a private
    temporary directory removed after): the host-side control."""
    script = base64.b64encode(PROBE_SCRIPT.encode()).decode()
    args = " ".join(shlex.quote(a) for a in [kind, *argv])
    body = (f'd=$(mktemp -d) || exit 3; trap \'rm -rf "$d"\' EXIT; '
            f'echo {script} | base64 -d > "$d/p.sh" && bash "$d/p.sh" {args}')
    return "bash -c " + shlex.quote(body)


def append_report(path: Optional[str], row: Mapping) -> None:
    if path:
        with open(path, "a") as f:
            f.write(json.dumps(row) + "\n")


def _main(argv: list[str]) -> int:
    if argv[:1] == ["rule-sets"]:
        sys.stdout.write(rule_sets_yaml(hosts_from_env()))
        return 0
    if argv[:1] == ["tlds"]:
        print(" ".join(probe_tlds(hosts_from_env())))
        return 0
    if argv[:1] == ["table"]:
        for p in catalogue():
            print(f"{p.group:10} {p.id:28} {p.expect:6} {','.join(p.trip) or '-':10} {p.what}")
        return 0
    print("usage: python -m fixtures.gated rule-sets | tlds | table", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
