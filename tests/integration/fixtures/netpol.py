"""Where `test_network_profiles.py` finds its Firecracker server's network.

Every value the live network-mode test ties to one server comes from the
environment, with the FC dev server's values as defaults, so the same test
runs unchanged against the dev server and against another Firecracker server
on the same host (its own table, bridge, ports and paths):

| Variable | Default |
|---|---|
| `SHED_NETPOL_TABLE` | `shed_mini3_dev` (the dev config's `name: mini3-dev`) |
| `SHED_NETPOL_GATEWAY` | `172.30.0.1` |
| `SHED_NETPOL_BRIDGE` | `shed-br0` |
| `SHED_NETPOL_SPOOF_IP` | `172.30.0.250` (a bridge address no shed holds) |
| `SHED_NETPOL_SSH_PORT` / `SHED_NETPOL_HTTPS_PORT` | `12222` / `18443` |
| `SHED_NETPOL_IMAGE` | `itest` |
| `SHED_FC_DEV_BIN_PATH`, `SHED_FC_DEV_CONFIG`, `SHED_FC_DEV_LOG_PATH` | `/tmp/shed-server-dev{,.yaml,.log}` |
| `SHED_NETPOL_STOP_CMD` / `SHED_NETPOL_START_CMD` | `make -C <repo> dev-server-down-fc` / `dev-server-up-fc` |

The stop and start commands run locally through the shell. The `-fc` make
targets are the default only while the table is the dev server's own: a run
that names another table (another server) and no stop or start command skips
the stop/start case rather than reach the dev server.

Before the stop, the test records the pid of the process listening on
`SHED_NETPOL_HTTPS_PORT` on the server's host (the server under test) and
every shed-server pid there, and gives the stop command that pid as
`SHED_NETPOL_SERVER_PID`: the command should stop that process only. After
it, the test fails unless that pid is gone and every other shed-server pid it
recorded still runs (`stop_check_problem`), so a stop command that reaches
another server (an earlier run's setting, say) fails loudly.

The table and the SSH target are separate settings, so before a case deletes
a table or stops a server it checks that the table is the one guarding the
shed it has just created, and filters the configured bridge
(`ownership_problem`); a table that is not skips the case rather than touch
another server's table.
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

REPO_ROOT = Path(__file__).resolve().parents[3]
DEV_TABLE = "shed_mini3_dev"

# The reapply waits: the watch runs every 30 s while only isolated sheds are
# guarded, and every second while a none shed exists (each check and reapply
# limited to two seconds).
REAPPLY_WAIT_ISOLATED_S = 40.0
REAPPLY_WAIT_CLOSED_S = 5.0


@dataclass(frozen=True)
class NetpolTarget:
    table: str
    gateway: str
    bridge: str
    spoof_ip: str
    ssh_port: int
    https_port: int
    image: str
    bin_path: str
    config_path: str
    log_path: str
    stop_cmd: Optional[str]
    start_cmd: Optional[str]

    @property
    def tables(self) -> set[str]:
        return {f"table bridge {self.table}", f"table inet {self.table}"}


def _port(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    if not raw.isdigit() or not 0 < int(raw) < 65536:
        raise ValueError(f"{key}={raw!r} is not a port")
    return int(raw)


def target_from_env(env: Mapping[str, str] = os.environ) -> NetpolTarget:
    """The server the live network test runs against (see the module doc)."""
    table = env.get("SHED_NETPOL_TABLE", "").strip() or DEV_TABLE
    if not re.fullmatch(r"shed_[A-Za-z0-9_]+", table):
        raise ValueError(f"SHED_NETPOL_TABLE={table!r} is not a shed table name (shed_<name>)")
    bridge = env.get("SHED_NETPOL_BRIDGE", "").strip() or "shed-br0"
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", bridge):
        raise ValueError(f"SHED_NETPOL_BRIDGE={bridge!r} is not an interface name")
    stop = env.get("SHED_NETPOL_STOP_CMD", "").strip() or None
    start = env.get("SHED_NETPOL_START_CMD", "").strip() or None
    if table == DEV_TABLE:
        # Today's users: the dev server, stopped and started by its targets.
        stop = stop or f"make -C {shlex.quote(str(REPO_ROOT))} dev-server-down-fc"
        start = start or f"make -C {shlex.quote(str(REPO_ROOT))} dev-server-up-fc"
    return NetpolTarget(
        table=table,
        gateway=env.get("SHED_NETPOL_GATEWAY", "").strip() or "172.30.0.1",
        bridge=bridge,
        spoof_ip=env.get("SHED_NETPOL_SPOOF_IP", "").strip() or "172.30.0.250",
        ssh_port=_port(env, "SHED_NETPOL_SSH_PORT", 12222),
        https_port=_port(env, "SHED_NETPOL_HTTPS_PORT", 18443),
        image=env.get("SHED_NETPOL_IMAGE", "").strip() or "itest",
        bin_path=env.get("SHED_FC_DEV_BIN_PATH", "/tmp/shed-server-dev"),
        config_path=env.get("SHED_FC_DEV_CONFIG", "/tmp/shed-server-dev.yaml"),
        log_path=env.get("SHED_FC_DEV_LOG_PATH", "/tmp/shed-server-dev.log"),
        stop_cmd=stop,
        start_cmd=start,
    )


def lan_pick_command(bridge: str) -> str:
    """A host command printing the host's first global IPv4 address on an
    interface that is not a shed bridge (`shed-br*` and `bridge`, whichever
    server owns it), Docker's, a libvirt or veth link, or the tailnet's."""
    excluded = "|".join(sorted({"shed-br", re.escape(bridge), "docker", "br-", "virbr", "veth", "tailscale"}))
    awk = f"$2 !~ /^({excluded})/ {{sub(/\\/.*/, \"\", $4); print $4; exit}}"
    return f"ip -4 -o addr show scope global | awk {shlex.quote(awk)}"


def ownership_problem(bridge_listing: str, guarded: Optional[set[str]], table: str, bridge: str, shed_ip: str) -> Optional[str]:
    """Why the configured table cannot be shown to be the server under test's
    (None when it can). The table name and the SSH target come from separate
    settings, so before the test deletes a table or stops a server it checks
    that the table is the one guarding the shed it has just created: its inet
    `guarded4` set holds that shed's address (`guarded`, None when the set or
    the table is missing), and its bridge table filters the configured bridge
    (`bridge_listing` is `nft list table bridge <table>`, whose chains name
    their bridge as `meta ibrname != "<bridge>"`)."""
    if guarded is None:
        return f"table inet {table} or its guarded4 set is missing"
    if shed_ip not in guarded:
        return f"table inet {table} does not hold the test shed's address {shed_ip} (it holds {sorted(guarded)}): it is not this server's"
    named = set(re.findall(r'meta ibrname != "([^"]+)"', bridge_listing))
    if not named:
        return f"table bridge {table} names no bridge"
    if named != {bridge}:
        return f"table bridge {table} names bridge {', '.join(sorted(named))}, not {bridge}"
    return None


def listener_pid_command(port: int) -> str:
    """A host command listing the TCP listeners on port, with their
    processes (`ss -Htlnp`)."""
    return f"sudo -n ss -Htlnp {shlex.quote(f'sport = :{port}')}"


def parse_listener_pid(ss_output: str) -> Optional[int]:
    """The one process listening in `ss -Htlnp` output (None when there is
    none, or more than one process: the server under test cannot be told)."""
    pids = {int(m) for m in re.findall(r"pid=(\d+)", ss_output)}
    return pids.pop() if len(pids) == 1 else None


SHED_SERVER_PIDS_COMMAND = "ps -eo pid=,comm="


def parse_shed_server_pids(ps_output: str) -> set[int]:
    """The pids of every shed-server process in `ps -eo pid=,comm=` output
    (a command name that starts with `shed-server`, the dev server's
    `shed-server-dev` included; the kernel cuts names at 15 characters)."""
    pids = set()
    for line in ps_output.splitlines():
        fields = line.split(None, 1)
        if len(fields) == 2 and fields[0].isdigit() and fields[1].strip().startswith("shed-server"):
            pids.add(int(fields[0]))
    return pids


def stop_check_problem(server_pid: int, before: set[int], after: set[int]) -> Optional[str]:
    """What is wrong with a stop (None when nothing is): the server under
    test (server_pid, listening on its HTTPS port before the stop) must be
    gone, and every other shed-server process recorded before the stop must
    still run."""
    problems = []
    if server_pid in after:
        problems.append(f"the server under test (pid {server_pid}) still runs")
    stopped = sorted((before - {server_pid}) - after)
    if stopped:
        problems.append(f"the stop command also stopped shed-server pid(s) {', '.join(map(str, stopped))}, which are not the server under test")
    return "; ".join(problems) or None


def reapply_wait(any_closed: bool) -> float:
    """How long a deleted table may take to come back."""
    return REAPPLY_WAIT_CLOSED_S if any_closed else REAPPLY_WAIT_ISOLATED_S


# The gap probe, run detached inside a guest: it starts a TCP connection to
# HOST:PORT every 0.2 s (SYNs retried once, so a dropped attempt ends in about
# three seconds) until one opens, keeps that one, and when the file GO
# appears writes to it and records whether anything comes back ("reply") or
# not ("dead") in RESULT. KIND ssh reads the server's banner first and
# answers with a client banner (the server then sends its key exchange);
# KIND http sends a HEAD request.
GAP_PROBE = r"""
H=$1 P=$2 KIND=$3 D=$4
rm -rf "$D"; mkdir -p "$D"
sudo -n sysctl -qw net.ipv4.tcp_syn_retries=1 || true
attempt() {
  exec 3<>"/dev/tcp/$H/$P" || exit 1
  mkdir "$D/won" 2>/dev/null || exit 0
  if [ "$KIND" = ssh ]; then IFS= read -r -t 3 _ <&3 || true; fi
  echo opened > "$D/state"
  for _ in $(seq 1 600); do [ -e "$D/go" ] && break; sleep 0.1; done
  if [ "$KIND" = ssh ]; then printf 'SSH-2.0-probe\r\n' >&3; else printf 'HEAD / HTTP/1.1\r\nHost: %s\r\n\r\n' "$H" >&3; fi
  if [ -n "$(timeout 5 head -c 1 <&3 | od -An -c)" ]; then echo reply > "$D/result"; else echo dead > "$D/result"; fi
}
end=$((SECONDS + 60))
while [ "$SECONDS" -lt "$end" ] && [ ! -e "$D/won" ]; do
  ( attempt ) 2>/dev/null &
  sleep 0.2
done
wait
"""
