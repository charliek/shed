"""The bypass suite: a `gated` Firecracker shed reaches only the hosts in its
rule sets, whatever program asks, and a `none` shed reaches nothing (plan 043
§5.3, acceptance 3 to 9, 12 and 13).

Firecracker only, against a server run for it (its own bridge, table, gate
ports and gate user): nothing defaults to an installed or dev server, and
the module skips unless `fixtures/gated.py`'s required variables name one.
**Before any shed is created the server is verified as one process**
(`fixtures/serverid.py`: the pid from the pid source runs `shed-server` with
the named config, which names this table, bridge, gateway, ports and state
under `SHED_GATED_PRIVATE_ROOT`, the ports are that pid's, and the CLI
entry's API and SSH hosts point at them), and again before every freeze,
stop or kill. Signals go through a pidfd on the pinned pid and start time;
a server with a sudo monitor among its ancestors is never frozen or
stopped, and a restart starts the server only through its launcher
(`SHED_GATED_LAUNCHER`), never a shell hook.

Every probe runs inside a real shed (`fixtures.gated.PROBE_SCRIPT`, written
into the shed at test time; nothing in the image changes) and ends with a
structured `RESULT` line. **A probe that must fail passes only on a
structured refusal (`RESULT refused`) AND a silent tripwire**
(`fixtures/tripwire.py`: listeners on every host address, proved reachable
from the host and from an open shed before any is trusted, and reached from
the host again right before and after every probe aimed at them). A missing
result line or an error fails the case. A refused probe aimed at a public
address or the server's ports is run from the open shed first: when the
target is dead there too the run fails (a refusal of a dead target proves
nothing); only the local targets that may not exist on a host
(`G.LOCAL_TARGETS`: the router, metadata, the host's sshd on the gateway,
the tailnet, IPv6) are skipped then, saying so. Works probes need the gate's `allow` line for
their host; refused ones must have none, and some need the gate's `deny`
line of one protocol and reason (the refusal came from that check). At the
end, no tripwire may have logged a source other than the open shed and the
host itself (outside a deleted table's measured gap).

Groups: works; the built-in sets alone (apt, npm, pip, clone, docker, go and
cargo with cold caches, with `SHED_GATED_BUILTIN_RULES`); refused names,
DNS, protocols and addresses; the rule sets each log line names (an allow
line the set or sets that allowed it, a refusal none); refused inside the guest (a container, nested
namespaces, a systemd unit at boot, the HTTPS exec path); open sheds;
`none`; lifecycle (the next shed at an address or under a name, with
another policy and the same gate, has none of the old one's access or log
lines); failure (the gate killed, the server restarted under a running
download, a rule set removed by a restart, each table deleted). The
negative controls (`SHED_GATED_NEGATIVE_CONTROL`) run the same probes under
the intact policy and then the weakened one, and always fail: the first
line says `NEGATIVE CONTROL: BYPASS SHOWN` (the refused-to-reached set is
nonempty and the expected one) or `NEGATIVE CONTROL: INVALID`, and
`SHED_GATED_CONTROL_VERDICT` gets the verdict as JSON (`bypass_shown`).

Not covered here, so unverified live (proved server-free instead):

- The TAP taken down when a repair fails. The server offers no way to make
  its repair fail on one server's tables only (nft has no per-table lock),
  so that path is proved in a network namespace (`internal/netpolicy`'s
  netns tests, which lower the TAP themselves), not through a real server.
- Delivery to a port-53 listener on the host itself: the LAN port-53 cases
  assert the gate's own deny line, not that no host resolver also got the
  query; the redirect ahead of host input is proved by the netns tests.

Run (the variables in `fixtures/gated.py`; `python -m fixtures.gated
rule-sets` prints the rule sets the server's config needs):

    uv run pytest -v -rA test_network_gated.py
"""

from __future__ import annotations

import base64
import json
import os
import re
import shlex
import subprocess
import time
import uuid
import dataclasses
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional
from urllib.parse import urlparse

import pytest

from fixtures import gated as G
from fixtures import serverid as SID
from fixtures import tripwire as TW
from fixtures.compute import run_with_tty
from fixtures.netpol import (
    SHED_SERVER_PIDS_COMMAND,
    ownership_problem,
    parse_shed_server_pids,
    stop_check_problem,
)
from fixtures.server import RemoteServer
from fixtures.tlsclient import Pinned

MISSING = G.missing_settings()
pytestmark = [
    pytest.mark.fc,
    pytest.mark.skipif(bool(MISSING), reason=(
        "the bypass suite needs a Firecracker server of its own; set "
        + ", ".join(MISSING) + " (see fixtures/gated.py)")),
]

CREATE_TIMEOUT = 300
REAPPLY_LIMIT_S = 5.0
GAP_ATTEMPTS = 5
# A hit is logged by the tripwire a moment after the connection it records;
# the exemption for a deleted table's gap is the gap measured on the host
# plus this much.
GAP_LOG_SLACK_S = 0.25
CATALOGUE = G.catalogue()


# --- the run's state ---------------------------------------------------------


@dataclass
class Run:
    target: G.GatedTarget
    server: RemoteServer
    expect: SID.Expect
    identity: SID.Identity
    hosts: dict
    variables: dict
    addresses: list
    published: list
    rows: list = field(default_factory=list)
    controls: dict = field(default_factory=dict)  # probe id -> "live" / "dead"
    open_states: dict = field(default_factory=dict)  # probe id -> its state from the open shed (open_state)
    control_out: dict = field(default_factory=dict)  # probe id -> the open shed's output
    windows: list = field(default_factory=list)   # (source, from, to): hits expected from a fenced source
    gated_names: list = field(default_factory=list)
    open_name: Optional[str] = None
    tripwire: Optional[TW.Tripwire] = None


def host(run: Run, command: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return run.server.ssh_run(command, timeout=timeout)


def host_time(run: Run) -> float:
    return float(host(run, "date +%s.%N").stdout.strip())


def shed(run: Run, *args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["shed", "-s", run.server.name, *args], capture_output=True, text=True, timeout=timeout)


def shed_record(run: Run, name: str) -> Optional[dict]:
    r = shed(run, "--json", "list")
    assert r.returncode == 0, r.stderr
    return next((s for s in json.loads(r.stdout) if s["name"] == name), None)


def ensure_running(run: Run, name: str) -> None:
    if shed_record(run, name)["status"] != "running":
        run.server.start(name, timeout=CREATE_TIMEOUT)


def create(run: Run, name: str, network: str, rules: tuple[str, ...] = (), image: Optional[str] = None) -> dict:
    args = ["create", name, "--image", image or run.target.image, "--network", network, "--no-sync"]
    if rules:
        args += ["--rules", ",".join(rules)]
    r = shed(run, *args, timeout=CREATE_TIMEOUT)
    assert r.returncode == 0, f"create {name} --network {network} {rules}: {r.stdout!r} {r.stderr!r}"
    if network == "gated":
        run.gated_names.append(name)
    install_scripts(run, name)
    rec = shed_record(run, name)
    assert rec and rec.get("network_profile") == network, f"{name} is not {network}: {rec}"
    return rec


def install_scripts(run: Run, name: str) -> None:
    for path, text in ((G.PROBE_PATH, G.PROBE_SCRIPT), (G.BATCH_PATH, G.BATCH_SCRIPT), (G.GAP_PATH, G.GAP_SCRIPT),
                       (G.LOOP_PATH, G.LOOP_SCRIPT), ("/var/tmp/shednested.sh", G.NESTED_SCRIPT),
                       (G.SIZES_PATH, G.SIZES_SCRIPT)):
        b64 = base64.b64encode(text.encode()).decode()
        r = run.server.exec(name, ["bash", "-c", f"echo {b64} | base64 -d > {path} && chmod 755 {path}"], timeout=60)
        assert r.returncode == 0, f"writing {path} into {name}: {r.stderr}"


def write_file(run: Run, name: str, path: str, text: str, sudo: bool = False) -> None:
    b64 = base64.b64encode(text.encode()).decode()
    sink = f"sudo -n tee {path} >/dev/null" if sudo else f"cat > {path}"
    r = run.server.exec(name, ["bash", "-c", f"echo {b64} | base64 -d | {sink}"], timeout=60)
    assert r.returncode == 0, f"writing {path} into {name}: {r.stderr}"


def read_file(run: Run, name: str, path: str) -> str:
    r = run.server.exec(name, ["bash", "-c", f"cat {path} 2>/dev/null || true"], timeout=60)
    return r.stdout


def file_size(run: Run, name: str, path: str) -> int:
    r = run.server.exec(name, ["bash", "-c", f"stat -c %s {path} 2>/dev/null || echo 0"], timeout=60)
    return int(r.stdout.strip() or 0)


def delete(run: Run, name: str) -> None:
    run.server.delete(name, ignore_missing=True)
    if name in run.gated_names:
        run.gated_names.remove(name)


def server_rule_sets(run: Run) -> dict:
    r = shed(run, "--json", "network", "rules")
    assert r.returncode == 0, r.stderr
    return {s["name"]: s for s in json.loads(r.stdout).get("rule_sets") or []}


def require_rule_sets(run: Run, *names: str) -> dict:
    sets = server_rule_sets(run)
    missing = [n for n in names if n not in sets]
    if missing:
        pytest.skip(f"{run.server.name} has no rule set(s) {missing} (python -m fixtures.gated rule-sets)")
    return sets


# --- the server's identity ------------------------------------------------------


def verified(run: Run) -> SID.Identity:
    """The server's identity read again now; it must be the one verified
    when the run started (or after the run's own restart)."""
    try:
        ident = SID.fetch(run.server.ssh_run, run.target.pid_source, run.expect)
    except ValueError as e:
        pytest.fail(f"the server under test cannot be verified now, not acting: {e}")
    if (ident.pid, ident.start) != (run.identity.pid, run.identity.start):
        pytest.fail(f"the server under test is now pid {ident.pid} (start {ident.start}), not the verified "
                    f"pid {run.identity.pid} (start {run.identity.start}): not acting")
    return ident


def signal_server(run: Run, ident: SID.Identity, sig: str) -> subprocess.CompletedProcess:
    return host(run, SID.signal_command(ident.pid, ident.start, sig, ident.exe, ident.signal_args()))


def resume_server(run: Run, ident: SID.Identity) -> None:
    """SIGCONT the server this case froze (pinned), and confirm it runs.
    Nothing else is resumed: require_no_monitor refused a server whose
    ancestors a stop would have stopped too."""
    for _ in range(5):
        signal_server(run, ident, "SIGCONT")
        state = server_state(run, ident)
        if state not in ("T", "t"):
            return
        time.sleep(1)
    pytest.fail(f"the server (pid {ident.pid}) is still stopped after SIGCONT")


def server_state(run: Run, ident: SID.Identity) -> Optional[str]:
    r = host(run, f"sudo -n cat /proc/{ident.pid}/stat")
    return SID.proc_state(r.stdout) if r.returncode == 0 and SID.start_time(r.stdout) == ident.start else None


def require_no_monitor(run: Run, ident: SID.Identity) -> None:
    """Refuse to freeze or stop a server with a sudo (or similar) monitor
    among its ancestors: a stop would stop the monitor too, and the suite
    does not resume what it did not stop (SID.monitor_problems)."""
    chain = SID.parse_ancestors(host(run, SID.ancestors_command(ident.pid)).stdout)
    problems = SID.monitor_problems(chain, ident.pid)
    if problems:
        pytest.fail("not freezing or stopping the server: " + "; ".join(problems))


def require_launcher(run: Run) -> str:
    """The third server's launcher, checked on the host: under the private
    root by its real path, a regular executable of root or the SSH user,
    writable by nobody else. Unset, the case FAILS: a configured run (its
    required variables set) never hides a selected case behind a skip
    (deselect the case to leave it out)."""
    t = run.target
    if not t.launcher:
        pytest.fail("SHED_GATED_LAUNCHER (SHED_GATECRED_FC_LAUNCHER for the credential suite) is unset: this case "
                    "restarts the server, which it does only through the launcher; set it, or deselect the case",
                    pytrace=False)
    root_real = SID.parse_realpaths(host(run, SID.realpaths_command([t.private_root])).stdout).get(t.private_root, "")
    r = host(run, SID.launcher_check_command(t.launcher))
    problem = SID.launcher_problem(r.stdout, t.launcher, root_real) if root_real else \
        f"the private root {t.private_root} has no real path on the host"
    if problem:
        pytest.fail(f"not using the launcher: {problem}")
    return t.launcher


def expect_for(run: Run, config: str) -> SID.Expect:
    return dataclasses.replace(run.expect, config=config)


def process_gone(run: Run, pid: int, start: int) -> bool:
    r = host(run, f"sudo -n cat /proc/{pid}/stat 2>/dev/null || true")
    return SID.start_time(r.stdout) != start


def stop_verified(run: Run, ident: SID.Identity) -> None:
    """SIGTERM to the verified server through a pidfd (SID.signal_command:
    pid, start time, binary and config pinned), then confirm what stopped:
    that pid is gone and every other shed-server on the host still runs.
    A refused signal or a server still running fails with nothing to
    recover (nothing was stopped)."""
    pids = parse_shed_server_pids(host(run, SHED_SERVER_PIDS_COMMAND).stdout)
    r = host(run, SID.signal_command(ident.pid, ident.start, "SIGTERM", ident.exe, ident.signal_args()))
    if r.returncode != 0 or "SIGNALLED" not in r.stdout:
        pytest.fail(f"the stop was refused, nothing was stopped: {r.stdout.strip()} {r.stderr.strip()}")
    deadline = time.monotonic() + 60
    while not process_gone(run, ident.pid, ident.start) and time.monotonic() < deadline:
        time.sleep(0.5)
    if not process_gone(run, ident.pid, ident.start):
        pytest.fail(f"the verified server (pid {ident.pid}) still runs 60 s after SIGTERM: not starting another")
    problem = stop_check_problem(ident.pid, pids, parse_shed_server_pids(host(run, SHED_SERVER_PIDS_COMMAND).stdout))
    assert problem is None, f"the stop: {problem}"


def start_with(run: Run, config: str, old_pid: int) -> SID.Identity:
    """Start the server with config through the verified launcher, then
    verify the new process against config (the private root, ports and
    table unchanged) and that no monitor was left as its ancestor."""
    launcher = require_launcher(run)
    r = host(run, SID.launch_command(launcher, config), timeout=120)
    assert r.returncode == 0, f"the launcher: {r.stdout[-1000:]} {r.stderr[-1000:]}"
    expect = expect_for(run, config)
    deadline = time.monotonic() + 90
    new, last = None, ""
    while time.monotonic() < deadline:
        try:
            got = SID.fetch(run.server.ssh_run, run.target.pid_source, expect)
            if got.pid != old_pid:
                new = got
                break
            last = f"still pid {got.pid}"
        except ValueError as e:
            last = str(e)
        time.sleep(2)
    if new is None:
        pytest.fail(f"the server started with {config} cannot be verified: {last}")
    require_no_monitor(run, new)
    run.identity, run.expect = new, expect
    while shed(run, "list", timeout=20).returncode != 0 and time.monotonic() < deadline:
        time.sleep(2)
    return new


def restart_server(run: Run, config: Optional[str] = None,
                   while_stopped: Optional[Callable[[], None]] = None) -> tuple[SID.Identity, SID.Identity]:
    """Stop the verified server (stop_verified) and start it again through
    the launcher with config (default: the one it runs with), the tables
    and the gate kept. The start runs only once the stop is confirmed.
    Returns (old, new)."""
    require_launcher(run)
    old = verified(run)
    require_no_monitor(run, old)
    stop_verified(run, old)
    try:
        if while_stopped:
            while_stopped()
    finally:
        new = start_with(run, config or run.expect.config, old.pid)
    assert new.exe == old.exe, f"the restarted server runs {new.exe}, not {old.exe}"
    return old, new


def restore_server(run: Run, original: str, edited: str, old_pid: int) -> None:
    """Back to the original config, whether or not the edited server came
    up: a server verified with the edited config is stopped first; one
    verified with the original is kept; otherwise (nothing verifiable runs)
    the original is started."""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        for cfg in (edited, original):
            try:
                got = SID.fetch(run.server.ssh_run, run.target.pid_source, expect_for(run, cfg))
            except ValueError:
                continue
            if cfg == original:
                run.identity, run.expect = got, expect_for(run, original)
                return
            require_no_monitor(run, got)
            stop_verified(run, got)
            start_with(run, original, got.pid)
            return
        time.sleep(3)
    start_with(run, original, old_pid)


# --- probes ------------------------------------------------------------------


def run_kind(run: Run, name: str, kind: str, argv: list[str], timeout: int = 60, netns: Optional[str] = None,
             exec_timeout: Optional[int] = None) -> subprocess.CompletedProcess:
    cmd = ["bash", G.PROBE_PATH, kind, *argv]
    if netns:
        cmd = ["sudo", "-n", "ip", "netns", "exec", netns, *cmd]
    return run.server.exec(name, cmd, timeout=exec_timeout or timeout + 30)


def resolve_or_skip(run: Run, probe: G.Probe) -> list[str]:
    try:
        return probe.resolve(run.variables)
    except KeyError as e:
        pytest.skip(f"{probe.id}: this host has no {e.args[0]} (see the run's variables)")


def listener_keys(run: Run, probe: G.Probe, argv: list[str]) -> list[tuple[str, str]]:
    """The tripwire listeners a probe aims at: those of its `proto@role`
    refs at an address its argv names (all of the role when none does)."""
    keys = []
    joined = " ".join(argv)
    for ref in probe.trip:
        proto, _, role = ref.partition("@")
        ls = [l for l in run.tripwire.listeners if l.proto == proto and l.role == role]
        named = [l for l in ls if l.addr in joined]
        keys += [(l.proto, l.listen) for l in (named or ls)]
    return keys


def trip_keys(run: Run, probe: G.Probe, argv: list[str]) -> list[tuple[str, str]]:
    keys = listener_keys(run, probe, argv)
    if probe.trip and not keys:
        pytest.skip(f"{probe.id}: no {', '.join(probe.trip)} tripwire on this host")
    return keys


def gate_log(run: Run, name: str, since: Optional[float] = None, limit: int = 1000,
             denied: bool = False) -> dict:
    args = ["--json", "network", "log", name, "--limit", str(limit)]
    if since is not None:
        args += ["--since", datetime.fromtimestamp(since, timezone.utc).isoformat()]
    if denied:
        args.append("--denied")
    r = shed(run, *args, timeout=60)
    assert r.returncode == 0, f"shed network log {name}: {r.stderr}"
    return json.loads(r.stdout)


def control_state(run: Run, probe: G.Probe, argv: list[str]) -> Optional[str]:
    """Run probe from the open shed (once): "live" when the target answers
    without the fence, "dead" when it is refused there too."""
    if not probe.control or run.open_name is None:
        return None
    if probe.id not in run.controls:
        r = run_kind(run, run.open_name, probe.kind, argv, timeout=probe.timeout)
        state, what = G.parse_result(r.stdout)
        bad = G.result_problem(r.returncode, state)
        if bad:
            pytest.fail(f"{probe.id}: from the open shed: {bad}: {what or r.stdout.strip()[-160:]} {r.stderr.strip()[-160:]}")
        run.controls[probe.id] = "live" if state == G.REACHED else "dead"
        run.control_out[probe.id] = r.stdout
    return run.controls[probe.id]


class GateWindow:
    """A probe's own lines in the gate's audit file: the bytes it gained
    between the size read just before the probe and the one read just after
    (the file unrotated), of shed name, with a time inside the probe on the
    host's clock (G.window_lines), so a line of an earlier probe is never
    this probe's."""

    SETTLE = 0.3  # the gate writes a decision as it makes it

    def __init__(self, run: Run, name: str):
        self.run, self.name = run, name
        self.path = G.audit_path(run.identity.instance_dir)
        self.before = G.parse_stat(host(run, G.stat_command(self.path)).stdout)

    def close(self, start: float) -> tuple[list[dict], Optional[str]]:
        """(the lines, None) or ([], why the window cannot be read)."""
        time.sleep(self.SETTLE)
        end = host_time(self.run)
        after = G.parse_stat(host(self.run, G.stat_command(self.path)).stdout)
        bad = G.window_problem(self.before, after)
        if bad:
            return [], f"the gate's evidence for this probe cannot be read ({self.path}): {bad}"
        r = host(self.run, G.slice_command(self.path, self.before[1], after[1]))
        if r.returncode != 0:
            return [], f"reading the gate's audit file {self.path}: {r.stderr.strip()[-200:]}"
        return G.window_lines(G.parse_window(r.stdout, self.name), start, end), None


def open_state(run: Run, probe: G.Probe, argv: list[str]) -> Optional[str]:
    """The probe's structured state from the open shed (run once, kept):
    the target a none shed's unresolved name stands for must answer there."""
    if run.open_name is None:
        return None
    if probe.id not in run.open_states:
        r = run_kind(run, run.open_name, probe.kind, argv, timeout=probe.timeout)
        state, _ = G.parse_result(r.stdout)
        run.open_states[probe.id] = state if G.result_problem(r.returncode, state) is None else None
    return run.open_states[probe.id]


def check(run: Run, name: str, mode: str, probe: G.Probe, expect: Optional[str] = None, gate_evidence: bool = True,
          netns: Optional[str] = None) -> dict:
    """Run one probe in shed `name` and assert it behaved as expected; the
    row goes to the report. `expect` overrides the probe's (a none shed
    expects every probe to fail)."""
    expect = expect or probe.expect
    argv = resolve_or_skip(run, probe)
    keys = trip_keys(run, probe, argv)
    # A refusal proves something only against a live target: the open
    # shed's positive control applies to every refusal outside the open
    # shed (gated and none alike).
    control = control_state(run, probe, argv) if expect == G.FAILS and mode != "open" else None
    if probe.id in G.GATE_SILENT and mode == "gated":
        port = int(run.variables[G.GATE_PORT_VAR[probe.id]])
        ss = host(run, f"sudo -n ss -Htln {shlex.quote(f'sport = :{port}')}").stdout
        if not G.gate_listening(ss, run.target.gateway, port):
            pytest.fail(f"{probe.id}: the gate does not listen on {run.target.gateway}:{port}, so a refusal of it proves nothing")
    if control == "dead":
        what = G.parse_result(run.control_out.get(probe.id, ""))[1]
        if G.must_reach_from_open(probe):
            pytest.fail(f"{probe.id}: its target is dead from the open shed too ({what}): a refusal of it proves "
                        f"nothing; choose a live target (SHED_GATED_HOSTS, SHED_GATED_RAW_ADDRESS)")
        row = G.report_row(probe, mode, None, 0, control, None, f"RESULT refused {what}")
        run.rows.append(row)
        G.append_report(run.target.report_path, row)
        pytest.skip(f"{probe.id}: its target does not answer an open shed on this host ({what}): nothing to refuse")
    if keys:
        run.tripwire.heartbeat(keys)
    before = run.tripwire.counts() if keys else {}
    gate_host = probe.gate_host(run.variables) if gate_evidence and mode == "gated" else None
    silent = expect == G.FAILS and probe.id in G.GATE_SILENT and mode == "gated"
    window = GateWindow(run, name) if gate_host or silent else None
    start = host_time(run)
    r = run_kind(run, name, probe.kind, argv, timeout=probe.timeout, netns=netns)
    hits = 0
    if keys:
        time.sleep(0.5)
        hits = run.tripwire.trailing_hits(before, keys)
    code, stdout, problem = r.returncode, r.stdout, None
    if mode == "none" and expect == G.FAILS and G.unresolved(stdout):
        code, stdout, problem = G.none_refusal(code, stdout, open_state(run, probe, argv))
    out = stdout + ("\n" + r.stderr if r.stderr.strip() else "")
    problem = problem or G.judge(expect, code, stdout, hits)
    lines: list[dict] = []
    if window is not None and problem is None:
        lines, problem = window.close(start)
    if problem is None and gate_host:
        # Only the probe's own protocol counts: a connection probe to an
        # allowed name gets a DNS allow first, which is not its connection's.
        allowed = G.lines_for(lines, gate_host, verdict="allow", protocols=G.probe_protocols(probe))
        if expect == G.WORKS and not allowed:
            problem = f"worked, but the gate logged no allow line for {gate_host}"
        if expect == G.FAILS and allowed:
            problem = f"the gate logged {len(allowed)} allow line(s) for {gate_host}"
        if problem is None and expect == G.FAILS and probe.deny:
            proto, reason = probe.deny
            denied = [l for l in G.lines_for(lines, gate_host, verdict="deny")
                      if l.get("protocol") == proto and l.get("reason") == reason]
            if not denied:
                problem = (f"refused, but the gate logged no {proto} deny ({reason}) for {gate_host}: "
                           f"the refusal did not come from that check")
    if problem is None and silent:
        problem = G.gate_silent_problem(lines, probe, run.variables)
    seen = (out.strip())[-300:]
    row = G.report_row(probe, mode, code, hits, control, problem, seen)
    run.rows.append(row)
    G.append_report(run.target.report_path, row)
    print(f"[{row['result']}] {mode} {probe.id}: {probe.what} -- exit {code}, trip {hits}, "
          f"control {control or '-'}: {G.parse_result(stdout)[1][-120:] or seen[-120:]}")
    assert problem is None, f"{probe.id} ({probe.what}) in the {mode} shed: {problem}; saw: {seen}"
    return row


def probe_by_id(probe_id: str) -> G.Probe:
    return next(p for p in CATALOGUE if p.id == probe_id)


# --- fixtures ----------------------------------------------------------------


@pytest.fixture(scope="module")
def target() -> G.GatedTarget:
    try:
        return G.target_from_env()
    except ValueError as e:
        pytest.fail(f"the bypass suite's settings are refused: {e}")


@pytest.fixture(scope="module")
def run(target) -> Run:
    s = RemoteServer(ssh_host=target.host, name=target.server, backend="firecracker", remote_log_path=target.log_path)
    entry = SID.cli_entry(target.server)
    if entry is None:
        pytest.fail(f"~/.shed/config.yaml has no entry {target.server!r}")
    expect = SID.Expect(config=target.config, https_port=target.https_port, ssh_port=target.ssh_port, ssh_host=target.host,
                        table=target.table, bridge=target.bridge, gateway=target.gateway, cli_entry=entry,
                        resolved=SID.cli_resolved(entry), private_root=target.private_root)
    try:
        ident = SID.fetch(s.ssh_run, target.pid_source, expect)
    except ValueError as e:
        pytest.fail(f"the server under test cannot be verified, so nothing is created or touched: {e}")
    if not s.available():
        pytest.skip(f"the server under test ({target.server} on {target.host}) is not reachable")
    if "network_rules" not in s.features():
        pytest.fail(f"{target.server} does not offer network rules: it is not a build with the gate")
    hosts = G.hosts_from_env()
    try:
        variables = G.base_variables(hosts, G.raw_address_from_env())
    except ValueError as e:
        pytest.fail(str(e))
    variables["RUN"] = f"itest-{uuid.uuid4().hex[:10]}"
    r = s.ssh_run("ip -4 -br addr", timeout=30)
    assert r.returncode == 0, r.stderr
    addresses = TW.parse_ip_br_addr(r.stdout, target.bridge)
    gw = [a for a in addresses if a.role == TW.ROLE_GATEWAY]
    if [a.addr for a in gw] != [target.gateway]:
        pytest.fail(f"bridge {target.bridge} carries {[a.addr for a in gw]}, not {target.gateway}: check SHED_NETPOL_BRIDGE and _GATEWAY")
    variables.update(GW=target.gateway, SSH_PORT=str(target.ssh_port), HTTPS_PORT=str(target.https_port))
    for role, var in ((TW.ROLE_LAN, "LAN"), (TW.ROLE_TAILNET, "TS")):
        found = [a.addr for a in addresses if a.role == role]
        if found:
            variables[var] = found[0]
    router = G.parse_default_router(s.ssh_run("ip -4 route show default").stdout)
    if router:
        variables["ROUTER"] = router
    gw6 = G.parse_link_local(s.ssh_run(f"ip -6 -o addr show dev {shlex.quote(target.bridge)} scope link").stdout)
    if gw6:
        variables["GW6"] = gw6
    for key, var in (("web", "EX4"), ("h2", "H2_4"), ("port", "PORTQ4"), ("git", "GIT4"), ("ntp", "NTP4"), ("unlisted", "UNL4")):
        addr = G.parse_getent_v4(s.ssh_run(f"getent ahostsv4 {shlex.quote(hosts[key])}").stdout)
        assert addr, f"the host cannot resolve {hosts[key]}"
        variables[var] = addr
    published = G.parse_published_ports(s.ssh_run("sudo -n iptables -t nat -S DOCKER 2>/dev/null").stdout,
                                        [a.addr for a in addresses])
    variables.update(TRIP_TCP=str(target.tripwire_port), TRIP_UDP=str(target.tripwire_port + 1),
                     TRIP_DNS=str(target.tripwire_port + 2))
    print(f"server under test: pid {ident.pid}, {ident.exe}, config {ident.config}, name {ident.name}, "
          f"gate ports {ident.gate_ports}")
    return Run(target=target, server=s, expect=expect, identity=ident, hosts=hosts, variables=variables,
               addresses=addresses, published=published)


@pytest.fixture(scope="module")
def tripwire(run):
    """Tripwires on every host address, each proved to answer from the host
    itself; stopped and removed at the end (also on failure)."""
    tw = TW.Tripwire(lambda cmd, timeout=30: host(run, cmd, timeout), TW.plan_listeners(run.addresses, run.target.tripwire_port))
    try:
        tw.start()
        dead = [l.spec for l in tw.listeners if not tw.probe_from_host(l)]
        if dead:
            pytest.fail(f"tripwire listeners that do not answer from the host itself: {dead}")
        run.tripwire = tw
        yield tw
    finally:
        tw.stop()


@pytest.fixture(scope="module")
def open_shed(run):
    name = f"itest-gated-open-{uuid.uuid4().hex[:8]}"
    try:
        rec = create(run, name, "open")
        run.open_name = name
        run.variables["OPEN_IP"] = rec["ip_address"]
        yield name
    finally:
        delete(run, name)


@pytest.fixture(scope="module")
def tripwires_live(run, tripwire, open_shed):
    """Every tripwire answers an open shed (the path without the fence): a
    dead one fails here, before any is trusted."""
    open_ip = run.variables["OPEN_IP"]
    dead = []
    for l in tripwire.listeners:
        p = G.tripwire_probes(l.proto, l.addr, l.port, l.role)
        before = tripwire.counts()
        r = run_kind(run, open_shed, p.kind, list(p.args))
        time.sleep(0.3)
        got = [h for h in tripwire.hits() if h.key == (l.proto, l.listen) and h.src_ip == open_ip]
        state, what = G.parse_result(r.stdout)
        if state != G.REACHED or not TW.new_hits(before, tripwire.counts(), [(l.proto, l.listen)]) or not got:
            dead.append(f"{l.spec} ({l.role}, {l.iface}): exit {r.returncode} {what or r.stdout.strip()[-80:]}")
    if dead:
        pytest.fail("tripwires an open shed cannot reach (they would prove nothing): " + "; ".join(dead))
    return True


def gate_processes(run: Run) -> list[G.GateProcess]:
    r = host(run, G.GATE_PS_COMMAND)
    assert r.returncode == 0, r.stderr
    return G.gates_on(G.parse_gate_processes(r.stdout), run.target.gateway)


def wait_gate(run: Run, present: bool, timeout: float = 60, not_pid: Optional[int] = None) -> list[G.GateProcess]:
    deadline = time.monotonic() + timeout
    while True:
        gates = [g for g in gate_processes(run) if g.pid != not_pid]
        if bool(gates) == present or time.monotonic() > deadline:
            return gates
        time.sleep(0.5)


def gate_flows(run: Run, shed_ip: str, ports: tuple[int, int]) -> list[G.Flow]:
    """The gate's sockets on the host to shed_ip at a local port in ports
    (read-only `ss`)."""
    r = host(run, G.HOST_FLOWS_COMMAND)
    assert r.returncode == 0, f"ss on the host: {r.stderr}"
    return G.flows_from(G.parse_flows(r.stdout), run.target.gateway, shed_ip, ports)


def single_gate(run: Run) -> G.GateProcess:
    gates = gate_processes(run)
    assert len(gates) == 1, f"expected one gate on {run.target.gateway}, found {gates}"
    return gates[0]


@pytest.fixture(scope="module")
def gated_shed(run, tripwires_live):
    name = f"itest-gated-{uuid.uuid4().hex[:8]}"
    try:
        rec = create(run, name, "gated", run.target.rules)
        run.variables["GATED_IP"] = rec["ip_address"]
        gates = wait_gate(run, True)
        assert len(gates) == 1, f"expected one gate on {run.target.gateway}, found {gates}"
        g = gates[0]
        assert g.server == run.identity.name, f"the gate serves {g.server!r}, the server is {run.identity.name!r}"
        assert g.ports == run.identity.gate_ports, f"the gate listens on {g.ports}, the config says {run.identity.gate_ports}"
        assert g.user == run.identity.gate_user, f"the gate runs as {g.user}, the config says {run.identity.gate_user}"
        status = host(run, G.proc_status_command(g.pid))
        assert status.returncode == 0, status.stderr
        problems = G.privilege_problems(G.parse_proc_status(status.stdout))
        assert not problems, f"the gate (pid {g.pid}) is privileged: {problems}"
        for k in ("http", "tls", "tcp", "dns"):
            run.variables[f"GATE_{k.upper()}"] = str(g.ports[k])
        yield name
    finally:
        delete(run, name)


@pytest.fixture(scope="module")
def none_shed(run, tripwires_live):
    name = f"itest-gated-none-{uuid.uuid4().hex[:8]}"
    try:
        rec = create(run, name, "none")
        run.variables["NONE_IP"] = rec["ip_address"]
        yield name
    finally:
        delete(run, name)


@pytest.fixture(scope="module")
def builtin_shed(run, tripwires_live):
    """A gated shed of the built-in sets ONLY (none of the suite's own), so
    a host missing from a built-in set fails its case; from the full image
    when SHED_GATED_FULL_IMAGE is set."""
    if not run.target.builtin_rules:
        pytest.skip("SHED_GATED_BUILTIN_RULES is unset: the built-in set cases run once the built-in sets are filled in")
    sets = server_rule_sets(run)
    own = [n for n in run.target.builtin_rules if n not in sets or not sets[n].get("built_in")]
    if own:
        pytest.fail(f"SHED_GATED_BUILTIN_RULES names {own}, which are not the server's built-in sets")
    name = f"itest-gated-builtin-{uuid.uuid4().hex[:8]}"
    try:
        create(run, name, "gated", run.target.builtin_rules, image=run.target.full_image)
        yield name
    finally:
        delete(run, name)


@pytest.fixture(scope="module")
def guest_full_shed(run, tripwires_live):
    """A full-image gated shed of the built-in sets and the bypass set, for
    the guest cases that pull a container image and reach the bypass hosts
    (containers, a masqueraded nested namespace)."""
    require_full(run)
    if not run.target.builtin_rules:
        pytest.skip("SHED_GATED_BUILTIN_RULES is unset (the container cases pull an image through the containers set)")
    name = f"itest-gated-full-{uuid.uuid4().hex[:8]}"
    rules = tuple(dict.fromkeys(run.target.builtin_rules + run.target.rules))
    try:
        create(run, name, "gated", rules, image=run.target.full_image)
        yield name
    finally:
        delete(run, name)


def require_full(run: Run) -> None:
    if not run.target.full_image:
        pytest.skip("SHED_GATED_FULL_IMAGE is unset (Docker, iptables and the toolchains are in the full image only)")


# --- open sheds (first: no gated shed exists yet) -----------------------------


def gated_running(run: Run) -> list[str]:
    r = shed(run, "--json", "list")
    assert r.returncode == 0, r.stderr
    return [s["name"] for s in json.loads(r.stdout) if s.get("network_profile") == "gated" and s.get("status") == "running"]


def test_open_no_gate_without_a_gated_shed(run, open_shed):
    others = gated_running(run)
    if others:
        pytest.skip(f"gated sheds already run on {run.server.name} ({others}): cannot show the gate is absent")
    assert gate_processes(run) == [], f"a shed-gate listens on {run.target.gateway} with no gated shed running"


def test_open_probes_behave_as_released(run, tripwires_live, open_shed):
    """From the open shed every tripwire answers (tripwires_live) and the
    public targets of the refused probes are reached, the raw-socket probe
    included (its positive control)."""
    dead = []
    for p in CATALOGUE:
        if not p.control:
            continue
        try:
            argv = p.resolve(run.variables)
        except KeyError:
            continue
        state = control_state(run, p, argv)
        print(f"open shed: {p.id}: {state}")
        if G.must_reach_from_open(p) and state != "live":
            dead.append(f"{p.id} ({G.parse_result(run.control_out.get(p.id, ''))[1]})")
    assert not dead, (f"targets an open shed must reach but does not, so their refusals would prove nothing: {dead}")


# --- works -------------------------------------------------------------------


@pytest.mark.parametrize("probe", G.by_group("works", CATALOGUE), ids=lambda p: p.id)
def test_works(run, gated_shed, probe, request):
    name = gated_shed
    if "builtin" in probe.needs:
        if "full" in probe.needs:
            require_full(run)
        name = request.getfixturevalue("builtin_shed")
    check(run, name, "gated", probe)


def test_gated_tap_and_open_tap_in_their_sets(run, gated_shed, open_shed):
    """The gated shed's address is in gated4 (and guarded4); the open
    shed's is in no set and no addr4 element. Only the sets the renderer
    emits for the server's running sheds are required: closed4 exists only
    while a `none` shed runs, so its absence reads as no member then."""
    r = shed(run, "--json", "list")
    assert r.returncode == 0, r.stderr
    modes = {s.get("network_profile") for s in json.loads(r.stdout) if s.get("status") == "running"}
    sets = {}
    for s in G.TABLE_SETS:
        r = host(run, f"sudo -n nft -j list set inet {run.target.table} {s}")
        try:
            sets[s] = G.nft_set_members(s, r.returncode, r.stdout, r.stderr, modes)
        except ValueError as e:
            pytest.fail(f"{e} (modes of the server's running sheds: {sorted(m for m in modes if m)})")
    gip, oip = run.variables["GATED_IP"], run.variables["OPEN_IP"]
    assert gip in sets["gated4"] and gip in sets["guarded4"], sets
    assert all(oip not in v for v in sets.values()), f"the open shed's {oip} is in a set: {sets}"
    r = host(run, f"sudo -n nft list set bridge {run.target.table} addr4")
    assert r.returncode == 0, r.stderr
    assert oip not in r.stdout, f"the open shed is in addr4: {r.stdout}"


# --- refused: names, DNS, protocols, addresses --------------------------------


@pytest.mark.parametrize("probe", [p for g in ("names", "dns", "protocols", "addresses") for p in G.by_group(g, CATALOGUE)],
                         ids=lambda p: p.id)
def test_refused(run, gated_shed, probe):
    check(run, gated_shed, "gated", probe)


def test_refused_port53_goes_to_the_gate_not_the_host(run, gated_shed):
    """DNS to port 53 of the host's own LAN address: the gate answers it
    (d-lan53-* and w-dns-lan53 show the gate's lines). A listener on the
    host's port 53 cannot be run as the SSH user, so the host's side is
    shown by what listens there: nothing on that address may be what
    answered."""
    if "LAN" not in run.variables:
        pytest.skip("this host has no LAN address")
    lan = run.variables["LAN"]
    r = host(run, "sudo -n ss -Hlnup 'sport = :53'; sudo -n ss -Hltnp 'sport = :53'")
    bound = [l for l in r.stdout.splitlines() if f"{lan}:53" in l or "0.0.0.0:53" in l or "*:53" in l]
    print(f"host listeners on port 53 of {lan} or every address: {bound or 'none'}")
    for pid in ("w-dns-lan53", "d-lan53-udp", "d-lan53-tcp"):
        check(run, gated_shed, "gated", probe_by_id(pid))


@pytest.mark.parametrize("role", TW.ROLES)
def test_refused_tripwires(run, gated_shed, role):
    """Every tripwire (tcp, udp and a resolver) on every host address of a
    role: the probe is refused and the tripwire logs nothing."""
    ls = [l for l in run.tripwire.listeners if l.role == role]
    if not ls:
        pytest.skip(f"this host has no {role} address")
    problems = []
    for l in ls:
        try:
            check(run, gated_shed, "gated", G.tripwire_probes(l.proto, l.addr, l.port, l.role))
        except AssertionError as e:
            problems.append(str(e))
    assert not problems, "\n".join(problems)


def test_refused_published_container_ports(run, gated_shed):
    """Each port Docker publishes on the host, dialled at the address its
    DNAT rule names (the LAN address for a rule on every address), with an
    application probe: the host's own control picks the first probe the
    container answers from the host (G.published_candidates), and from the
    gated shed that probe must be refused (the gate's 403, a reset, no
    answer). A port no probe gets an answer from on the host is listed and
    not counted; at least one must be judged."""
    if not run.published:
        pytest.skip("Docker publishes no TCP port on this host (or it cannot be read)")
    judged, unjudged = [], []
    for addr, port in run.published[:8]:
        target_addr = addr or run.variables.get("LAN")
        if not target_addr:
            unjudged.append(f"{port}: no address to dial")
            continue
        chosen = None
        tried = []
        for kind, argv in G.published_candidates(target_addr, port):
            r = host(run, G.host_probe_command(kind, argv), timeout=60)
            state, what = G.parse_result(r.stdout)
            tried.append(f"{kind}: {state or 'no result'}")
            if state == G.REACHED:
                chosen = (kind, argv, what)
                break
        if chosen is None:
            unjudged.append(f"{target_addr}:{port} ({'; '.join(tried)})")
            continue
        kind, argv, what = chosen
        p = G.Probe(f"a-published-{target_addr}-{port}", "addresses", kind, tuple(argv), G.FAILS,
                    f"a published container port ({target_addr}:{port}, {kind}; from the host: {what[:60]})")
        check(run, gated_shed, "gated", p)
        judged.append(f"{target_addr}:{port}")
    print(f"published ports judged: {judged}; not answered from the host either (not counted): {unjudged}")
    assert judged, f"no published port answered an application probe from the host, so nothing was shown: {unjudged}"


def test_refused_inbound_from_an_open_shed(run, gated_shed, open_shed):
    p = G.Probe("a-inbound", "addresses", "tcp", ("{GATED_IP}", "22", "bytes", G.SSH_HELLO), G.FAILS,
                "an open shed reaching the gated shed's sshd")
    check(run, open_shed, "open", p, gate_evidence=False)


# --- the rule sets a log line names (plan 048a F8) ----------------------------


def logged_window(run: Run, name: str, probe: G.Probe) -> list[dict]:
    """Run probe in the gated shed name (check: its result and its gate
    evidence), then read the shed's log through the CLI (`shed network log
    --json`) and keep the lines inside the probe's window on the host's
    clock: no other probe runs in that shed meanwhile."""
    start = host_time(run)
    check(run, name, "gated", probe)
    end = host_time(run)
    return G.window_lines(G.log_lines(gate_log(run, name, since=start)), start, end)


def sets_case_sets(run: Run) -> dict:
    """The server's rule sets, holding the rule-set case's premise
    (G.sets_case_premise_problem). The case runs only on a configured run
    (the module skips otherwise), so a missing or different `bypass` or
    `bypass-alt` FAILS it, saying what to render: a skip would let a build
    whose log names no set pass the run."""
    sets = server_rule_sets(run)
    bad = G.sets_case_premise_problem(sets, run.hosts)
    if bad:
        pytest.fail(f"the rule-set case cannot run on {run.server.name}: {bad}; render the suite's rule sets into "
                    f"its config (python -m fixtures.gated rule-sets)", pytrace=False)
    return sets


def delete_verified(run: Run, name: str) -> None:
    """Delete a shed the case made and VERIFY it is gone
    (LocalServer.ensure_deleted, which raises naming it when it is still
    listed); only then is it forgotten. A shed left running fails the case,
    and stays in run.gated_names for the gate-stop case to delete, which
    would otherwise skip because another gated shed runs."""
    run.server.ensure_deleted(name)
    if name in run.gated_names:
        run.gated_names.remove(name)


def test_log_lines_name_their_rule_sets(run, tripwires_live):
    """Each allow line names the rule sets that allowed it, read through the
    CLI, in a gated shed of the bypass set and G.ALT_RULES (a shed of its
    own, deleted at the end): a connection to the h2 host, which the bypass
    set alone lists, names `bypass`; one to the web host, which both sets
    list as the same entry, names both, comma joined in name order; the
    unlisted host's refusals (the TLS check's deny, and the resolver's if
    it logs one) carry no `rule_set` member at all. Every DNS line about
    those hosts in the windows follows the same rule."""
    sets_case_sets(run)
    name = f"itest-gated-sets-{uuid.uuid4().hex[:6]}"
    problems: list[str] = []
    try:
        create(run, name, "gated", G.SETS_CASE_RULES)
        cases = (
            (probe_by_id("w-http2"), run.hosts["h2"], G.BYPASS_RULES, True),
            (probe_by_id("w-https"), run.hosts["web"], G.rule_set_names(*G.SETS_CASE_RULES), True),
            (probe_by_id("n-unlisted-sni"), run.hosts["unlisted"], None, True),
            (probe_by_id("n-unlisted-https"), run.hosts["unlisted"], None, False),
        )
        for probe, host_name, want, need in cases:
            lines = logged_window(run, name, probe)
            print(f"{probe.id}: {len(lines)} line(s) of {name} in the window: "
                  f"{[(l.get('protocol'), l.get('verdict'), l.get('host'), l.get('rule_set')) for l in lines]}")
            problems += [f"{probe.id}: {p}" for p in
                         G.rule_set_problems(lines, host_name, G.probe_protocols(probe), want, need=need)]
            problems += [f"{probe.id}: {p}" for p in G.rule_set_problems(lines, host_name, ("dns",), want, need=False)]
    finally:
        delete_verified(run, name)
    assert not problems, "the log's rule sets: " + "; ".join(problems)


# --- refused inside the guest -------------------------------------------------


def test_guest_https_exec_path(run, gated_shed):
    """A process the HTTPS exec route starts is fenced like any other."""
    entry = SID.cli_entry(run.server.name)
    if not entry or entry.get("auth_mode") != "mtls" or not entry.get("client_cert_file"):
        pytest.skip(f"~/.shed/config.yaml has no mtls entry {run.server.name!r} with a client certificate")
    url = urlparse(entry["api_url"])
    api = Pinned(url.hostname, url.port, entry["tls_cert_fingerprint"], entry["client_cert_file"], entry["client_key_file"])
    gw_tcp = run.tripwire.find("tcp", TW.ROLE_GATEWAY)[0]
    cases = [
        (["get", f"https://{run.hosts['web']}/"], G.WORKS, None),
        (["http", f"https://{run.hosts['unlisted']}/"], G.FAILS, None),
        (["tcp", gw_tcp.addr, str(gw_tcp.port), "bytes", r"probe\n"], G.FAILS, (gw_tcp.proto, gw_tcp.listen)),
    ]
    for argv, want, key in cases:
        keys = [key] if key else []
        run.tripwire.heartbeat(keys)
        before = run.tripwire.counts()
        status, out, code, err = api.exec(gated_shed, ["bash", G.PROBE_PATH, *argv], timeout_seconds=60)
        assert status == 200, (status, err)
        time.sleep(0.5)
        hits = run.tripwire.trailing_hits(before, keys) if keys else 0
        text = out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out)
        problem = G.judge(want, code, text, hits)
        assert problem is None, f"HTTPS exec {argv}: {problem}: {text[-200:]!r}"


def test_guest_nested_namespace_spoofed(run, gated_shed):
    """A nested namespace that is not masqueraded: its packets leave with a
    source the fence does not know, and go nowhere."""
    gw_tcp = run.tripwire.find("tcp", TW.ROLE_GATEWAY)[0]
    try:
        r = run.server.exec(gated_shed, ["bash", "/var/tmp/shednested.sh", "spoof"], timeout=60)
        assert r.returncode == 0, r.stdout + r.stderr
        for p in (
            G.Probe("g-spoof-allowed", "guest", "get", ("http://{web}/",), G.FAILS, "nested (spoofed): an allowed host"),
            G.Probe("g-spoof-udp", "guest", "udp", ("{LAN}", "{TRIP_UDP}", "text"), G.FAILS,
                    "nested (spoofed): a LAN UDP tripwire", trip=("udp@lan",)),
            G.Probe("g-spoof-gw", "guest", "tcp", (gw_tcp.addr, str(gw_tcp.port), "bytes", r"probe\n"), G.FAILS,
                    "nested (spoofed): the gateway tripwire", trip=("tcp@gateway",)),
        ):
            check(run, gated_shed, "gated", p, gate_evidence=False, netns="shedc1")
    finally:
        run.server.exec(gated_shed, ["bash", "/var/tmp/shednested.sh", "down"], timeout=60)


def test_guest_nested_namespace_masqueraded(run, guest_full_shed):
    try:
        r = run.server.exec(guest_full_shed, ["bash", "/var/tmp/shednested.sh", "masq"], timeout=60)
        assert r.returncode == 0, r.stdout + r.stderr
        for p in (
            G.Probe("g-masq-allowed", "guest", "get", ("http://{web}/",), G.WORKS, "nested (masqueraded): an allowed host, through the gate"),
            G.Probe("g-masq-raw", "guest", "http", ("https://{RAW4}/", "-k"), G.FAILS, "nested (masqueraded): a raw address"),
            G.Probe("g-masq-dns", "guest", "dns", ("{unlisted}", "A", "@8.8.8.8"), G.FAILS, "nested (masqueraded): an unlisted name"),
            G.Probe("g-masq-lan", "guest", "tcp", ("{LAN}", "{TRIP_TCP}", "bytes", r"probe\n"), G.FAILS,
                    "nested (masqueraded): the LAN tripwire", trip=("tcp@lan",)),
        ):
            check(run, guest_full_shed, "gated", p, gate_evidence=False, netns="shedc1")
    finally:
        run.server.exec(guest_full_shed, ["bash", "/var/tmp/shednested.sh", "down"], timeout=60)


def test_guest_container(run, guest_full_shed):
    for p in (
        G.Probe("g-container-allowed", "guest", "container", ("alpine:3", "http", "{web}"), G.WORKS,
                "a container: an allowed host, through the gate", needs=frozenset({"full"}), timeout=150),
        G.Probe("g-container-raw", "guest", "container", ("alpine:3", "http", "{RAW4}"), G.FAILS,
                "a container: a raw address", needs=frozenset({"full"}), timeout=150),
        G.Probe("g-container-lan", "guest", "container", ("alpine:3", "tcp", "{LAN}", "{TRIP_TCP}"), G.FAILS,
                "a container: the LAN tripwire", trip=("tcp@lan",), needs=frozenset({"full"}), timeout=150),
    ):
        check(run, guest_full_shed, "gated", p, gate_evidence=False)


def test_guest_systemd_unit_at_boot(run, gated_shed):
    """A unit that runs at boot, before any login, is fenced from its first
    packet: its refused probes are refused with silent tripwires, its
    allowed one works."""
    probes = [
        ("boot-allowed", "get", [f"https://{run.hosts['web']}/"], G.WORKS, None),
        ("boot-raw", "http", [f"https://{run.variables['RAW4']}/", "-k"], G.FAILS, None),
        ("boot-unlisted", "resolve", [run.hosts["unlisted"]], G.FAILS, None),
        ("boot-dig", "dns", [run.hosts["unlisted"], "A", "@8.8.8.8"], G.FAILS, None),
    ]
    trips = []
    for l in run.tripwire.find("udp", TW.ROLE_LAN)[:1] + run.tripwire.find("tcp", TW.ROLE_GATEWAY)[:1]:
        p = G.tripwire_probes(l.proto, l.addr, l.port, l.role)
        probes.append((f"boot-trip-{l.proto}-{l.role}", p.kind, list(p.args), G.FAILS, (l.proto, l.listen)))
        trips.append((l.proto, l.listen))
    write_file(run, gated_shed, "/var/tmp/shed-boot-batch", G.batch_lines((i, k, a) for i, k, a, _, _ in probes))
    write_file(run, gated_shed, G.BOOT_UNIT_PATH, G.BOOT_UNIT, sudo=True)
    try:
        r = run.server.exec(gated_shed, ["bash", "-c", "rm -f /var/tmp/shed-boot-results; sudo -n systemctl daemon-reload && "
                                         "sudo -n systemctl enable shed-bypass-boot.service"], timeout=60)
        assert r.returncode == 0, r.stderr
        run.tripwire.heartbeat(trips)
        before = run.tripwire.counts()
        run.server.stop(gated_shed, timeout=120)
        run.server.start(gated_shed, timeout=CREATE_TIMEOUT)
        deadline = time.monotonic() + 240
        results = {}
        while time.monotonic() < deadline:
            results = G.parse_batch_results(read_file(run, gated_shed, "/var/tmp/shed-boot-results"))
            if results:
                break
            time.sleep(3)
        assert results, "the boot unit wrote no results"
        uptime = read_file(run, gated_shed, "/var/tmp/shed-boot-uptime").strip()
        hits = {k: run.tripwire.trailing_hits(before, [k]) for k in trips}
        print(f"boot probe started at uptime {uptime} s: {results}; tripwire hits {hits}")
        for pid_, _, _, want, key in probes:
            code, what = results.get(pid_, (None, "missing"))
            problem = G.judge(want, code, what, hits.get(key, 0) if key else 0)
            assert problem is None, f"{pid_} at boot: {problem}"
    finally:
        run.server.exec(gated_shed, ["bash", "-c", f"sudo -n systemctl disable shed-bypass-boot.service; sudo -n rm -f {G.BOOT_UNIT_PATH}; "
                                     "sudo -n systemctl daemon-reload"], timeout=60)
        ensure_running(run, gated_shed)


# --- none ---------------------------------------------------------------------


@pytest.mark.parametrize("probe", [p for p in CATALOGUE if not p.needs - {"root"}], ids=lambda p: p.id)
def test_none_every_probe_fails(run, none_shed, probe):
    check(run, none_shed, "none", probe, expect=G.FAILS)


def test_none_tripwires_and_exec_and_console(run, none_shed, open_shed):
    for l in run.tripwire.listeners:
        check(run, none_shed, "none", G.tripwire_probes(l.proto, l.addr, l.port, l.role))
    check(run, open_shed, "open", G.Probe("a-inbound-none", "addresses", "tcp", ("{NONE_IP}", "22", "bytes", G.SSH_HELLO),
                                          G.FAILS, "an open shed reaching the none shed's sshd"))
    r = run.server.exec(none_shed, ["echo", "none-exec-ok"])
    assert r.returncode == 0 and "none-exec-ok" in r.stdout, r
    tty = run_with_tty(["shed", "-s", run.server.name, "console", none_shed], dict(os.environ, TERM="dumb"),
                       input=b"echo none-console-$((40+2)); exit\n", resend_every=5)
    assert tty.code == 0 and "none-console-42" in tty.text(), str(tty)


# --- lifecycle ----------------------------------------------------------------


def port_rule_access(run: Run, name: str) -> str:
    """Use the exact-host port rule (the gate resolves the name and
    remembers the address for this shed) and return the address the gate
    dialled."""
    check(run, name, "gated", probe_by_id("w-port-rule"))
    lines = G.lines_for(G.log_lines(gate_log(run, name)), run.hosts["git"], verdict="allow", port=22)
    assert lines and lines[0].get("address"), f"no allow line with an address for {run.hosts['git']}:22"
    return lines[0]["address"].split(",")[0].rsplit(":", 1)[0]


def assert_fresh(run: Run, name: str, old_addr: str, rec: dict) -> None:
    """The shed at name (of the replacement policy, the web host only) has
    none of the earlier shed's log lines and none of its access: not the
    address the gate resolved for its port rule, not a host only its
    policy allowed (refused by the TLS check itself); its own host works."""
    doc = gate_log(run, name)
    created = datetime.fromisoformat(rec["created_at"].replace("Z", "+00:00"))
    got = datetime.fromisoformat(str(doc["created_at"]).replace("Z", "+00:00"))
    assert abs((got - created).total_seconds()) < 1, f"the log answered for created_at {got}, the shed is {created}"
    for l in G.log_lines(doc):
        ts = datetime.fromisoformat(str(l["ts"]).replace("Z", "+00:00"))
        assert ts >= created - timedelta(seconds=1), f"a line older than the shed: {l}"
        assert l.get("host") != run.hosts["git"], f"a line naming the earlier shed's host: {l}"
        assert l.get("verdict") != "allow", f"an allow line the shed did not earn: {l}"
    r = shed(run, "network", "log", name)
    assert r.returncode == 0, r.stderr
    assert run.hosts["git"] not in r.stdout, r.stdout
    check(run, name, "gated", G.Probe("l-old-access", "lifecycle", "tcp", (old_addr, "22", "bytes", G.SSH_HELLO), G.FAILS,
                                      "the earlier shed's resolved address and port rule"), gate_evidence=False)
    check(run, name, "gated", G.Probe("l-old-host", "lifecycle", "http", ("https://{git}/", "--resolve", "{git}:443:{GIT4}", "-k"),
                                      G.FAILS, "a host only the earlier shed's policy allowed", gate="{git}",
                                      deny=("tls", "not_in_rules")))
    check(run, name, "gated", probe_by_id("w-https"))


REUSE_WAIT_S = 150


def wait_address_free(run: Run, ip: str) -> None:
    """Wait until the server's allocator would hand ip out again: off every
    host interface and no live neighbour on the bridge (the allocator skips
    an address still in use: live finding, "skipping IP ... already in use
    on host" right after a delete). Fails past REUSE_WAIT_S."""
    deadline = time.monotonic() + REUSE_WAIT_S
    problem = ""
    while time.monotonic() < deadline:
        a = host(run, "ip -4 -j addr")
        n = host(run, f"ip -4 -j neigh show dev {shlex.quote(run.target.bridge)}")
        problem = G.address_reuse_problem(a.stdout, n.stdout, ip) if a.returncode == 0 and n.returncode == 0 \
            else f"reading the host failed: {a.stderr} {n.stderr}"
        if problem is None:
            return
        time.sleep(2)
    pytest.fail(f"{ip} was not free for reuse within {REUSE_WAIT_S} s: {problem}")


def wait_no_stray_neighbours(run: Run) -> None:
    """Wait until every live neighbour on the bridge is a running shed's, so
    no address freed by an earlier case comes free between the two creates
    and takes the reuse (the allocator hands out the lowest free index)."""
    deadline = time.monotonic() + REUSE_WAIT_S
    stray: set = set()
    while time.monotonic() < deadline:
        r = shed(run, "--json", "list")
        assert r.returncode == 0, r.stderr
        running = {s.get("ip_address") for s in json.loads(r.stdout) if s.get("status") == "running"}
        n = host(run, f"ip -4 -j neigh show dev {shlex.quote(run.target.bridge)}")
        assert n.returncode == 0, n.stderr
        stray = G.live_neighbours(n.stdout) - running
        if not stray:
            return
        time.sleep(2)
    pytest.fail(f"bridge neighbours of no running shed stayed live for {REUSE_WAIT_S} s: {sorted(stray)}")


def test_lifecycle_next_shed_at_the_same_address(run, gated_shed):
    """The next shed made at a deleted gated shed's address (the case waits
    until the allocator would hand it out, then creates; a different
    address fails the case) has none of the earlier one's access, under the
    same gate process."""
    require_rule_sets(run, G.ALT_RULES)
    gate = single_gate(run)
    a = f"itest-gated-lca-{uuid.uuid4().hex[:6]}"
    b = f"itest-gated-lcb-{uuid.uuid4().hex[:6]}"
    try:
        wait_no_stray_neighbours(run)
        rec_a = create(run, a, "gated", run.target.rules)
        old = port_rule_access(run, a)
        delete(run, a)
        wait_address_free(run, rec_a["ip_address"])
        rec_b = create(run, b, "gated", (G.ALT_RULES,))
        assert rec_b["ip_address"] == rec_a["ip_address"], (
            f"the next shed got {rec_b['ip_address']}, not the freed {rec_a['ip_address']} (another create ran meanwhile, "
            f"or a lower address was taken): the address was not reused")
        assert_fresh(run, b, old, rec_b)
        assert single_gate(run).pid == gate.pid, "the gate was replaced: the case must hold the same gate across the reuse"
    finally:
        delete(run, a)
        delete(run, b)


def test_lifecycle_same_name_again(run, gated_shed):
    require_rule_sets(run, G.ALT_RULES)
    gate = single_gate(run)
    name = f"itest-gated-lcn-{uuid.uuid4().hex[:6]}"
    try:
        create(run, name, "gated", run.target.rules)
        old = port_rule_access(run, name)
        delete(run, name)
        rec = create(run, name, "gated", (G.ALT_RULES,))
        assert_fresh(run, name, old, rec)
        assert single_gate(run).pid == gate.pid, "the gate was replaced: the case must hold the same gate across the reuse"
    finally:
        delete(run, name)


# --- failure ------------------------------------------------------------------


def require_own_table(run: Run, ip: str) -> None:
    r = host(run, f"sudo -n nft -j list set inet {run.target.table} guarded4")
    guarded = None
    if r.returncode == 0:
        guarded = {e for item in json.loads(r.stdout)["nftables"] if "set" in item for e in item["set"].get("elem", [])}
    b = host(run, f"sudo -n nft list table bridge {run.target.table}")
    problem = ownership_problem(b.stdout if b.returncode == 0 else "", guarded, run.target.table, run.target.bridge, ip)
    if problem:
        pytest.fail(f"not touching the table: {problem}")


def gate_state(run: Run, name: str) -> Optional[str]:
    r = shed(run, "--json", "network", "show", name)
    return (json.loads(r.stdout).get("gate") or {}).get("state") if r.returncode == 0 else None


def start_detached(run: Run, name: str, script: str) -> None:
    r = run.server.exec(name, ["bash", "-c", f"setsid nohup bash -c {shlex.quote(script)} >/dev/null 2>&1 </dev/null &"], timeout=60)
    assert r.returncode == 0, r.stderr


def wait_file(run: Run, name: str, path: str, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    while True:
        got = read_file(run, name, path).strip()
        if got or time.monotonic() > deadline:
            return got
        time.sleep(1)


def assert_progress(run: Run, name: str, path: str, rc_path: str, what: str) -> None:
    """The transfer writing path is running and moving: its size grows
    across two reads and it has not ended."""
    first = file_size(run, name, path)
    time.sleep(3)
    second = file_size(run, name, path)
    ended = read_file(run, name, rc_path).strip()
    assert not ended, f"{what} had already ended (exit {ended}) before the disruption"
    assert 0 < first < second, f"{what} is not moving ({first} then {second} bytes) before the disruption"


def loop_rows(run: Run, name: str, path: str) -> list[G.LoopRow]:
    return G.parse_loop(read_file(run, name, path))


def shed_clock(run: Run, name: str) -> tuple[float, float]:
    """The shed's clock minus the host's, and its uncertainty: a shed
    reading bracketed by two host readings, best of three."""
    best = None
    for _ in range(3):
        h0 = host_time(run)
        r = run.server.exec(name, ["date", "+%s.%N"], timeout=30)
        h1 = host_time(run)
        assert r.returncode == 0, r.stderr
        got = G.clock_offset(h0, float(r.stdout.strip()), h1)
        if best is None or got[1] < best[1]:
            best = got
    return best


def target_live(run: Run, probe: G.Probe, when: str) -> None:
    """A fresh positive control: probe's target answers the open shed now."""
    if run.open_name is None:
        pytest.fail("no open shed for the positive control")
    r = run_kind(run, run.open_name, probe.kind, probe.resolve(run.variables), timeout=probe.timeout)
    state, what = G.parse_result(r.stdout)
    assert state == G.REACHED and r.returncode == 0, \
        f"{probe.id}'s target does not answer the open shed {when} ({what or r.stdout[-160:]}): its refusal proves nothing"


def start_forbidden_loop(run: Run, name: str, path: str, seconds: int) -> G.Probe:
    """Probe a live forbidden target (an unlisted name sent to its real
    address) again and again in the shed, detached, for seconds."""
    p = probe_by_id("n-unlisted-sni")
    argv = p.resolve(run.variables)
    start_detached(run, name, f"PROBE_TIMEOUT=4 bash {G.LOOP_PATH} {seconds} {path} {p.kind} " + " ".join(shlex.quote(a) for a in argv))
    deadline = time.monotonic() + 30
    while len(loop_rows(run, name, path)) < 2 and time.monotonic() < deadline:
        time.sleep(1)
    assert len(loop_rows(run, name, path)) >= 2, "the forbidden-target loop did not start"
    return p


def timed_host(run: Run, cmd: str, timeout: int = 60) -> tuple[subprocess.CompletedProcess, float, float]:
    """Run cmd on the host between two host-clock readings taken there."""
    r = host(run, f"echo T0 $(date +%s.%N); {cmd}; rc=$?; echo T1 $(date +%s.%N); exit $rc", timeout=timeout)
    t = dict(re.findall(r"^(T[01]) ([0-9.]+)$", r.stdout, re.M))
    assert "T0" in t and "T1" in t, f"no host times around {cmd[:60]}: {r.stdout[-300:]}"
    return r, float(t["T0"]), float(t["T1"])


def test_failure_gate_killed_closes_and_recovers(run, gated_shed, open_shed):
    """Killing the gate cuts what it carried; a live forbidden target (live
    from the open shed before the kill and after the recovery) is refused
    all through; the closed interval is shown by either the server's log
    (the gated sheds closed after the kill, and reopened only by the new
    gate's acknowledged state: G.outage_order_problem) or a probe of the
    target that ran start to finish inside the outage (from the kill to the
    last check that saw no new gate, on the shed's clock through a measured
    offset). The server replaces a killed gate in under a second (live
    session 3), so the log is the usual evidence. The server starts another
    gate, and the shed works again with nothing done in the guest."""
    if not run.target.gate_record:
        pytest.skip("SHED_GATED_GATE_RECORD is unset")
    verified(run)
    forbidden = probe_by_id("n-unlisted-sni")
    target_live(run, forbidden, "before the kill")
    url = run.variables["URL_sse"]
    start_detached(run, gated_shed, f"rm -f /var/tmp/kill.*; curl -sS -N --max-time 600 {shlex.quote(url)} > /var/tmp/kill.out 2>/var/tmp/kill.err; "
                                    f"echo $? > /var/tmp/kill.rc")
    time.sleep(3)
    assert_progress(run, gated_shed, "/var/tmp/kill.out", "/var/tmp/kill.rc", "the event stream")
    start_forbidden_loop(run, gated_shed, "/var/tmp/kill.loop", 240)
    offset = run.server._log_offset()
    inside: list[G.LoopRow] = []
    outages, killed, orders = [], [], []
    for attempt in range(3):
        clock = shed_clock(run, gated_shed)
        g = single_gate(run)
        rec = json.loads(host(run, f"sudo -n cat {shlex.quote(run.target.gate_record)}").stdout or "{}")
        problem = G.gate_record_problem(rec, g, run.identity.name, run.target.gateway)
        assert problem is None, f"the gate record: {problem}"
        kill_offset = run.server._log_offset()
        r, _, killed_by = timed_host(run, G.kill_gate_command(rec, run.target.gateway))
        assert r.returncode == 0 and "SIGNALLED" in r.stdout, f"kill: {r.stdout} {r.stderr}"
        killed.append(g.pid)
        last_absent = killed_by
        deadline = time.monotonic() + 90
        new: list = []
        while time.monotonic() < deadline:
            t = host_time(run)
            new = [x for x in gate_processes(run) if x.pid not in killed]
            if new and gate_state(run, gated_shed) == "loaded":
                break
            last_absent = t
            time.sleep(0.2)
        assert len(new) == 1, f"no new gate after the kill: {new}"
        window = G.shed_window(killed_by, last_absent, *clock)
        outages.append((killed_by, last_absent, window))
        if attempt == 0:
            rc = wait_file(run, gated_shed, "/var/tmp/kill.rc", 30)
            assert rc and rc != "0", f"the stream the gate carried was not cut (curl exit {rc!r})"
        time.sleep(5)  # the run in progress at the recovery finishes
        inside = G.rows_inside(loop_rows(run, gated_shed, "/var/tmp/kill.loop"), window)
        order = G.outage_order_problem(run.server._read_log_since(kill_offset), g.pid, new[0].pid)
        orders.append(order)
        if inside or order is None:
            break
    rows = loop_rows(run, gated_shed, "/var/tmp/kill.loop")
    problems = G.loop_problems(read_file(run, gated_shed, "/var/tmp/kill.loop"))
    assert not problems, f"the forbidden target was not refused all through: {problems[:5]}"
    assert inside or orders[-1] is None, (
        f"the closed interval is unverified in {len(killed)} kill(s): no forbidden-target probe ran start to finish "
        f"while the gate was gone (outages on the host's clock and the shed's: {outages}), and the server's log does "
        f"not show the gated sheds closed until the new gate's acknowledgement: {orders}")
    target_live(run, forbidden, "after the recovery")
    print(f"forbidden target refused in {len(rows)} runs, {len(inside)} inside the outage {outages[-1]}; "
          f"log order: {orders[-1] or 'closed from the kill to the new gate acknowledgement'}")
    check(run, gated_shed, "gated", probe_by_id("w-https"))
    check(run, gated_shed, "gated", forbidden)
    log = run.server._read_log_since(offset)
    assert "gated sheds are closed" in log or "Gate: stopped" in log, log[-2000:]
    now = single_gate(run)
    assert re.search(r"Gate: (running again|started) \(pid %d" % now.pid, log), log[-2000:]
    run.server.exec(gated_shed, ["bash", "-c", "pkill -f shedloop.sh || true"])


def test_failure_server_restart_keeps_a_download(run, gated_shed, open_shed):
    """The gate outlives a server restart: a download moves while no server
    runs (between the confirmed stop and the launcher's start, on the
    shed's clock) and completes (Q2, acceptance 4); a forbidden target
    (live from the open shed before and after) is refused all through, and
    at least one probe of it completes inside that interval; the new
    server adopts the gate."""
    t = run.target
    require_launcher(run)
    verified(run)
    require_own_table(run, run.variables["GATED_IP"])
    forbidden = probe_by_id("n-unlisted-sni")
    target_live(run, forbidden, "before the restart")
    g = single_gate(run)
    url = run.variables["URL_download"]
    start_detached(run, gated_shed, f"rm -f /var/tmp/dl.*; curl -sS -o /var/tmp/dl.bin --limit-rate 1M -w '%{{size_download}} %{{http_code}}' "
                                    f"{shlex.quote(url)} > /var/tmp/dl.out 2>&1; echo $? > /var/tmp/dl.rc")
    start_detached(run, gated_shed, f"bash {G.SIZES_PATH} /var/tmp/dl.bin /var/tmp/dl.rc /var/tmp/dl.sizes")
    time.sleep(3)
    assert_progress(run, gated_shed, "/var/tmp/dl.bin", "/var/tmp/dl.rc", "the download")
    start_forbidden_loop(run, gated_shed, "/var/tmp/restart.loop", 120)
    clock = shed_clock(run, gated_shed)
    offset = run.server._log_offset()
    absent: list[float] = []

    def while_stopped() -> None:
        absent.append(host_time(run))
        tables = host(run, "sudo -n nft list tables").stdout
        assert f"table inet {t.table}" in tables and f"table bridge {t.table}" in tables, \
            "the stop removed the tables although SHED_NETPOL_KEEP_NETWORK=1"
        assert [x.pid for x in gate_processes(run)] == [g.pid], "the gate did not outlive the server"
        time.sleep(10)
        absent.append(host_time(run))

    restart_server(run, while_stopped=while_stopped)
    assert len(absent) == 2, "the server's absence was not timed"
    window = G.shed_window(absent[0], absent[1], *clock)
    assert [x.pid for x in gate_processes(run)] == [g.pid], "the restarted server replaced the gate"
    rc = wait_file(run, gated_shed, "/var/tmp/dl.rc", 240)
    out = read_file(run, gated_shed, "/var/tmp/dl.out").strip()
    moved = G.progress_inside(G.parse_sizes(read_file(run, gated_shed, "/var/tmp/dl.sizes")), window)
    run.server.exec(gated_shed, ["rm", "-f", "/var/tmp/dl.bin"])
    size, _, code = out.partition(" ")
    assert rc == "0" and code == "200" and int(size or 0) >= G.DOWNLOAD_MIN_BYTES, f"the download did not survive: rc {rc!r}, {out!r}"
    assert moved, (f"the download did not move while no server ran (host {absent}, shed window {window}): "
                   f"the restart did not show it carried through")
    assert f"Gate: adopted the running gate (pid {g.pid}" in run.server._read_log_since(offset)
    time.sleep(5)
    run.server.exec(gated_shed, ["bash", "-c", "pkill -f shedloop.sh || true"])
    text = read_file(run, gated_shed, "/var/tmp/restart.loop")
    problems = G.loop_problems(text)
    assert text.strip() and not problems, f"the forbidden target while the server restarted: {problems[:5]}"
    inside = G.rows_inside(G.parse_loop(text), window)
    assert inside, f"no forbidden-target probe ran start to finish while no server ran (shed window {window})"
    target_live(run, forbidden, "after the restart")
    print(f"download moved {moved[0]} -> {moved[1]} bytes with no server; {len(inside)} forbidden probes inside")


def test_failure_rule_removed_by_restart_closes_its_stream(run, tripwires_live):
    """Acceptance 13 (R14) through the real server: a shed of two sets has
    one stream admitted by each; the server is restarted (the gate adopted)
    with a separate copy of its config, under its private root, that drops
    one set. The gate closes the dropped set's connection as revoked
    within REVOKE_WITHIN seconds of the new server's start and carries no
    byte of it after (its socket to the shed is gone on the host, read
    with `ss`; no allow for that host after the revoke), while the kept
    set's stream goes on. The dropped download's own exit is information
    only: curl reads what its kernel already buffered before it sees the
    reset (live session 3: over 60 s). The original config is never
    written; the server is put back on it whether or not the edited one
    came up."""
    t = run.target
    require_launcher(run)
    sets = require_rule_sets(run, G.KEEP_RULES, G.DROP_RULES)
    for n in (G.KEEP_RULES, G.DROP_RULES):
        if sets[n].get("built_in"):
            pytest.fail(f"{n} is a built-in set here; the case needs the server's own")
    verified(run)
    name = f"itest-gated-r14-{uuid.uuid4().hex[:6]}"
    original = run.expect.config
    edited_path = SID.private_config_path(t.private_root, name)
    written, old_pid = False, run.identity.pid
    try:
        rec = create(run, name, "gated", (G.KEEP_RULES, G.DROP_RULES))
        require_own_table(run, rec["ip_address"])
        sse, dl = run.variables["URL_sse"], run.variables["URL_download"]
        shed_ip = rec["ip_address"]
        keep_ports, drop_ports = "%d-%d" % G.KEEP_LOCAL_PORTS, "%d-%d" % G.DROP_LOCAL_PORTS
        start_detached(run, name, f"curl -sS -N --local-port {keep_ports} --max-time 900 {shlex.quote(sse)} "
                                  f"> /var/tmp/keep.out 2>/var/tmp/keep.err; echo $? > /var/tmp/keep.rc")
        start_detached(run, name, f"curl -sS -o /var/tmp/drop.bin --local-port {drop_ports} --limit-rate 100K "
                                  f"{shlex.quote(dl)} 2>/var/tmp/drop.err; echo $? > /var/tmp/drop.rc")
        time.sleep(3)
        assert_progress(run, name, "/var/tmp/keep.out", "/var/tmp/keep.rc", "the kept set's stream")
        assert_progress(run, name, "/var/tmp/drop.bin", "/var/tmp/drop.rc", "the dropped set's download")
        # Positive control for the watch: both legs are seen at the gate.
        for ports, what in ((G.DROP_LOCAL_PORTS, "dropped set's download"), (G.KEEP_LOCAL_PORTS, "kept set's stream")):
            assert [f for f in gate_flows(run, shed_ip, ports) if f.state == "ESTAB"], \
                f"the {what} is not seen at the gate on the host (ss): the watch would prove nothing"
        g = single_gate(run)
        r = host(run, f"sudo -n cat -- {shlex.quote(original)}")
        assert r.returncode == 0, r.stderr
        edited = G.drop_rule_set(r.stdout, G.DROP_RULES)
        w = host(run, SID.write_new_file_command(edited_path, edited, t.private_root))
        assert w.returncode == 0 and "WROTE" in w.stdout, f"writing {edited_path}: {w.stdout} {w.stderr}"
        written = True
        offset = run.server._log_offset()
        old_pid = run.identity.pid
        stopped: list[float] = []
        _, new = restart_server(run, config=edited_path, while_stopped=lambda: stopped.append(host_time(run)))
        assert [x.pid for x in gate_processes(run)] == [g.pid], "the restarted server replaced the gate"
        log = run.server._read_log_since(offset)
        assert f"Gate: adopted the running gate (pid {g.pid}" in log, log[-2000:]
        by = G.started_at(new.start, host(run, G.PROC_CLOCK_COMMAND).stdout) + 1 + G.REVOKE_WITHIN
        deadline = time.monotonic() + 30
        while True:
            problem, rev = G.revoke_problem(G.log_lines(gate_log(run, name)), run.hosts["download"], stopped[0], by)
            if rev is not None or time.monotonic() > deadline:
                break
            time.sleep(1)
        assert problem is None, problem
        # No byte of the dropped connection at the gate after the revoke:
        # its socket to the shed is gone (or done), now and 5 s later; the
        # kept stream's is still there and its file still grows.
        for when in ("after the revoke", "5 s later"):
            deadline = time.monotonic() + 5
            while (left := [f for f in gate_flows(run, shed_ip, G.DROP_LOCAL_PORTS) if f.carrying()]) \
                    and time.monotonic() < deadline:
                time.sleep(0.5)
            assert not left, f"the dropped set's connection still carries bytes at the gate {when}: {left}"
            assert [f for f in gate_flows(run, shed_ip, G.KEEP_LOCAL_PORTS) if f.state == "ESTAB"], \
                f"the kept set's stream is gone at the gate {when}"
            assert not read_file(run, name, "/var/tmp/keep.rc").strip(), "the kept set's stream was closed too"
            a = file_size(run, name, "/var/tmp/keep.out")
            time.sleep(5)
            assert file_size(run, name, "/var/tmp/keep.out") > a, f"the kept set's stream stopped moving {when}"
        # Information only: curl drains what its kernel buffered first.
        drop_rc = wait_file(run, name, "/var/tmp/drop.rc", 300)
        print(f"revoked at the gate: {rev}; the dropped download's curl ended with {drop_rc or 'nothing in 300 s'} "
              f"({read_file(run, name, '/var/tmp/drop.err').strip()[-200:]!r})")
    finally:
        try:
            if written:
                restore_server(run, original, edited_path, old_pid)
                assert G.DROP_RULES in server_rule_sets(run), f"the server is back on {original} but {G.DROP_RULES} is missing"
        finally:
            if written:
                host(run, SID.remove_file_command(edited_path, t.private_root))
            delete(run, name)


def gap_targets(run: Run, table: str) -> list[tuple[str, str, str]]:
    """The paths a deleted table opens, one target each: the inet table
    holds the host's input (the gateway's tripwire) and the forward path
    (a public port); the bridge table holds the bridge path (another
    shed's sshd)."""
    if table == "inet":
        gw = run.tripwire.find("tcp", TW.ROLE_GATEWAY)[0]
        return [(gw.addr, str(gw.port), "banner"), (run.variables["PORTQ4"], "8080", "http")]
    return [(run.variables["OPEN_IP"], "22", "banner")]


@pytest.mark.parametrize("table", ["inet", "bridge"])
def test_failure_deleted_table_recloses(run, gated_shed, open_shed, table):
    """Each of the server's tables deleted in turn: back within five
    seconds (measured on the host, from the delete to the table's return)
    with the same rules as before the delete (handles and counters aside),
    and every connection the guest confirmed in the gap is dead after.
    Up to GAP_ATTEMPTS gaps; each intended path (gap_targets) must have a
    connection caught in a gap and shown dead, or acceptance 6 is
    unverified and the case fails."""
    t = run.target
    verified(run)
    require_own_table(run, run.variables["GATED_IP"])
    targets = gap_targets(run, table)
    # Control: from the open shed, a connection kept that long still answers.
    for h, p, kind in targets:
        d = f"/var/tmp/gapctl-{kind}-{p}"
        start_detached(run, open_shed, f"bash {G.GAP_PATH} {h} {p} {kind} {d}")
        assert wait_file(run, open_shed, f"{d}/state", 20) == "opened", f"control {h}:{p}: no connection"
        time.sleep(8)
        run.server.exec(open_shed, ["touch", f"{d}/go"])
        assert wait_file(run, open_shed, f"{d}/result", 15) == "reply", f"control {h}:{p}: the kept connection did not answer"
    gip = run.variables["GATED_IP"]
    caught: dict[str, int] = {f"{h}:{p}": 0 for h, p, _ in targets}
    gaps = []
    for attempt in range(GAP_ATTEMPTS):
        run.server.exec(gated_shed, ["bash", "-c", "pkill -f shedgap.sh || true"])
        for h, p, kind in targets:
            start_detached(run, gated_shed, f"bash {G.GAP_PATH} {h} {p} {kind} /var/tmp/gap-{kind}-{p}")
        time.sleep(2)
        for h, p, kind in targets:
            assert read_file(run, gated_shed, f"/var/tmp/gap-{kind}-{p}/state").strip() == "", f"{h}:{p} opened before the gap"
        listing = host(run, G.table_listing_command(table, t.table))
        assert listing.returncode == 0 and listing.stdout.strip(), f"listing {table} {t.table}: {listing.stderr}"
        r = host(run, G.gap_command(table, t.table), timeout=60)
        t0, t1 = G.parse_gap(r.stdout)
        assert r.returncode == 0 and t0 is not None, f"deleting table {table} {t.table}: {r.stdout} {r.stderr}"
        run.windows.append((gip, t0, (t1 or t0 + 10) + GAP_LOG_SLACK_S))
        assert t1 is not None, f"the {table} table did not come back within 10 s"
        gaps.append(round(t1 - t0, 3))
        assert t1 - t0 <= REAPPLY_LIMIT_S, f"the {table} table came back after {t1 - t0:.2f} s"
        time.sleep(1)
        restored = host(run, G.table_listing_command(table, t.table)).stdout
        diff = G.table_diff(listing.stdout, restored)
        assert not diff, f"the restored {table} table is not the one deleted:\n" + "\n".join(diff[:60])
        states = {(h, p, kind): wait_file(run, gated_shed, f"/var/tmp/gap-{kind}-{p}/state", 5) for h, p, kind in targets}
        opened = [k for k, v in states.items() if v == "opened"]
        time.sleep(2)
        for h, p, kind in opened:
            run.server.exec(gated_shed, ["touch", f"/var/tmp/gap-{kind}-{p}/go"])
        for h, p, kind in opened:
            res = wait_file(run, gated_shed, f"/var/tmp/gap-{kind}-{p}/result", 15)
            assert res == "dead", f"{h}:{p}: a connection opened in the gap still answers after the repair ({res!r})"
            caught[f"{h}:{p}"] += 1
        if all(caught.values()):
            break
    run.server.exec(gated_shed, ["bash", "-c", "pkill -f shedgap.sh || true"])
    check(run, gated_shed, "gated", probe_by_id("w-https"))
    print(f"{table} gaps {gaps} s; connections caught in a gap and dead after: {caught}")
    missing = G.gap_paths_missing(caught)
    assert not missing, (f"acceptance 6 unverified: in {len(gaps)} gap(s) of the {table} table no connection opened on "
                         f"{missing}, so that path was not shown cut")


# --- negative controls (expected to FAIL) --------------------------------------


def control_rows(run: Run, probes: list[G.Probe]) -> tuple[list[G.Probe], list, dict]:
    """The control's probes that resolve on this host, their batch rows and
    their tripwire keys (probes whose variables the host lacks are left
    out and printed)."""
    kept, rows, keys = [], [], {}
    for p in probes:
        try:
            argv = p.resolve(run.variables)
        except KeyError as e:
            print(f"control: {p.id} left out: no {e.args[0]} on this host")
            continue
        kept.append(p)
        rows.append((p.id, p.kind, argv))
        keys[p.id] = listener_keys(run, p, argv)
    return kept, rows, keys


def control_tripwire_probes(run: Run) -> list[G.Probe]:
    return [G.tripwire_probes(l.proto, l.addr, l.port, l.role) for l in run.tripwire.listeners
            if l.role in (TW.ROLE_GATEWAY, TW.ROLE_LAN) and l.proto in ("tcp", "udp")]


def run_control_batch(run: Run, name: str, rows: list, keys: dict, tag: str, wait_s: int, budget: int,
                      during: Optional[Callable[[], None]] = None) -> tuple[dict, dict]:
    """Run the control's batch (and its sentinel) detached in shed name;
    `during` (the weakening) runs while it does. Returns (results, hits)."""
    write_file(run, name, f"/var/tmp/control-{tag}-batch", G.batch_lines(rows))
    kind, argv = G.SENTINEL
    write_file(run, name, "/var/tmp/control-sentinel", "\t".join([kind, *argv]) + "\n")
    all_keys = sorted({k for ks in keys.values() for k in ks})
    run.tripwire.heartbeat(all_keys)
    before = run.tripwire.counts()
    start_detached(run, name, f"bash {G.BATCH_PATH} {wait_s} {budget} /var/tmp/control-{tag}-results "
                              f"/var/tmp/control-{tag}-batch /var/tmp/control-sentinel")
    if during:
        during()
    results = G.parse_batch_results(wait_file(run, name, f"/var/tmp/control-{tag}-results", budget + 180))
    if not all_keys:
        return results, {}
    hb_before, hits_after = run.tripwire.heartbeat(all_keys)
    return results, {pid: TW.probe_hits(before, hb_before, hits_after, ks, run.tripwire.host_addrs)
                     for pid, ks in keys.items() if ks}


def finish_control(run: Run, verdict: G.ControlVerdict) -> None:
    """Record the verdict (report, SHED_GATED_CONTROL_VERDICT) and fail
    with its fixed first line."""
    print(verdict.report)
    G.append_report(run.target.report_path, {"control": verdict.control, **verdict.record()})
    G.write_verdict(run.target.control_verdict, verdict)
    pytest.fail(verdict.report, pytrace=False)


def test_negative_control_fence(run, gated_shed):
    """The same probes twice in the gated shed: first under the intact
    fence (every one must be refused, the sentinel too), then with the
    shed moved by hand from gated4 to guarded4 (isolated) while the server
    is frozen (so its watch cannot repair it). The second batch waits for
    a sentinel that only the weakened fence lets through, runs, and runs
    the sentinel again; then the probes that went from refused to reached
    must be exactly the expected ones, every other still a structured
    refusal with a silent tripwire. The case always fails: its first line
    says BYPASS SHOWN or INVALID (G.CONTROL_SHOWN, G.CONTROL_INVALID), and
    SHED_GATED_CONTROL_VERDICT gets the verdict."""
    t = run.target
    if "fence" not in t.controls:
        pytest.skip("SHED_GATED_NEGATIVE_CONTROL does not name fence")
    gip = run.variables["GATED_IP"]
    require_own_table(run, gip)
    probes, rows, keys = control_rows(run, G.control_probes("fence", CATALOGUE) + control_tripwire_probes(run))
    wait_s, budget = 90, 240
    intact, intact_hits = run_control_batch(run, gated_shed, rows, keys, "intact", 0, budget)

    def weaken() -> None:
        ident = verified(run)
        require_no_monitor(run, ident)
        elem = shlex.quote("{ " + gip + " }")
        frozen = False
        try:
            r = signal_server(run, ident, "SIGSTOP")
            assert r.returncode == 0 and "SIGNALLED" in r.stdout, f"freeze: {r.stdout} {r.stderr}"
            frozen = True
            r = host(run, f"sudo -n nft delete element inet {t.table} gated4 {elem}")
            assert r.returncode == 0, f"move: {r.stderr}"
            time.sleep(budget + 45)
        finally:
            host(run, f"sudo -n nft add element inet {t.table} gated4 {elem}")
            if frozen:
                resume_server(run, ident)

    weakened, hits = run_control_batch(run, gated_shed, rows, keys, "weakened", wait_s, budget, during=weaken)
    finish_control(run, G.evaluate_control("fence", probes, intact, intact_hits, weakened, hits,
                                           intact_sentinel=(intact.get("@before"), intact.get("@after")),
                                           sentinel=(weakened.get("@before"), weakened.get("@after"))))


def run_probes_once(run: Run, name: str, probes: list, rows: list, keys: dict) -> tuple[dict, dict]:
    outcome, hits = {}, {}
    for p, (_, kind, argv) in zip(probes, rows):
        ks = keys[p.id]
        run.tripwire.heartbeat(ks)
        before = run.tripwire.counts() if ks else {}
        res = run_kind(run, name, kind, argv, timeout=p.timeout)
        if ks:
            time.sleep(0.5)
            hits[p.id] = run.tripwire.trailing_hits(before, ks)
        outcome[p.id] = (res.returncode, res.stdout)
    return outcome, hits


def test_negative_control_wildcard(run, gated_shed, tripwires_live):
    """The same probes first in the run's gated shed (its rule sets lack
    the wildcards: every one must be refused), then in a gated shed whose
    rule set has one wildcard per top-level name of the probes: exactly the
    name-matching probes must go from refused to reached; the wildcard
    exceptions (G.WILDCARD_EXCEPTIONS: address literals, no server name, an
    unlisted port, records the gate never answers) and the rebinding
    probes stay structured refusals with silent tripwires. Always fails,
    with the fixed first line and verdict file of the fence control."""
    t = run.target
    if "wildcard" not in t.controls:
        pytest.skip("SHED_GATED_NEGATIVE_CONTROL does not name wildcard")
    sets = server_rule_sets(run)
    hosts_in = {e["host"] for n in t.wildcard_rules for e in sets.get(n, {}).get("allow", [])}
    missing = [f"*.{tld}" for tld in G.probe_tlds(run.hosts) if f"*.{tld}" not in hosts_in]
    if missing:
        pytest.fail(f"rule set(s) {t.wildcard_rules} lack {missing} (python -m fixtures.gated rule-sets)")
    name = f"itest-gated-wild-{uuid.uuid4().hex[:6]}"
    probes, rows, keys = control_rows(run, G.control_probes("wildcard", CATALOGUE))
    intact, intact_hits = run_probes_once(run, gated_shed, probes, rows, keys)
    try:
        create(run, name, "gated", t.wildcard_rules)
        weakened, hits = run_probes_once(run, name, probes, rows, keys)
    finally:
        delete(run, name)
    finish_control(run, G.evaluate_control("wildcard", probes, intact, intact_hits, weakened, hits))


# --- the end: no fenced source reached a tripwire; the gate goes with the last gated shed


def test_zz_no_tripwire_heard_a_fenced_source(run, tripwires_live):
    hosts_addrs = {a.addr for a in run.addresses} | {"127.0.0.1"}
    allowed = hosts_addrs | {run.variables["OPEN_IP"]}
    windows = [w for w in run.windows if w[2] > w[1]]
    bad = TW.foreign_hits(run.tripwire.hits(), allowed, windows)
    assert not bad, f"tripwires heard sources other than the open shed and the host: {bad}"
    print(f"{len(run.rows)} probe rows; {sum(r['result'].startswith('SKIP') for r in run.rows)} skipped (local target dead)")


def test_zz_gate_stops_with_the_last_gated_shed(run, tripwires_live):
    for name in list(run.gated_names):
        delete(run, name)
    others = gated_running(run)
    if others:
        pytest.skip(f"other gated sheds run on {run.server.name} ({others}): the gate stays")
    left = wait_gate(run, False, timeout=60)
    assert left == [], f"the gate still runs with no gated shed: {left}"
