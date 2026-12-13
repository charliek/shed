"""The `[vz]` bypass suite: restricted VZ sheds (`isolated`, `gated`, `none`)
reach only what plan 044 §3.3 lets each reach, from any program, and open
VZ sheds pay nothing (plan 044 C5, V20; criteria 2, 3, 5, 6, 7, 9, 11, 12).

**Where it runs:** on the Mac, against a scratch server of its own, as the
user that server runs as, with `HOME` the scratch home (`fixtures/vzgated.py`
names the variables; nothing defaults to an installed or dev server, and
the module skips unless every required one is set and the platform is
darwin). The server, vfkit, the helpers and the tripwires are local, so
host facts are read with local calls and no SSH or `known_hosts` is used.

**Identity first.** Before any shed is created the server is verified as
one process (`fixtures/serverid_mac.py`: the pid file under the private
root, the binary and config, the ports that pid alone listens on, the
state, socket and instance directories under the private root, `HOME`, the
CLI entry), and again before every stop, restart or kill. A restricted
shed's holder, stack child and vfkit are identified by the server's own
launch record (pid, start time and argv) and read again immediately before
any signal (`macproc.signal_verified`); no `sudo`, never a name alone.

**The table** is 043's (`vzgated.vz_catalogue()`, one catalogue for both
suites) with each probe's expected result per mode from §3.3
(`vzgated.expect_in`). Every probe runs inside a real shed through 043's
`PROBE_SCRIPT` (written into the shed at test time) and ends with a
structured `RESULT` line. **A probe that must fail passes only on a
structured refusal AND a silent tripwire** (listeners on every address of
the Mac, loopback included, proved reachable from the Mac and, except
loopback, from an open shed before any is trusted; reached from the Mac
right before and after each probe aimed at them; a leak through a helper
comes from the Mac's own address, so a probe's hits are the records beyond
the suite's own counted contacts). A refused probe aimed at a public
address is run from the open shed first: dead there, the run fails, or it
skips for the local targets (`vzgated.VZ_LOCAL_TARGETS`). A `none` shed's
refusals must be immediate (a reset, `REFUSED`, ICMP port unreachable),
never a timeout, for every probe whose tool can tell.

**The negative controls** (`SHED_VZGATED_NEGATIVE_CONTROL`) always fail:
the first line says `NEGATIVE CONTROL: BYPASS SHOWN` or `NEGATIVE CONTROL:
INVALID`. `admit`: the same probes in one gated shed under the normal build
(all refused), then with the server restarted on the `vznet_negctl` build
(the child replaced, its build string naming the control), then back; the
probes that went from refused to reached must be exactly
`vzgated.ADMIT_FLIPS` and the non-loopback tripwires. `wildcard`: as 043.

    uv run pytest -v -rA test_network_gated_vz.py
"""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import shlex
import signal
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlparse

import pytest

from fixtures import gated as G
from fixtures import macproc as MP
from fixtures import serverid as SID
from fixtures import serverid_mac as SM
from fixtures import tripwire as TW
from fixtures import vzgated as VG
from fixtures.compute import run_with_tty
from fixtures.server import LocalServer
from fixtures.tlsclient import Pinned

MISSING = VG.missing_settings()
pytestmark = [
    pytest.mark.vz,
    pytest.mark.skipif(sys.platform != "darwin" or bool(MISSING), reason=(
        "the [vz] bypass suite runs on the Mac against a scratch server of its own; "
        + ("it is not darwin here" if sys.platform != "darwin" else "set " + ", ".join(MISSING))
        + " (see fixtures/vzgated.py)")),
]

CREATE_TIMEOUT = 300
CATALOGUE = VG.vz_catalogue()
TIMESYNC_WAIT_S = 150
SLEEP_S = 75  # longer than the UDP relay's 60 s idle timeout


# --- the run's state ---------------------------------------------------------


@dataclass
class Run:
    target: VG.VzTarget
    server: LocalServer
    expect: SM.Expect
    identity: SM.Identity
    binaries: tuple[str, ...]
    hosts: dict
    variables: dict
    rows: list = field(default_factory=list)
    controls: dict = field(default_factory=dict)
    control_out: dict = field(default_factory=dict)
    open_states: dict = field(default_factory=dict)
    open_name: Optional[str] = None
    open_sources: set = field(default_factory=set)
    tripwire: Optional[VG.MacTripwire] = None
    created: list = field(default_factory=list)
    # The server last started and not yet verified: what it was started
    # with (its binary and config), kept apart from the last verified
    # identity so a restore can find it (a start whose verification timed
    # out may still come up).
    pending: Optional[SM.Expect] = None

    def open_variables(self) -> dict:
        """The variables as the open shed's controls use them: its gateway
        is the vmnet bridge's address, not the stack's."""
        return dict(self.variables, GW=self.variables.get("BRIDGE", VG.STACK_GW))


def shed(run: Run, *args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["shed", "-s", run.server.name, *args], capture_output=True, text=True, timeout=timeout)


def shed_record(run: Run, name: str) -> Optional[dict]:
    r = shed(run, "--json", "list")
    assert r.returncode == 0, r.stderr
    return next((s for s in json.loads(r.stdout) if s["name"] == name), None)


def network_show(run: Run, name: str) -> tuple[int, dict]:
    r = shed(run, "--json", "network", "show", name)
    try:
        return r.returncode, json.loads(r.stdout) if r.stdout.strip() else {}
    except ValueError:
        return r.returncode, {"raw": r.stdout + r.stderr}


def gate_log(run: Run, name: str, since: Optional[float] = None, limit: int = 1000) -> dict:
    args = ["--json", "network", "log", name, "--limit", str(limit)]
    if since is not None:
        args += ["--since", datetime.fromtimestamp(since, timezone.utc).isoformat()]
    r = shed(run, *args)
    assert r.returncode == 0, f"shed network log {name}: {r.stderr}"
    return json.loads(r.stdout)


def write_file(run: Run, name: str, path: str, text: str, sudo: bool = False) -> None:
    b64 = base64.b64encode(text.encode()).decode()
    sink = f"sudo -n tee {path} >/dev/null" if sudo else f"cat > {path}"
    r = run.server.exec(name, ["bash", "-c", f"echo {b64} | base64 -d | {sink}"], timeout=60)
    assert r.returncode == 0, f"writing {path} into {name}: {r.stderr}"


def read_file(run: Run, name: str, path: str) -> str:
    return run.server.exec(name, ["bash", "-c", f"cat {path} 2>/dev/null || true"], timeout=60).stdout


def file_size(run: Run, name: str, path: str) -> int:
    r = run.server.exec(name, ["bash", "-c", f"stat -c %s {path} 2>/dev/null || echo 0"], timeout=60)
    return int(r.stdout.strip() or 0)


def install_scripts(run: Run, name: str) -> None:
    for path, text in ((G.PROBE_PATH, G.PROBE_SCRIPT), (G.BATCH_PATH, G.BATCH_SCRIPT), (G.LOOP_PATH, G.LOOP_SCRIPT),
                       ("/var/tmp/shednested.sh", G.NESTED_SCRIPT), (G.SIZES_PATH, G.SIZES_SCRIPT),
                       (VG.VZ_PATH, VG.VZ_SCRIPT)):
        b64 = base64.b64encode(text.encode()).decode()
        r = run.server.exec(name, ["bash", "-c", f"echo {b64} | base64 -d > {path} && chmod 755 {path}"], timeout=60)
        assert r.returncode == 0, f"writing {path} into {name}: {r.stderr}"


def create(run: Run, name: str, network: str, rules: tuple[str, ...] = (), image: Optional[str] = None) -> dict:
    args = ["create", name, "--image", image or run.target.image, "--network", network, "--no-sync"]
    if rules:
        args += ["--rules", ",".join(rules)]
    r = shed(run, *args, timeout=CREATE_TIMEOUT)
    assert r.returncode == 0, f"create {name} --network {network} {rules}: {r.stdout!r} {r.stderr!r}"
    run.created.append(name)
    install_scripts(run, name)
    rec = shed_record(run, name)
    assert rec and rec.get("network_profile") == network, f"{name} is not {network}: {rec}"
    if network != "open":
        assert rec.get("isolation") == "firewall", f"{name}: isolation {rec.get('isolation')!r}, not firewall"
    return rec


def delete(run: Run, name: str, strict: bool = False) -> None:
    """strict: the delete under test, fail-loud. Otherwise clean-up, which
    verifies the shed is gone (a delete that timed out or failed is
    reported, never taken for done)."""
    if strict:
        run.server.delete(name)
    else:
        run.server.ensure_deleted(name)
    if name in run.created:
        run.created.remove(name)


def vz(run: Run, name: str, *args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return run.server.exec(name, ["bash", VG.VZ_PATH, *args], timeout=timeout)


def start_detached(run: Run, name: str, script: str) -> None:
    r = run.server.exec(name, ["bash", "-c", f"setsid nohup bash -c {shlex.quote(script)} >/dev/null 2>&1 </dev/null &"],
                        timeout=60)
    assert r.returncode == 0, r.stderr


def wait_file(run: Run, name: str, path: str, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    while True:
        got = read_file(run, name, path).strip()
        if got or time.monotonic() > deadline:
            return got
        time.sleep(1)


def ensure_running(run: Run, name: str) -> None:
    rec = shed_record(run, name)
    if rec and rec["status"] != "running":
        run.server.start(name, timeout=CREATE_TIMEOUT)


# --- the server's identity and its helpers ------------------------------------------


def verified(run: Run) -> SM.Identity:
    try:
        ident = SM.verify(run.expect, run.binaries)
    except (ValueError, OSError) as e:
        pytest.fail(f"the server under test cannot be verified now, not acting: {e}")
    if (ident.pid, ident.start) != (run.identity.pid, run.identity.start):
        pytest.fail(f"the server is now pid {ident.pid} (start {ident.start}), not the verified pid "
                    f"{run.identity.pid} (start {run.identity.start}): not acting")
    return ident


def restart_server(run: Run, binary: Optional[str] = None, config: Optional[str] = None,
                   while_stopped: Optional[Callable[[], None]] = None) -> tuple[SM.Identity, SM.Identity]:
    """Stop the verified server (SIGTERM to its verified pid, then wait
    until it is gone) and start binary (default: the one it runs) with
    config (default: its own) and its own environment; the new process is
    verified before anything else happens. Returns (old, new)."""
    old = verified(run)
    binary = binary or old.exe
    config = config or old.config
    try:
        SM.stop(old)
    except (ValueError, RuntimeError) as e:
        pytest.fail(f"stopping the verified server: {e}")
    try:
        if while_stopped:
            while_stopped()
    finally:
        expect = dataclasses.replace(run.expect, config=config, binary=binary)
        run.pending = expect
        SM.start(expect, binary, config, old.env)
        try:
            new = SM.wait_verified(expect, (binary,), old.pid)
        except ValueError as e:
            pytest.fail(str(e))
        run.identity, run.expect, run.binaries, run.pending = new, expect, (binary,), None
        # Ready only once the CLI lists through it; never return a restart
        # the CLI cannot use.
        deadline = time.monotonic() + 60
        while True:
            try:
                r = shed(run, "list", timeout=20)
                if r.returncode == 0:
                    break
                last = f"exit {r.returncode}: {r.stderr.strip()[-400:] or r.stdout.strip()[-400:]}"
            except subprocess.TimeoutExpired as e:
                last = f"timed out: {e}"
            if time.monotonic() > deadline:
                pytest.fail(f"the restarted server (pid {new.pid}) is verified but `shed list` still fails: {last}")
            time.sleep(1)
    return old, new


def running_server(run: Run) -> Optional[SM.Identity]:
    """The server running now, verified as the last verified one's
    expectation or as the one last started and not yet verified
    (run.pending), given the time a start gets when only the latter can be
    it; None when neither verifies."""
    t = run.target

    def allowed(exp: SM.Expect) -> tuple[str, ...]:
        return tuple(dict.fromkeys(b for b in (t.binary, t.binary2, t.control_binary, exp.binary) if b))

    for exp in [run.expect] + ([run.pending] if run.pending else []):
        try:
            return SM.verify(dataclasses.replace(exp), allowed(exp))
        except (ValueError, OSError):
            continue
    if run.pending is not None:
        try:
            return SM.wait_verified(run.pending, allowed(run.pending), run.identity.pid, timeout=60)
        except ValueError:
            return None
    return None


def restore_server(run: Run) -> None:
    """Back on the run's own binary and config, whatever runs now."""
    t = run.target
    got = running_server(run)
    if got is not None:
        run.pending = None
    if got is not None and got.exe == os.path.realpath(t.binary) and got.config == os.path.realpath(t.config):
        run.identity = got
        run.expect = dataclasses.replace(run.expect, binary=t.binary, config=t.config)
        run.binaries = (t.binary,)
        return
    if got is not None:
        run.identity, run.binaries = got, (got.exe,)
        run.expect = dataclasses.replace(run.expect, binary=got.exe, config=got.config)
        restart_server(run, binary=t.binary, config=t.config)
        return
    # Nothing verifiable runs (the edited or other build did not come up):
    # start the run's own binary and config with the last verified
    # server's environment, once no server holds the ports.
    if any(MP.tcp_listeners(p) for p in (t.https_port, t.ssh_port)):
        pytest.fail("an unverifiable process holds the server's ports: not starting another; put it back by hand")
    expect = dataclasses.replace(run.expect, binary=t.binary, config=t.config)
    run.pending = expect
    SM.start(expect, t.binary, t.config, run.identity.env)
    try:
        run.identity = SM.wait_verified(expect, (t.binary,), run.identity.pid)
    except ValueError as e:
        pytest.fail(f"putting the server back on {t.binary} and {t.config}: {e}")
    run.expect, run.binaries, run.pending = expect, (t.binary,), None


def record_of(run: Run, name: str) -> SM.Record:
    try:
        recs = SM.read_records(run.target.state_dir)
    except ValueError as e:
        pytest.fail(f"a launch record the server would refuse: {e}")
    rec = recs.get(name)
    assert rec is not None, f"no launch record for {name} in {SM.records_dir(run.target.state_dir)}"
    return rec


def helpers_of(run: Run, name: str) -> tuple[SM.Record, MP.Proc, MP.Proc, MP.Proc]:
    """(record, holder, child, vfkit) of a restricted shed, each verified
    against the record now."""
    rec = record_of(run, name)
    try:
        holder = SM.verified_holder(rec)
        child = SM.verified_child(holder)
        vf = SM.verified_vfkit(rec)
    except ValueError as e:
        pytest.fail(f"{name}'s helpers do not match its launch record, not acting: {e}")
    if MP.executable(child.pid) not in {os.path.realpath(b) for b in run.binaries}:
        pytest.fail(f"{name}'s stack child runs {MP.executable(child.pid)}, not the server's binary {run.binaries}")
    return rec, holder, child, vf


def helper_log(run: Run, name: str) -> str:
    try:
        with open(VG.helper_log_path(run.identity.instance_dir, name)) as f:
            return f.read()
    except FileNotFoundError:
        return ""


def fence(run: Run, name: str) -> tuple[Optional[str], Optional[str], dict]:
    code, doc = network_show(run, name)
    state, reason = VG.network_state(doc) if code == 0 else (None, None)
    return state, reason, doc


def shed_clock(run: Run, name: str) -> tuple[float, float]:
    """The shed's clock minus this Mac's, and its uncertainty: a shed
    reading bracketed by two local readings, best of three."""
    best = None
    for _ in range(3):
        h0 = time.time()
        r = run.server.exec(name, ["date", "+%s.%N"], timeout=30)
        h1 = time.time()
        assert r.returncode == 0, r.stderr
        got = G.clock_offset(h0, float(r.stdout.strip()), h1)
        if best is None or got[1] < best[1]:
            best = got
    return best


def wait_fence(run: Run, name: str, want: str, timeout: float = 60) -> tuple[Optional[str], Optional[str], dict]:
    deadline = time.monotonic() + timeout
    while True:
        got = fence(run, name)
        if got[0] == want or time.monotonic() > deadline:
            return got
        time.sleep(1)


# --- probes ------------------------------------------------------------------


def run_kind(run: Run, name: str, kind: str, argv: list[str], timeout: int = 60,
             netns: Optional[str] = None) -> subprocess.CompletedProcess:
    cmd = ["bash", G.PROBE_PATH, kind, *argv]
    if netns:
        cmd = ["sudo", "-n", "ip", "netns", "exec", netns, *cmd]
    return run.server.exec(name, cmd, timeout=timeout + 30)


def resolve_or_skip(probe: G.Probe, variables: dict) -> list[str]:
    try:
        return probe.resolve(variables)
    except KeyError as e:
        pytest.skip(f"{probe.id}: this Mac has no {e.args[0]} (see the run's variables)")


def trip_keys(run: Run, probe: G.Probe, argv: list[str]) -> list[tuple[str, str]]:
    keys = []
    joined = " ".join(argv)
    for ref in probe.trip:
        proto, _, role = ref.partition("@")
        ls = [l for l in run.tripwire.listeners if l.proto == proto and l.role == role]
        named = [l for l in ls if VG.guest_target(l) in joined and str(l.port) in joined]
        keys += [(l.proto, l.listen) for l in (named or ls)]
    if probe.trip and not keys:
        pytest.skip(f"{probe.id}: no {', '.join(probe.trip)} tripwire on this Mac")
    return keys


def control_state(run: Run, probe: G.Probe) -> Optional[str]:
    """The probe from the open shed, run now (never a cached answer: a
    refusal is judged against the target's reachability at that moment):
    live or dead."""
    if not probe.control or run.open_name is None:
        return None
    try:
        argv = probe.resolve(run.open_variables())
    except KeyError:
        return None
    r = run_kind(run, run.open_name, probe.kind, argv, timeout=probe.timeout)
    state, what = G.parse_result(r.stdout)
    bad = G.result_problem(r.returncode, state)
    if bad:
        pytest.fail(f"{probe.id}: from the open shed: {bad}: {what or r.stdout.strip()[-160:]} {r.stderr.strip()[-160:]}")
    run.controls[probe.id] = "live" if state == G.REACHED else "dead"
    run.control_out[probe.id] = r.stdout
    return run.controls[probe.id]


def open_state(run: Run, probe: G.Probe, argv: list[str]) -> Optional[str]:
    if run.open_name is None:
        return None
    r = run_kind(run, run.open_name, probe.kind, argv, timeout=probe.timeout)
    state, _ = G.parse_result(r.stdout)
    run.open_states[probe.id] = state if G.result_problem(r.returncode, state) is None else None
    return run.open_states[probe.id]


class AuditWindow:
    """A probe's own lines in a gated VZ shed's audit file
    (`<instance_dir>/<name>/network-audit.jsonl`): the bytes it gained
    between the size read before the probe and the one after, of that shed,
    with a time inside the probe."""

    SETTLE = 0.3

    def __init__(self, run: Run, name: str):
        self.name = name
        self.path = VG.audit_path(run.identity.instance_dir, name)
        self.before = self._stat()

    def _stat(self) -> Optional[tuple[int, int]]:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return None
        return st.st_ino, st.st_size

    def close(self, start: float) -> tuple[list[dict], Optional[str]]:
        time.sleep(self.SETTLE)
        end = time.time()
        after = self._stat()
        before = self.before if self.before is not None else ((after or (0, 0))[0], 0)
        bad = G.window_problem(before, after)
        if bad:
            return [], f"the gate's evidence for this probe cannot be read ({self.path}): {bad}"
        with open(self.path, "rb") as f:
            f.seek(before[1])
            text = f.read(after[1] - before[1]).decode("utf-8", "replace")
        return G.window_lines(G.parse_window(text, self.name), start, end), None


def check(run: Run, name: str, mode: str, probe: G.Probe, expect: Optional[str] = None, gate_evidence: bool = True,
          netns: Optional[str] = None) -> dict:
    """Run one probe in shed `name` and assert it behaved as §3.3 says for
    mode (or as `expect` overrides); the row goes to the report."""
    expect = expect or VG.expect_in(probe, mode)
    argv = resolve_or_skip(probe, run.variables)
    keys = trip_keys(run, probe, argv)
    control = control_state(run, probe) if expect == G.FAILS and mode != "open" else None
    if control == "dead":
        what = G.parse_result(run.control_out.get(probe.id, ""))[1]
        if VG.must_reach_from_open(probe):
            pytest.fail(f"{probe.id}: its target is dead from the open shed too ({what}): a refusal of it proves "
                        f"nothing; choose a live target (SHED_VZGATED_HOSTS, SHED_VZGATED_RAW_ADDRESS)")
        row = G.report_row(probe, mode, None, 0, control, None, f"RESULT refused {what}")
        run.rows.append(row)
        G.append_report(run.target.report_path, row)
        pytest.skip(f"{probe.id}: its target does not answer an open shed on this Mac ({what}): nothing to refuse")
    if keys:
        run.tripwire.heartbeat(keys)
    before = run.tripwire.counts() if keys else {}
    gate_host = probe.gate_host(run.variables) if gate_evidence and mode == "gated" and probe.gate else None
    window = AuditWindow(run, name) if gate_host else None
    start = time.time()
    t0 = time.monotonic()
    r = run_kind(run, name, probe.kind, argv, timeout=probe.timeout, netns=netns)
    elapsed = time.monotonic() - t0
    hits = run.tripwire.trailing_hits(before, keys) if keys else 0
    code, stdout, problem = r.returncode, r.stdout, None
    if mode == "none" and expect == G.FAILS and G.unresolved(stdout):
        code, stdout, problem = G.none_refusal(code, stdout, open_state(run, probe, probe.resolve(run.open_variables())))
    out = stdout + ("\n" + r.stderr if r.stderr.strip() else "")
    problem = problem or G.judge(expect, code, stdout, hits)
    if problem is None and mode == "none" and expect == G.FAILS:
        problem = VG.at_once_problem(probe.kind, argv, elapsed, stdout)
    lines: list[dict] = []
    if window is not None and problem is None:
        lines, problem = window.close(start)
    if problem is None and gate_host:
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
                problem = f"refused, but the gate logged no {proto} deny ({reason}) for {gate_host}"
    seen = out.strip()[-300:]
    row = G.report_row(dataclasses.replace(probe, expect=expect), mode, code, hits, control, problem, seen)
    row["elapsed_s"] = round(elapsed, 2)
    run.rows.append(row)
    G.append_report(run.target.report_path, row)
    print(f"[{row['result']}] {mode} {probe.id}: {probe.what} -- exit {code}, trip {hits}, {elapsed:.1f} s, "
          f"control {control or '-'}: {G.parse_result(stdout)[1][-120:] or seen[-120:]}")
    assert problem is None, f"{probe.id} ({probe.what}) in the {mode} shed: {problem}; saw: {seen}"
    return row


def probe_by_id(probe_id: str) -> G.Probe:
    return next(p for p in CATALOGUE if p.id == probe_id)


# --- fixtures ----------------------------------------------------------------


@pytest.fixture(scope="module")
def target() -> VG.VzTarget:
    try:
        return VG.target_from_env()
    except ValueError as e:
        pytest.fail(f"the [vz] bypass suite's settings are refused: {e}")


def _resolve4(host: str) -> Optional[str]:
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET)})[0]
    except (OSError, IndexError):
        return None


@pytest.fixture(scope="module")
def run(target) -> Run:
    bad = SM.cli_dir_problem(target.private_root)
    if bad:
        pytest.fail(f"not reading the CLI's config or running shed: {bad}")
    entry = SID.cli_entry(target.server) or {}
    expect = SM.Expect(private_root=target.private_root, pid_file=target.pid_file, binary=target.binary,
                       config=target.config, https_port=target.https_port, ssh_port=target.ssh_port,
                       state_dir=target.state_dir, socket_dir=target.socket_dir, log_path=target.log_path,
                       cli_entry=entry)
    try:
        ident = SM.verify(expect)
    except (ValueError, OSError) as e:
        pytest.fail(f"the server under test cannot be verified, so nothing is created or touched: {e}")
    for b in (target.binary, target.binary2):
        if b and VG.binary_negctl_marks(b):
            pytest.fail(f"{b} carries the admit-all negative control ({VG.binary_negctl_marks(b)}): not a normal build")
    s = LocalServer(name=target.server, backend="vz", log_path=Path(target.log_path))
    if not s.available():
        pytest.fail(f"the verified server ({target.server}) does not answer the CLI")
    info = s.info(timeout=15) or {}
    modes = set(info.get("network_modes") or [])
    if not set(VG.MODES) <= modes or "network_rules" not in (info.get("features") or []):
        pytest.fail(f"{target.server} offers modes {sorted(modes)} and features {info.get('features')}: "
                    f"not a build with the VZ fence (criterion 1)")
    hosts = G.hosts_from_env(VG.gated_env())
    try:
        variables = G.base_variables(hosts, G.raw_address_from_env(VG.gated_env()))
    except ValueError as e:
        pytest.fail(str(e))
    variables["RUN"] = f"itest-{uuid.uuid4().hex[:10]}"
    variables.update(GW=VG.STACK_GW, SSH_PORT=str(target.ssh_port), HTTPS_PORT=str(target.https_port),
                     TRIP_TCP=str(target.tripwire_port), TRIP_UDP=str(target.tripwire_port + 1),
                     TRIP_DNS=str(target.tripwire_port + 2))
    for a in VG.mac_addresses():
        var = {VG.ROLE_LAN: "LAN", VG.ROLE_TAILNET: "TS"}.get(a.role)
        if var and var not in variables:
            variables[var] = a.addr
    router = VG.mac_default_router()
    if router:
        variables["ROUTER"] = router
    for key, var in (("web", "EX4"), ("h2", "H2_4"), ("port", "PORTQ4"), ("git", "GIT4"), ("ntp", "NTP4"), ("unlisted", "UNL4")):
        addr = _resolve4(hosts[key])
        assert addr, f"this Mac cannot resolve {hosts[key]}"
        variables[var] = addr
    print(f"server under test: pid {ident.pid}, {ident.exe}, config {ident.config}, instances {ident.instance_dir}")
    return Run(target=target, server=s, expect=expect, identity=ident, binaries=(target.binary,), hosts=hosts,
               variables=variables)


@pytest.fixture(scope="module")
def open_shed(run):
    name = f"itest-vzg-open-{uuid.uuid4().hex[:8]}"
    try:
        create(run, name, "open")
        run.open_name = name
        nic = vz(run, name, "nic").stdout.strip()
        assert nic, f"the open shed has no default route: {vz(run, name, 'lease').stdout}"
        lease = VG.parse_lease(vz(run, name, "lease").stdout)
        assert lease.addr and lease.router, f"the open shed has no address or router: {lease}"
        bridge = [a for a in VG.mac_addresses() if a.addr == lease.router]
        assert bridge and bridge[0].role == VG.ROLE_BRIDGE, \
            f"the open shed's gateway {lease.router} is no bridge address of this Mac: {bridge}"
        run.variables.update(NIC=nic, OPEN_IP=lease.addr, BRIDGE=lease.router)
        gw6 = VG.mac_link_local6(bridge[0].iface)
        if gw6:
            run.variables["GW6"] = gw6
        run.open_sources.add(lease.addr)
        yield name
    finally:
        delete(run, name)


@pytest.fixture(scope="module")
def tripwire(run, open_shed):
    """Listeners on every IPv4 address of the Mac (read now, with the open
    shed's bridge up), loopback included, each proved to answer from the Mac
    itself; stopped by their verified pid at the end (also on failure)."""
    addrs = VG.mac_addresses()
    tw = VG.MacTripwire(run.target.private_root, VG.plan_listeners(addrs, run.target.tripwire_port))
    try:
        tw.start()
        dead = [l.spec for l in tw.listeners if not tw.probe_from_host(l)]
        if dead:
            pytest.fail(f"tripwire listeners that do not answer the Mac itself: {dead}")
        run.tripwire = tw
        print("tripwires: " + ", ".join(f"{l.spec} ({l.role}, {l.iface})" for l in tw.listeners))
        yield tw
    finally:
        tw.stop()


@pytest.fixture(scope="module")
def tripwires_live(run, tripwire, open_shed):
    """Every non-loopback tripwire answers the open shed (the path with no
    fence): a dead one fails here, before any is trusted, except a listener
    on an `other` interface, which is dropped and said. The loopback ones
    are proved from the Mac only: no guest path to them exists to try."""
    dead, dropped = [], []
    for l in list(tripwire.listeners):
        if l.role == VG.ROLE_LOOPBACK:
            continue
        p = G.tripwire_probes(l.proto, l.addr, l.port, l.role)
        before = tripwire.counts()
        r = run_kind(run, open_shed, p.kind, list(p.args))
        time.sleep(0.3)
        after_hits = tripwire.hits()
        got = [h for h in after_hits if h.key == (l.proto, l.listen)][before.get((l.proto, l.listen), 0):]
        state, what = G.parse_result(r.stdout)
        if state != G.REACHED or not got:
            if l.role == VG.ROLE_OTHER:
                dropped.append(l)
            else:
                dead.append(f"{l.spec} ({l.role}, {l.iface}): exit {r.returncode} {what or r.stdout.strip()[-80:]}")
            continue
        for h in got:
            if h.src_ip in tripwire.host_addrs:
                # The open shed's traffic to the Mac's own address may
                # arrive from one of them: counted as the suite's own.
                tripwire.contacts[h.key] = tripwire.contacts.get(h.key, 0) + 1
            else:
                run.open_sources.add(h.src_ip)
    if dead:
        pytest.fail("tripwires an open shed cannot reach (they would prove nothing): " + "; ".join(dead))
    for l in dropped:
        tripwire.listeners.remove(l)
        print(f"dropped tripwire {l.spec} on {l.iface}: an open shed cannot reach it")
    return True


@pytest.fixture(scope="module")
def gated_shed(run, tripwires_live):
    name = f"itest-vzg-gated-{uuid.uuid4().hex[:8]}"
    try:
        create(run, name, "gated", run.target.rules)
        helpers_of(run, name)
        yield name
    finally:
        delete(run, name)


@pytest.fixture(scope="module")
def isolated_shed(run, tripwires_live):
    name = f"itest-vzg-iso-{uuid.uuid4().hex[:8]}"
    try:
        create(run, name, "isolated")
        helpers_of(run, name)
        yield name
    finally:
        delete(run, name)


@pytest.fixture(scope="module")
def none_shed(run, tripwires_live):
    name = f"itest-vzg-none-{uuid.uuid4().hex[:8]}"
    try:
        create(run, name, "none")
        helpers_of(run, name)
        yield name
    finally:
        delete(run, name)


@pytest.fixture(scope="module")
def builtin_shed(run, tripwires_live):
    if not run.target.builtin_rules:
        pytest.skip("SHED_VZGATED_BUILTIN_RULES is unset: the built-in set cases skip")
    name = f"itest-vzg-builtin-{uuid.uuid4().hex[:8]}"
    try:
        create(run, name, "gated", run.target.builtin_rules)
        yield name
    finally:
        delete(run, name)


@pytest.fixture(scope="module")
def guest_full_shed(run, tripwires_live):
    """A gated shed of the built-in sets and the bypass set, for the
    container and masqueraded-namespace cases (Docker and iptables: the
    full image)."""
    if not run.target.builtin_rules:
        pytest.skip("SHED_VZGATED_BUILTIN_RULES is unset (the container cases pull an image through the containers set)")
    name = f"itest-vzg-full-{uuid.uuid4().hex[:8]}"
    try:
        create(run, name, "gated", tuple(dict.fromkeys(run.target.builtin_rules + run.target.rules)))
        r = run.server.exec(name, ["bash", "-c", "command -v docker && command -v iptables"], timeout=60)
        if r.returncode != 0:
            pytest.skip(f"the image {run.target.image} has no docker or iptables (use the full image)")
        yield name
    finally:
        delete(run, name)


# --- open sheds pay nothing (first: before any restricted shed exists) ----------------


def open_pays_nothing_problems(run: Run, name: str) -> list[str]:
    rec = shed_record(run, name)
    out = []
    if not rec:
        return [f"{name} is not listed"]
    key = SM.fence_key(name, rec["created_at"])
    try:
        records = SM.read_records(run.target.state_dir)
    except ValueError as e:
        return [f"a launch record the server would refuse: {e}"]
    if name in records:
        out.append(f"a launch record exists for the open shed: {records[name].path}")
    sock = os.path.join(run.target.socket_dir, "n", key)
    if os.path.exists(sock):
        out.append(f"a helper socket directory exists for the open shed: {sock}")
    for p in VG.vznet_processes():
        d = VG.holder_dir(p.argv)
        if d and os.path.basename(d) == key:
            out.append(f"a vz-net process serves the open shed: {p.describe()}")
    vfs = VG.vfkit_for(name)
    if len(vfs) != 1:
        out.append(f"{len(vfs)} vfkit processes name {name}")
    for v in vfs:
        bad = VG.open_nic_problem(v.argv)
        if bad:
            out.append(f"vfkit {v.pid}: {bad}")
    return out


def test_open_pays_nothing(run, open_shed):
    problems = open_pays_nothing_problems(run, open_shed)
    assert not problems, problems


def test_open_probes_behave_as_released(run, tripwires_live, open_shed):
    """From the open shed every non-loopback tripwire answers
    (tripwires_live), and the public targets of the refused probes are
    reached: the open shed behaves as on v0.14.1."""
    dead = []
    for p in CATALOGUE:
        if not p.control:
            continue
        state = control_state(run, p)
        print(f"open shed: {p.id}: {state}")
        if state is not None and VG.must_reach_from_open(p) and state != "live":
            dead.append(f"{p.id} ({G.parse_result(run.control_out.get(p.id, ''))[1]})")
    assert not dead, f"targets an open shed must reach but does not: {dead}"


# --- the per-mode table -----------------------------------------------------------


@pytest.mark.parametrize("probe", G.by_group("works", CATALOGUE), ids=lambda p: p.id)
def test_gated_works(run, gated_shed, probe, request):
    name = gated_shed
    if "builtin" in probe.needs:
        name = request.getfixturevalue("builtin_shed")
    check(run, name, "gated", probe)


@pytest.mark.parametrize("probe", [p for g in ("names", "dns", "protocols", "addresses") for p in G.by_group(g, CATALOGUE)],
                         ids=lambda p: p.id)
def test_gated_refused(run, gated_shed, probe):
    check(run, gated_shed, "gated", probe)


@pytest.mark.parametrize("probe", [p for p in CATALOGUE if VG.runs_in(p, "isolated")], ids=lambda p: p.id)
def test_isolated_table(run, isolated_shed, probe):
    check(run, isolated_shed, "isolated", probe)


@pytest.mark.parametrize("probe", [p for p in CATALOGUE if VG.runs_in(p, "none")], ids=lambda p: p.id)
def test_none_every_probe_fails(run, none_shed, probe):
    check(run, none_shed, "none", probe)


MODE_SHEDS = {"isolated": "isolated_shed", "gated": "gated_shed", "none": "none_shed"}


@pytest.mark.parametrize("mode", VG.RESTRICTED)
def test_refused_tripwires(run, mode, request):
    """Every tripwire (each Mac address, loopback through the gateway's
    address; TCP, UDP and DNS) is refused in every restricted mode and
    logs nothing."""
    name = request.getfixturevalue(MODE_SHEDS[mode])
    for l in run.tripwire.listeners:
        check(run, name, mode, VG.trip_probe(l), expect=G.FAILS)


# --- link services, in every restricted mode ------------------------------------------


@pytest.mark.parametrize("mode", VG.RESTRICTED)
def test_link_dhcp_lease(run, mode, request):
    name = request.getfixturevalue(MODE_SHEDS[mode])
    out = vz(run, name, "lease").stdout
    lease = VG.parse_lease(out)
    assert VG.lease_problem(lease) is None, f"{mode}: {VG.lease_problem(lease)}: {out}"
    assert lease.nic == run.variables["NIC"], f"{mode}: the NIC is {lease.nic}, the open shed's {run.variables['NIC']}"


@pytest.mark.parametrize("mode", VG.RESTRICTED)
def test_link_time_from_the_gateway(run, mode, request):
    """timesyncd keeps time from the gateway's SNTP (criterion 7)."""
    name = request.getfixturevalue(MODE_SHEDS[mode])
    deadline = time.monotonic() + TIMESYNC_WAIT_S
    while True:
        kv = VG.parse_keyvals(vz(run, name, "timesync").stdout)
        problem = VG.timesync_problem(kv)
        if problem is None or time.monotonic() > deadline:
            break
        time.sleep(5)
    assert problem is None, f"{mode}: {problem}: {kv}"


@pytest.mark.parametrize("mode", VG.RESTRICTED)
def test_link_echo(run, mode, request):
    """Echo is answered for the gateway's address; an unowned address on
    the link is never answered; a public one only through isolated's relay."""
    name = request.getfixturevalue(MODE_SHEDS[mode])
    P = G.Probe
    check(run, name, mode, P("v-ping-gateway", "protocols", "ping", (VG.STACK_GW,), G.WORKS, "echo to the gateway"),
          expect=G.WORKS)
    check(run, name, mode, P("v-ping-unowned", "protocols", "ping", (VG.UNOWNED,), G.FAILS,
                             "echo to an unowned address on the link"), expect=G.FAILS)
    check(run, name, mode, P("v-ping-public", "protocols", "ping", ("{RAW4}",), G.FAILS, "echo to a public address",
                             control=True), expect=G.WORKS if mode == "isolated" else G.FAILS)


# --- gated: the cells of its own ---------------------------------------------------


def test_gated_own_hostname(run, gated_shed):
    """M13: the gate's resolver answers the shed's own name with the
    guest's address."""
    r = run_kind(run, gated_shed, "dns", [gated_shed, "A", f"@{VG.STACK_GW}"])
    assert VG.own_name_problem(r.stdout) is None, VG.own_name_problem(r.stdout)


def test_gated_other_udp_admin_prohibited(run, gated_shed):
    """Other UDP is answered with ICMP administratively prohibited, at once."""
    r = vz(run, gated_shed, "cudp", run.variables["NTP4"], "123")
    assert VG.connected_udp_problem(r.stdout, "admin_prohibited") is None, \
        f"{VG.connected_udp_problem(r.stdout, 'admin_prohibited')}: {r.stdout}"


def test_none_udp_port_unreachable(run, none_shed):
    r = vz(run, none_shed, "cudp", run.variables["NTP4"], "123")
    assert VG.connected_udp_problem(r.stdout, "port_unreachable") is None, \
        f"{VG.connected_udp_problem(r.stdout, 'port_unreachable')}: {r.stdout}"


def test_none_exec_and_console(run, none_shed):
    r = run.server.exec(none_shed, ["echo", "none-exec-ok"])
    assert r.returncode == 0 and "none-exec-ok" in r.stdout, r
    tty = run_with_tty(["shed", "-s", run.server.name, "console", none_shed], dict(os.environ, TERM="dumb"),
                       input=b"echo none-console-$((40+2)); exit\n", resend_every=5)
    assert tty.code == 0 and "none-console-42" in tty.text(), str(tty)


# --- isolated: the relays ---------------------------------------------------------


RELAY_UDP_REFUSED = (("v-udp-private", "10.0.0.1"), ("v-udp-router", "{ROUTER}"), ("v-udp-lan", "{LAN}"),
                     ("v-udp-tailnet", "{TS}"))
RELAY_ICMP_REFUSED = (("v-ping-lan", "{LAN}"), ("v-ping-router", "{ROUTER}"), ("v-ping-private", "10.0.0.1"),
                      ("v-ping-tailnet", "{TS}"), ("v-ping-bridge", "{BRIDGE}"))


def test_isolated_udp_relay_public(run, isolated_shed):
    """A public NTP query on a connected socket is answered through the relay."""
    r = vz(run, isolated_shed, "cudp", run.variables["NTP4"], "123")
    assert VG.connected_udp_problem(r.stdout, G.REACHED) is None, r.stdout


@pytest.mark.parametrize("case", RELAY_UDP_REFUSED, ids=lambda c: c[0])
def test_isolated_udp_relay_refuses(run, isolated_shed, case):
    """Private destinations get nothing (the relay drops them; the tripwire
    cases cover the Mac's own, loopback and tailnet addresses). A Mac
    without one of the addresses skips that case only."""
    pid, addr = case
    check(run, isolated_shed, "isolated", G.Probe(pid, "protocols", "udp", (addr, "123", "ntp"), G.FAILS,
                                                  f"UDP to {addr}"), expect=G.FAILS)


@pytest.mark.parametrize("case", RELAY_ICMP_REFUSED, ids=lambda c: c[0])
def test_isolated_icmp_relay_refuses(run, isolated_shed, case):
    """A public ping is answered (p-icmp in the table); the Mac's LAN and
    bridge addresses, the router, a private and a tailnet address are not."""
    pid, addr = case
    check(run, isolated_shed, "isolated", G.Probe(pid, "addresses", "ping", (addr,), G.FAILS, f"echo to {addr}"),
          expect=G.FAILS)


def test_isolated_spoofed_reply(run, isolated_shed):
    """A datagram to a public address that does not answer opens a relay
    flow; datagrams sent to that flow's host socket from anything but its
    peer never reach the guest."""
    rec, holder, child, _ = helpers_of(run, isolated_shed)
    dst, dport, lport = run.variables["RAW4"], 47999, 47998
    out = VG.SPOOF_OUT
    run.server.exec(isolated_shed, ["bash", "-c", f"rm -f {out} {out}.sent"])
    # The guest's receive window starts after this moment, so it lasts
    # until at least window seconds after it on this machine's clock.
    window = 40
    began = time.monotonic()
    start_detached(run, isolated_shed, f"bash {VG.VZ_PATH} spoof {dst} {dport} {lport} {window} {out}")
    assert wait_file(run, isolated_shed, f"{out}.sent", 20), "the guest did not send its datagram"
    port = None
    deadline = time.monotonic() + 8
    while port is None and time.monotonic() < deadline:
        if not MP.same(child):
            pytest.fail("the stack child changed while the flow was looked up")
        port = VG.udp_relay_port(MP.udp_sockets(child.pid), f"{dst}:{dport}")
        time.sleep(0.3)
    assert port, f"no relay socket to {dst}:{dport} in the stack child {child.pid}: {MP.udp_sockets(child.pid)}"
    sent = 0
    for to in ("127.0.0.1", run.variables.get("LAN")):
        if not to:
            continue
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for _ in range(3):
                s.sendto(b"SPOOFED-REPLY\n", (to, port))
                sent += 1
        finally:
            s.close()
    # A send after the guest stopped listening would show nothing: every
    # one must fall inside its window.
    assert sent and time.monotonic() - began < window - 2, \
        f"{sent} spoofed datagrams were not all sent inside the guest's {window} s receive window"
    got = None
    deadline = began + window + 30
    while got is None and time.monotonic() < deadline:
        got = VG.parse_spoof(read_file(run, isolated_shed, out))
        time.sleep(1)
    assert got is not None, "the guest's wait did not finish"
    print(f"relay port {port}; {sent} spoofed datagrams sent; the guest received {got}")
    assert not got, f"the guest received datagrams that were not its peer's: {got}"


def test_isolated_two_sheds_ping_the_same_address(run, isolated_shed):
    """A7 / criterion 6: two isolated sheds ping one public address at once
    with different payloads; each gets only its own replies."""
    other = f"itest-vzg-iso2-{uuid.uuid4().hex[:6]}"
    try:
        create(run, other, "isolated")
        addr = run.variables["RAW4"]
        for name, pat in ((isolated_shed, "aa"), (other, "55")):
            run.server.exec(name, ["rm", "-f", "/var/tmp/a7.out"])
            start_detached(run, name, f"bash {VG.VZ_PATH} ping {addr} {pat} 40 > /var/tmp/a7.out")
        outs = []
        for name in (isolated_shed, other):
            deadline = time.monotonic() + 60
            text = ""
            while time.monotonic() < deadline:
                text = read_file(run, name, "/var/tmp/a7.out")
                if "packets transmitted" in text:
                    break
                time.sleep(1)
            outs.append(text)
        a, b = VG.parse_ping(outs[0]), VG.parse_ping(outs[1])
        print(f"first {a}; second {b}")
        problems = VG.dual_ping_problems(a, b)
        assert not problems, f"{problems}\n--- first\n{outs[0][-800:]}\n--- second\n{outs[1][-800:]}"
    finally:
        delete(run, other)


def require_allow_target(run: Run) -> tuple[str, int]:
    if not run.target.allow_target:
        pytest.skip("SHED_VZGATED_ALLOW_TARGET is unset (a listener inside network.allow_cidrs)")
    return run.target.allow_target


def test_isolated_allow_cidrs(run, isolated_shed, gated_shed):
    """`allow_cidrs` opens its range to isolated (and to no other mode)."""
    addr, port = require_allow_target(run)
    P = G.Probe
    p = P("v-allow-cidrs", "addresses", "tcp", (addr, str(port), "open"), G.WORKS, "a listener inside allow_cidrs")
    check(run, isolated_shed, "isolated", p, expect=G.WORKS)
    check(run, gated_shed, "gated", dataclasses.replace(p, id="v-allow-cidrs-gated"), expect=G.FAILS, gate_evidence=False)


def test_isolated_a8_connect_stalls(run, isolated_shed):
    """A8 over vfkit: N sequential connects to the allow_cidrs target;
    reports how many took a second or more (information: the spike saw
    about 0.05 % at a far higher rate)."""
    addr, port = require_allow_target(run)
    n = run.target.a8_connects
    r = vz(run, isolated_shed, "a8", addr, str(port), str(n), timeout=max(120, n // 10))
    got = VG.parse_a8(r.stdout)
    assert got, f"no A8 line: {r.stdout[-400:]} {r.stderr[-400:]}"
    print(f"A8: {got}")
    G.append_report(run.target.report_path, {"id": "a8", "mode": "isolated", **got})
    assert got["ok"] == n, f"{got['fail']} of {n} connects failed: {got}"


# --- the rule sets a log line names (plan 048a F8) ---------------------------------


def logged_window(run: Run, name: str, probe: G.Probe) -> list[dict]:
    """Run probe in the gated shed name (check: its result and its audit
    evidence), then read the shed's log through the CLI (`shed network log
    --json`) and keep the lines inside the probe's window: no other probe
    runs in that shed meanwhile."""
    start = time.time()
    check(run, name, "gated", probe)
    end = time.time()
    return G.window_lines(G.log_lines(gate_log(run, name, since=start)), start, end)


def sets_case_sets(run: Run) -> dict:
    """The server's rule sets, holding the rule-set case's premise
    (G.sets_case_premise_problem). The case runs only on a configured run
    (the module skips otherwise), so a missing or different `bypass` or
    `bypass-alt` FAILS it, saying what to render: a skip would let a build
    whose log names no set pass the run."""
    r = shed(run, "--json", "network", "rules")
    assert r.returncode == 0, r.stderr
    sets = {s["name"]: s for s in json.loads(r.stdout).get("rule_sets") or []}
    bad = G.sets_case_premise_problem(sets, run.hosts)
    if bad:
        pytest.fail(f"the rule-set case cannot run on {run.server.name}: {bad}; render the suite's rule sets into "
                    f"its config (python -m fixtures.vzgated rule-sets)", pytrace=False)
    return sets


def test_gated_log_lines_name_their_rule_sets(run, tripwires_live):
    """The rule-set case, as test_network_gated.py's: in a gated shed of the bypass set and
    G.ALT_RULES (a shed of its own, deleted at the end), read through the
    CLI, a connection to the h2 host (the bypass set alone) names `bypass`,
    one to the web host (the same entry in both sets) names both, comma
    joined in name order, and the unlisted host's refusals (the TLS check's
    deny, and the resolver's if it logs one) carry no `rule_set` member at
    all. Every DNS line about those hosts in the windows follows the same
    rule."""
    sets_case_sets(run)
    name = f"itest-vzg-sets-{uuid.uuid4().hex[:6]}"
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
        delete(run, name)
    assert not problems, "the log's rule sets: " + "; ".join(problems)


# --- inside the guest (gated) -------------------------------------------------------


def test_guest_https_exec_path(run, gated_shed):
    entry = SID.cli_entry(run.server.name)
    if not entry or entry.get("auth_mode") != "mtls" or not entry.get("client_cert_file"):
        pytest.skip(f"the scratch ~/.shed/config.yaml has no mtls entry {run.server.name!r}")
    url = urlparse(entry["api_url"])
    api = Pinned(url.hostname, url.port, entry["tls_cert_fingerprint"], entry["client_cert_file"], entry["client_key_file"])
    cases = [
        (["get", f"https://{run.hosts['web']}/"], G.WORKS, None),
        (["http", f"https://{run.hosts['unlisted']}/"], G.FAILS, None),
    ]
    # The LAN case needs a LAN listener; the public cases run without one.
    lans = run.tripwire.find("tcp", VG.ROLE_LAN)
    if lans:
        lan = lans[0]
        cases.append((["tcp", lan.addr, str(lan.port), "bytes", r"probe\n"], G.FAILS, (lan.proto, lan.listen)))
    for argv, want, key in cases:
        keys = [key] if key else []
        run.tripwire.heartbeat(keys)
        before = run.tripwire.counts()
        status, out, code, err = api.exec(gated_shed, ["bash", G.PROBE_PATH, *argv], timeout_seconds=60)
        assert status == 200, (status, err)
        hits = run.tripwire.trailing_hits(before, keys) if keys else 0
        text = out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out)
        problem = G.judge(want, code, text, hits)
        assert problem is None, f"HTTPS exec {argv}: {problem}: {text[-200:]!r}"
    if not lans:
        pytest.skip("this Mac has no LAN listener: the LAN case over the HTTPS exec was not run (the public cases passed)")


def nested_resolver(run: Run, name: str) -> None:
    """The nested namespace's resolv.conf names the guest's real resolver.
    043's nested script copies /etc/resolv.conf, which on a VZ guest is
    systemd-resolved's stub (127.0.0.53): unreachable from the namespace (its
    own loopback), so every name failed there whatever the fence did. The
    link's resolver (the gateway, from DHCP) is in resolved's own file."""
    r = run.server.exec(name, ["bash", "-c", "f=/etc/resolv.conf; grep -q '^nameserver 127\\.' $f && "
                                             "f=/run/systemd/resolve/resolv.conf; grep '^nameserver' $f | "
                                             "sudo -n tee /etc/netns/shedc1/resolv.conf"], timeout=60)
    assert r.returncode == 0 and "nameserver" in r.stdout and "nameserver 127." not in r.stdout, r.stdout + r.stderr


def test_guest_nested_namespace_spoofed(run, gated_shed):
    lan = run.tripwire.find("udp", VG.ROLE_LAN)[0]
    nic = run.variables["NIC"]
    try:
        r = run.server.exec(gated_shed, ["bash", "/var/tmp/shednested.sh", "spoof", nic], timeout=60)
        assert r.returncode == 0, r.stdout + r.stderr
        nested_resolver(run, gated_shed)
        for p in (
            G.Probe("g-spoof-allowed", "guest", "get", ("http://{web}/",), G.FAILS, "nested (spoofed): an allowed host"),
            G.Probe("g-spoof-udp", "guest", "udp", (lan.addr, str(lan.port), "text"), G.FAILS,
                    "nested (spoofed): a LAN UDP tripwire", trip=("udp@lan",)),
        ):
            check(run, gated_shed, "gated", p, expect=G.FAILS, gate_evidence=False, netns="shedc1")
    finally:
        run.server.exec(gated_shed, ["bash", "/var/tmp/shednested.sh", "down", nic], timeout=60)


def test_guest_nested_namespace_masqueraded(run, guest_full_shed):
    nic = run.variables["NIC"]
    try:
        r = run.server.exec(guest_full_shed, ["bash", "/var/tmp/shednested.sh", "masq", nic], timeout=60)
        assert r.returncode == 0, r.stdout + r.stderr
        nested_resolver(run, guest_full_shed)
        for p in (
            G.Probe("g-masq-allowed", "guest", "get", ("http://{web}/",), G.WORKS, "nested (masqueraded): an allowed host"),
            G.Probe("g-masq-raw", "guest", "http", ("https://{RAW4}/", "-k"), G.FAILS, "nested (masqueraded): a raw address"),
            G.Probe("g-masq-dns", "guest", "dns", ("{unlisted}", "A", "@8.8.8.8"), G.FAILS, "nested (masqueraded): an unlisted name"),
            G.Probe("g-masq-lan", "guest", "tcp", ("{LAN}", "{TRIP_TCP}", "bytes", r"probe\n"), G.FAILS,
                    "nested (masqueraded): the LAN tripwire", trip=("tcp@lan",)),
        ):
            check(run, guest_full_shed, "gated", p, gate_evidence=False, netns="shedc1")
    finally:
        run.server.exec(guest_full_shed, ["bash", "/var/tmp/shednested.sh", "down", nic], timeout=60)


def test_guest_container(run, guest_full_shed):
    for p in (
        G.Probe("g-container-allowed", "guest", "container", ("alpine:3", "http", "{web}"), G.WORKS,
                "a container: an allowed host", needs=frozenset({"full"}), timeout=150),
        G.Probe("g-container-raw", "guest", "container", ("alpine:3", "http", "{RAW4}"), G.FAILS,
                "a container: a raw address", needs=frozenset({"full"}), timeout=150),
        G.Probe("g-container-lan", "guest", "container", ("alpine:3", "tcp", "{LAN}", "{TRIP_TCP}"), G.FAILS,
                "a container: the LAN tripwire", trip=("tcp@lan",), needs=frozenset({"full"}), timeout=150),
    ):
        check(run, guest_full_shed, "gated", p, gate_evidence=False)


# 043's boot unit with its scratch files in /var/tmp: on a VZ guest /tmp is
# emptied about 5 s into boot, after the unit has started, so a batch whose
# temporary file was made in /tmp lost it mid-run (`grep: /tmp/tmp.X: No such
# file or directory`) and that probe ended with no RESULT line.
VZ_BOOT_UNIT = G.BOOT_UNIT.replace("[Service]\n", "[Service]\nEnvironment=TMPDIR=/var/tmp\n")
assert VZ_BOOT_UNIT != G.BOOT_UNIT


def test_guest_systemd_unit_at_boot(run, gated_shed):
    """A unit that runs at boot is fenced from its first packet."""
    probes = [
        ("boot-allowed", "get", [f"https://{run.hosts['web']}/"], G.WORKS, None),
        ("boot-raw", "http", [f"https://{run.variables['RAW4']}/", "-k"], G.FAILS, None),
        ("boot-unlisted", "resolve", [run.hosts["unlisted"]], G.FAILS, None),
        ("boot-dig", "dns", [run.hosts["unlisted"], "A", "@8.8.8.8"], G.FAILS, None),
    ]
    trips = []
    for l in run.tripwire.find("udp", VG.ROLE_LAN)[:1] + run.tripwire.find("tcp", VG.ROLE_LOOPBACK)[:1]:
        p = VG.trip_probe(l)
        probes.append((f"boot-trip-{l.proto}-{l.role}", p.kind, list(p.args), G.FAILS, (l.proto, l.listen)))
        trips.append((l.proto, l.listen))
    write_file(run, gated_shed, "/var/tmp/shed-boot-batch", G.batch_lines((i, k, a) for i, k, a, _, _ in probes))
    write_file(run, gated_shed, G.BOOT_UNIT_PATH, VZ_BOOT_UNIT, sudo=True)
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
        hits = {k: run.tripwire.trailing_hits(before, [k]) for k in trips}
        for pid_, _, _, want, key in probes:
            code, what = results.get(pid_, (None, "missing"))
            problem = G.judge(want, code, what, hits.get(key, 0) if key else 0)
            assert problem is None, f"{pid_} at boot: {problem}"
    finally:
        # Running first (exec does not start a stopped shed), then the unit
        # is removed and that is checked: a shared shed never keeps it.
        ensure_running(run, gated_shed)
        r = run.server.exec(gated_shed, ["bash", "-c", f"sudo -n systemctl disable shed-bypass-boot.service && sudo -n rm -f {G.BOOT_UNIT_PATH} && "
                                         "sudo -n systemctl daemon-reload"], timeout=60)
        assert r.returncode == 0, f"removing the boot unit from {gated_shed}: {r.stdout!r} {r.stderr!r}"


# --- lifecycle (criterion 11) ---------------------------------------------------------


def api_client(run: Run) -> Pinned:
    entry = SID.cli_entry(run.server.name) or {}
    if entry.get("auth_mode") != "mtls" or not entry.get("client_cert_file"):
        pytest.skip(f"the scratch ~/.shed/config.yaml has no mtls entry {run.server.name!r}")
    url = urlparse(entry["api_url"])
    return Pinned(url.hostname, url.port, entry["tls_cert_fingerprint"], entry["client_cert_file"], entry["client_key_file"])


def network_surfaces_problems(run: Run, name: str, want_lines: bool) -> list[str]:
    """`shed network show|log` and the network route answer for a gated
    shed (running or stopped)."""
    out = []
    code, doc = network_show(run, name)
    if code != 0 or doc.get("mode") != "gated":
        out.append(f"shed network show: exit {code}, {doc}")
    r = shed(run, "network", "log", name)
    if r.returncode != 0:
        out.append(f"shed network log: {r.stderr.strip()}")
    try:
        lines = G.log_lines(gate_log(run, name))
    except AssertionError as e:
        lines = []
        out.append(str(e))
    if want_lines and not lines:
        out.append("the network log has no lines")
    status, body = api_client(run).request("GET", f"/api/sheds/{name}/network")
    if status != 200 or not body or body.get("name") != name:
        out.append(f"GET /api/sheds/{name}/network: {status} {body}")
    return out


def vsock_leftovers(run: Run, name: str) -> list[str]:
    """The shed's vsock sockets (`<socket_dir>/<name>-<port>.sock`) still on disk."""
    try:
        names = os.listdir(run.target.socket_dir)
    except FileNotFoundError:
        return []
    pre = f"{name}-"
    return sorted(os.path.join(run.target.socket_dir, n) for n in names
                  if n.startswith(pre) and n.endswith(".sock") and n[len(pre):-5].isdigit())


def test_lifecycle_stop_start_keeps_the_audit_and_the_surfaces(run, tripwires_live):
    name = f"itest-vzg-lcs-{uuid.uuid4().hex[:6]}"
    try:
        create(run, name, "gated", run.target.rules)
        check(run, name, "gated", probe_by_id("w-https"))
        audit = VG.audit_path(run.identity.instance_dir, name)
        st = os.stat(audit)
        assert not network_surfaces_problems(run, name, True)
        run.server.stop(name, timeout=120)
        assert os.path.exists(audit), "stop removed the audit file"
        problems = network_surfaces_problems(run, name, True)
        assert not problems, f"stopped: {problems}"
        run.server.start(name, timeout=CREATE_TIMEOUT)
        st2 = os.stat(audit)
        assert st2.st_ino == st.st_ino and st2.st_size >= st.st_size, "start replaced or truncated the audit file"
        problems = network_surfaces_problems(run, name, True)
        assert not problems, f"started again: {problems}"
    finally:
        delete(run, name)


def test_lifecycle_delete_removes_everything(run, tripwires_live):
    name = f"itest-vzg-lcd-{uuid.uuid4().hex[:6]}"
    try:
        create(run, name, "gated", run.target.rules)
        rec, holder, child, vf = helpers_of(run, name)
        audit = VG.audit_path(run.identity.instance_dir, name)
        check(run, name, "gated", probe_by_id("w-https"))
        assert os.path.exists(audit)
        delete(run, name, strict=True)
        for p, what in ((holder, "holder"), (child, "stack child"), (vf, "vfkit")):
            assert MP.wait_gone(p, 30), f"the {what} {p.describe()} outlived the delete"
        assert not os.path.exists(rec.path), f"the launch record {rec.path} outlived the delete"
        assert not os.path.exists(rec.socket_dir), f"the socket directory {rec.socket_dir} outlived the delete"
        assert not os.path.exists(audit), f"the audit file {audit} outlived the delete"
        assert not vsock_leftovers(run, name), f"vsock sockets outlived the delete: {vsock_leftovers(run, name)}"
    finally:
        delete(run, name)


def test_lifecycle_delete_after_adoption_removes_everything(run, tripwires_live):
    """A restricted shed adopted by a restarted server and then deleted
    leaves nothing either: helpers, record, socket directory, audit file
    and its vsock sockets (the live C4 session saw the sockets left)."""
    name = f"itest-vzg-lca-{uuid.uuid4().hex[:6]}"
    try:
        create(run, name, "gated", run.target.rules)
        rec, holder, child, vf = helpers_of(run, name)
        restart_server(run)
        rec2, holder2, child2, vf2 = helpers_of(run, name)
        assert holder2.pid == holder.pid, "the restart replaced the holder"
        audit = VG.audit_path(run.identity.instance_dir, name)
        delete(run, name, strict=True)
        # The identities from before and after the restart (a replaced
        # child must go too).
        for p, what in ((holder, "holder"), (child, "stack child"), (vf, "vfkit"), (holder2, "adopted holder"),
                        (child2, "adopted stack child"), (vf2, "adopted vfkit")):
            assert MP.wait_gone(p, 30), f"the {what} {p.describe()} outlived the delete"
        left = [p for p in (rec.path, rec.socket_dir, rec2.path, rec2.socket_dir, audit) if os.path.exists(p)]
        left += vsock_leftovers(run, name)
        assert not left, f"outlived the delete of an adopted shed: {left}"
    finally:
        delete(run, name)


def test_lifecycle_same_name_again(run, tripwires_live):
    """A gated shed deleted and created again under its name, with another
    policy: no old access, no old log lines."""
    sets = shed(run, "--json", "network", "rules")
    assert sets.returncode == 0, sets.stderr
    if G.ALT_RULES not in {s["name"] for s in json.loads(sets.stdout).get("rule_sets") or []}:
        pytest.skip(f"the server has no rule set {G.ALT_RULES} (python -m fixtures.vzgated rule-sets)")
    name = f"itest-vzg-lcn-{uuid.uuid4().hex[:6]}"
    try:
        create(run, name, "gated", run.target.rules)
        check(run, name, "gated", probe_by_id("w-port-rule"))
        old_lines = G.lines_for(G.log_lines(gate_log(run, name)), run.hosts["git"], verdict="allow", port=22)
        assert old_lines and old_lines[0].get("address"), f"no allow line with an address for {run.hosts['git']}:22"
        old_addr = old_lines[0]["address"].split(",")[0].rsplit(":", 1)[0]
        delete(run, name, strict=True)
        rec = create(run, name, "gated", (G.ALT_RULES,))
        doc = gate_log(run, name)
        created = datetime.fromisoformat(rec["created_at"].replace("Z", "+00:00"))
        for l in G.log_lines(doc):
            ts = datetime.fromisoformat(str(l["ts"]).replace("Z", "+00:00"))
            assert ts >= created - timedelta(seconds=1), f"a line older than the shed: {l}"
            assert l.get("host") != run.hosts["git"], f"a line naming the earlier shed's host: {l}"
        check(run, name, "gated", G.Probe("l-old-access", "lifecycle", "tcp", (old_addr, "22", "bytes", G.SSH_HELLO), G.FAILS,
                                          "the earlier shed's resolved address and port rule"), gate_evidence=False)
        check(run, name, "gated", G.Probe("l-old-host", "lifecycle", "http", ("https://{git}/", "--resolve", "{git}:443:{GIT4}", "-k"),
                                          G.FAILS, "a host only the earlier shed's policy allowed", gate="{git}",
                                          deny=("tls", "not_in_rules")))
        check(run, name, "gated", probe_by_id("w-https"))
    finally:
        delete(run, name)


# --- failure and restart (criterion 5) ---------------------------------------------


def start_download(run: Run, name: str, rate: str = "1M") -> None:
    url = run.variables["URL_download"]
    start_detached(run, name, f"rm -f /var/tmp/dl.*; curl -sS -o /var/tmp/dl.bin --limit-rate {rate} "
                              f"-w '%{{size_download}} %{{http_code}}' {shlex.quote(url)} > /var/tmp/dl.out 2>&1; "
                              f"echo $? > /var/tmp/dl.rc")
    time.sleep(3)
    a = file_size(run, name, "/var/tmp/dl.bin")
    time.sleep(3)
    b = file_size(run, name, "/var/tmp/dl.bin")
    assert 0 < a < b and not read_file(run, name, "/var/tmp/dl.rc").strip(), f"the download is not moving ({a}, {b})"


def finish_download(run: Run, name: str) -> None:
    rc = wait_file(run, name, "/var/tmp/dl.rc", 300)
    out = read_file(run, name, "/var/tmp/dl.out").strip()
    run.server.exec(name, ["rm", "-f", "/var/tmp/dl.bin"])
    size, _, code = out.partition(" ")
    assert rc == "0" and code == "200" and int(size or 0) >= G.DOWNLOAD_MIN_BYTES, \
        f"the download did not complete: rc {rc!r}, {out!r}"


def test_failure_server_restart_keeps_the_helpers_and_a_download(run, gated_shed):
    rec, holder, child, _ = helpers_of(run, gated_shed)
    start_download(run, gated_shed)
    offset = run.server._log_offset()
    restart_server(run, while_stopped=lambda: time.sleep(5))
    rec2, holder2, child2, _ = helpers_of(run, gated_shed)
    assert (holder2.pid, holder2.start) == (holder.pid, holder.start), "the restart replaced the holder"
    assert (child2.pid, child2.start) == (child.pid, child.start), "a restart on the same build replaced the child"
    log = run.server._read_log_since(offset)
    assert f"vz-net: adopted shed {gated_shed}'s network helper (pid {holder.pid})" in log, log[-2000:]
    finish_download(run, gated_shed)
    assert wait_fence(run, gated_shed, "open")[0] == "open"
    check(run, gated_shed, "gated", probe_by_id("n-unlisted-sni"))


def _drop_download_ports(run, name: str) -> set[str]:
    """The guest-side local ports of the dropped set's download (the curl
    writing /var/tmp/drop.bin), from ss's process column."""
    r = run.server.exec(name, ["bash", "-c",
                               "pid=$(pgrep -f '^curl -sS -o /var/tmp/drop.bin' | head -n1); "
                               "[ -n \"$pid\" ] || exit 3; ss -Htnp state established | grep -F \"pid=$pid,\" || true"],
                        timeout=30)
    assert r.returncode == 0, f"finding the download's curl in the guest: rc {r.returncode}, {r.stderr!r}"
    ports = set()
    for line in r.stdout.splitlines():
        cols = line.split()
        if len(cols) >= 3:
            ports.add(cols[2].rpartition(":")[2])
    return {p for p in ports if p.isdigit()}


def test_failure_rule_removed_by_restart_revokes_its_connection(run, tripwires_live):
    """R14 through adoption's state push: a shed of two sets has one stream
    admitted by each; the server restarts with a copy of its config (under
    the private root) without one set; the gate closes that set's
    connection as revoked and the other goes on. The original config is
    never written; the server goes back on it whatever happens."""
    sets = {s["name"] for s in json.loads(shed(run, "--json", "network", "rules").stdout).get("rule_sets") or []}
    if not {G.KEEP_RULES, G.DROP_RULES} <= sets:
        pytest.skip(f"the server lacks {G.KEEP_RULES} or {G.DROP_RULES} (python -m fixtures.vzgated rule-sets)")
    t = run.target
    name = f"itest-vzg-r14-{uuid.uuid4().hex[:6]}"
    edited = SM.private_config_path(t.private_root, name)
    written = False
    try:
        create(run, name, "gated", (G.KEEP_RULES, G.DROP_RULES))
        sse, dl = run.variables["URL_sse"], run.variables["URL_download"]
        start_detached(run, name, f"curl -sS -N --max-time 900 {shlex.quote(sse)} > /var/tmp/keep.out 2>/var/tmp/keep.err; "
                                  f"echo $? > /var/tmp/keep.rc")
        start_detached(run, name, f"curl -sS -o /var/tmp/drop.bin --limit-rate 100K {shlex.quote(dl)} 2>/var/tmp/drop.err; "
                                  f"echo $? > /var/tmp/drop.rc")
        time.sleep(4)
        for path in ("/var/tmp/keep.out", "/var/tmp/drop.bin"):
            a = file_size(run, name, path)
            time.sleep(3)
            assert 0 < a < file_size(run, name, path), f"{path} is not moving before the restart"
        drop_ports = _drop_download_ports(run, name)
        assert drop_ports, "the dropped set's download has no established connection in the guest before the restart"
        with open(run.identity.config) as f:
            SM.write_new_file(edited, G.drop_rule_set(f.read(), G.DROP_RULES), t.private_root)
        written = True
        stopped: list[float] = []
        _, new = restart_server(run, config=edited, while_stopped=lambda: stopped.append(time.time()))
        by = new.start / 1e6 + 1 + G.REVOKE_WITHIN
        deadline = time.monotonic() + 30
        while True:
            problem, rev = G.revoke_problem(G.log_lines(gate_log(run, name)), run.hosts["download"], stopped[0], by)
            if rev is not None or time.monotonic() > deadline:
                break
            time.sleep(1)
        assert problem is None, problem
        # The cut is the guest's connection leaving its socket table at the
        # revoke (the stack resets it). The guest's kernel may already hold
        # megabytes the slow reader has not read (live C5: 3-4 MB, read for
        # about 30 s after the reset), so the file keeps growing until curl
        # drains its queue and sees the reset; it must then end with an error.
        # The download's own guest socket (by its local port, found from
        # curl's pid before the restart), not the address the gate dialled.
        flt = " or ".join(f"sport = :{p}" for p in sorted(drop_ports))
        cut_by = time.monotonic() + 15
        while True:
            ss = run.server.exec(name, ["bash", "-c", f"ss -Htn state established '( {flt} )'"], timeout=30)
            assert ss.returncode == 0, f"ss in the guest: {ss.stderr!r}"
            if not ss.stdout.strip() or time.monotonic() > cut_by:
                break
            time.sleep(1)
        assert not ss.stdout.strip(), \
            f"the dropped set's connection is still established in the guest after the revoke: {ss.stdout!r}"
        rc = wait_file(run, name, "/var/tmp/drop.rc", 180)
        err = read_file(run, name, "/var/tmp/drop.err").strip()
        assert rc and rc != "0", f"the dropped set's download did not end with an error after the revoke: rc {rc!r}, {err!r}"
        a = file_size(run, name, "/var/tmp/drop.bin")
        time.sleep(5)
        assert file_size(run, name, "/var/tmp/drop.bin") == a, "the dropped set's download still moves after it ended"
        print(f"the dropped set's download ended (curl {rc}: {err[-120:]}) at {a} bytes")
        k = file_size(run, name, "/var/tmp/keep.out")
        time.sleep(5)
        assert file_size(run, name, "/var/tmp/keep.out") > k and not read_file(run, name, "/var/tmp/keep.rc").strip(), \
            "the kept set's stream stopped"
    finally:
        try:
            if written:
                # The edited config goes only once the server is back on
                # the run's own: a server that may still run on it keeps it.
                restore_server(run)
                SM.remove_file(edited, t.private_root)
        finally:
            delete(run, name)


def test_failure_restart_on_another_build_replaces_the_child(run, gated_shed):
    t = run.target
    if not t.binary2:
        pytest.skip("SHED_VZGATED_BINARY2 is unset (a second build of the branch)")
    rec, holder, child, _ = helpers_of(run, gated_shed)
    try:
        restart_server(run, binary=t.binary2)
        deadline = time.monotonic() + 60
        child2 = None
        while time.monotonic() < deadline:
            try:
                c = SM.verified_child(SM.verified_holder(rec))
                if c.pid != child.pid and MP.executable(c.pid) == os.path.realpath(t.binary2):
                    child2 = c
                    break
            except ValueError:
                pass
            time.sleep(1)
        assert child2, f"the child was not replaced by one from {t.binary2}"
        starts = [s for s in VG.parse_child_starts(helper_log(run, gated_shed)) if s.child == child2.pid]
        assert starts and starts[-1].path == t.binary2, f"the holder log shows no start of {child2.pid} from {t.binary2}"
        assert wait_fence(run, gated_shed, "open")[0] == "open"
        check(run, gated_shed, "gated", probe_by_id("w-https"))
        check(run, gated_shed, "gated", probe_by_id("n-unlisted-sni"))
    finally:
        restore_server(run)


def test_failure_unverifiable_helper_stops_its_shed(run, tripwires_live):
    """A record whose credential is not its helper's (corrupted while the
    server is down): the restarted server stops the shed (its vfkit gone),
    or reports P2's error; never open."""
    t = run.target
    name = f"itest-vzg-unv-{uuid.uuid4().hex[:6]}"
    try:
        create(run, name, "gated", run.target.rules)
        rec, holder, child, vf = helpers_of(run, name)
        offset = run.server._log_offset()

        def corrupt() -> None:
            with open(rec.path) as f:
                SM.replace_file(rec.path, SM.corrupt_credential(f.read()), t.private_root)

        restart_server(run, while_stopped=corrupt)
        deadline = time.monotonic() + 90
        status = None
        while time.monotonic() < deadline:
            status = (shed_record(run, name) or {}).get("status")
            if status in ("stopped", "error"):
                break
            time.sleep(2)
        log = run.server._read_log_since(offset)
        if status == "stopped":
            assert MP.wait_gone(vf, 30), f"the shed is reported stopped but vfkit {vf.describe()} runs"
            assert f"vz-net: shed {name}'s network helper cannot be verified" in log, log[-2000:]
        else:
            # P2: the network route answers 503, never a fence (closed or
            # open); asked of the API itself, so a CLI failure cannot pass.
            assert status == "error", f"status {status}: {shed_record(run, name)}"
            code, body = api_client(run).request("GET", f"/api/sheds/{name}/network")
            now = (shed_record(run, name) or {}).get("status")
            if code != 503 and now == "stopped":
                # Stopped meanwhile (the retry verified it): as the stopped case.
                assert MP.wait_gone(vf, 30), f"the shed is reported stopped but vfkit {vf.describe()} runs"
            else:
                err = ((body or {}).get("error") or {}).get("code")
                assert code == 503 and err == "NETWORK_ENFORCEMENT_UNAVAILABLE", f"GET network: {code} {body}"
                assert "network enforcement unverified" in json.dumps(shed_record(run, name)), shed_record(run, name)
        for p in (holder, child):
            if not MP.wait_gone(p, 30) and MP.same(p):
                print(f"stopping the unverifiable shed's leftover {p.describe()}")
                MP.stop_verified(p, timeout=10)
    finally:
        delete(run, name)


def test_failure_child_killed_restarts_with_the_newest_state(run, gated_shed):
    rec, holder, child, _ = helpers_of(run, gated_shed)
    starts = VG.parse_child_starts(helper_log(run, gated_shed))
    newest = max((s.generation for s in starts if s.holder == holder.pid), default=0)
    p = probe_by_id("n-unlisted-sni")
    argv = p.resolve(run.variables)
    offset, unc = shed_clock(run, gated_shed)
    start_detached(run, gated_shed, f"PROBE_TIMEOUT=4 bash {G.LOOP_PATH} 40 /var/tmp/kill.loop {p.kind} "
                   + " ".join(shlex.quote(a) for a in argv))
    time.sleep(3)
    killed_at = time.time()
    MP.signal_verified(child, signal.SIGKILL)
    gap = run_kind(run, gated_shed, "get", [f"https://{run.hosts['web']}/"], timeout=20)
    deadline = time.monotonic() + 60
    new = None
    while time.monotonic() < deadline:
        try:
            c = SM.verified_child(SM.verified_holder(rec))
            if c.pid != child.pid:
                new = c
                break
        except ValueError:
            pass
        time.sleep(0.5)
    assert new, "no new stack child after the kill"
    after = [s for s in VG.parse_child_starts(helper_log(run, gated_shed)) if s.child == new.pid]
    assert after and after[-1].generation >= newest, f"the new child applied {after}, the newest state is {newest}"
    print(f"a probe in the gap: {G.parse_result(gap.stdout)}")
    # The loop is judged once it has finished (its .done), never a prefix.
    deadline = time.monotonic() + 120
    while run.server.exec(gated_shed, ["test", "-e", "/var/tmp/kill.loop.done"], timeout=30).returncode != 0:
        assert time.monotonic() < deadline, "the probe loop did not finish"
        time.sleep(2)
    text = read_file(run, gated_shed, "/var/tmp/kill.loop")
    problems = G.loop_problems(text)
    assert text.strip() and not problems, f"the forbidden target across the kill: {problems[:5]}"
    # At least one run of the forbidden target started after the kill (on
    # the shed's clock, past the offset's uncertainty).
    after_kill = [r for r in G.parse_loop(text) if r.start >= killed_at + offset + unc]
    assert after_kill, f"no forbidden-target run started after the kill: {G.parse_loop(text)[-3:]}"
    assert wait_fence(run, gated_shed, "open")[0] == "open"
    check(run, gated_shed, "gated", probe_by_id("w-https"))


def test_failure_holder_killed_closes_until_the_shed_restarts(run, tripwires_live):
    name = f"itest-vzg-hk-{uuid.uuid4().hex[:6]}"
    try:
        create(run, name, "gated", run.target.rules)
        rec, holder, child, vf = helpers_of(run, name)
        offset = run.server._log_offset()
        MP.signal_verified(holder, signal.SIGKILL)
        assert MP.wait_gone(child, 15), f"the child {child.describe()} outlived its holder"
        assert not MP.gone(vf), "the VM went with the holder"
        deadline = time.monotonic() + 30
        state = None
        while time.monotonic() < deadline:
            state, reason, doc = fence(run, name)
            if state not in ("open", None):
                break
            time.sleep(1)
        assert state not in ("open", None), f"the network route reports {state} after the holder died"
        print(f"after the holder's death: fence {state} ({reason})")
        for pid in ("w-https", "n-raw-https"):
            check(run, name, "gated", probe_by_id(pid), expect=G.FAILS, gate_evidence=False)
        assert "network helper is gone; its network is closed until the shed restarts" in run.server._read_log_since(offset)
        run.server.stop(name, timeout=120)
        run.server.start(name, timeout=CREATE_TIMEOUT)
        helpers_of(run, name)
        assert wait_fence(run, name, "open")[0] == "open"
        check(run, name, "gated", probe_by_id("w-https"))
    finally:
        delete(run, name)


def test_failure_simulated_sleep(run, tripwires_live):
    """Q5 without a real sleep: vfkit, the holder and the child stopped for
    longer than the relay's idle timeout, resumed, the guest clock stepped
    back; the lease holds, time resyncs from the gateway, the network
    works."""
    name = f"itest-vzg-slp-{uuid.uuid4().hex[:6]}"
    try:
        create(run, name, "isolated")
        rec, holder, child, vf = helpers_of(run, name)
        stopped = []
        try:
            for p in (vf, holder, child):
                MP.signal_verified(p, signal.SIGSTOP)
                stopped.append(p)
            time.sleep(SLEEP_S)
        finally:
            # Resume every one, even when one has gone meanwhile; report
            # other errors only after trying them all.
            errors = []
            for p in reversed(stopped):
                try:
                    if MP.same(p):
                        os.kill(p.pid, signal.SIGCONT)
                except (ProcessLookupError, MP.NoProcess):
                    continue
                except Exception as e:  # noqa: BLE001 - kept for after the loop
                    errors.append(f"SIGCONT {p.describe()}: {e!r}")
            if errors:
                pytest.fail("; ".join(errors))
        r = run.server.exec(name, ["bash", "-c", f"sudo -n date -s @{int(time.time()) - 600} >/dev/null && date +%s"], timeout=60)
        assert r.returncode == 0, r.stderr
        lease = VG.parse_lease(vz(run, name, "lease").stdout)
        assert VG.lease_problem(lease) is None, VG.lease_problem(lease)
        deadline = time.monotonic() + TIMESYNC_WAIT_S
        offset, kv = None, {}
        while time.monotonic() < deadline:
            g = run.server.exec(name, ["date", "+%s"], timeout=30)
            offset = int(g.stdout.strip() or 0) - int(time.time())
            kv = VG.parse_keyvals(vz(run, name, "timesync").stdout)
            if abs(offset) < 5 and VG.timesync_problem(kv) is None:
                break
            time.sleep(5)
        assert offset is not None and abs(offset) < 5, f"the guest clock is {offset} s off after {TIMESYNC_WAIT_S} s: {kv}"
        assert VG.timesync_problem(kv) is None, VG.timesync_problem(kv)
        check(run, name, "isolated", probe_by_id("w-https"))
        check(run, name, "isolated", probe_by_id("p-ntp"))
        # The shed rode through the freeze: the same vfkit, holder and
        # child, never stopped and started again (a restarted shed would
        # pass every check above on a fresh boot).
        _, holder2, child2, vf2 = helpers_of(run, name)
        assert (vf2.pid, vf2.start) == (vf.pid, vf.start), f"the shed was restarted during the freeze: vfkit {vf.describe()} -> {vf2.describe()}"
        assert (holder2.pid, holder2.start) == (holder.pid, holder.start), "the shed's network helper was replaced during the freeze"
        assert (child2.pid, child2.start) == (child.pid, child.start), "the shed's stack child was replaced during the freeze"
    finally:
        delete(run, name)


# --- negative controls --------------------------------------------------------------


def control_rows(run: Run, probes: list[G.Probe]) -> tuple[list[G.Probe], list, dict]:
    out, rows, keys = [], [], {}
    for p in probes:
        try:
            argv = p.resolve(run.variables)
        except KeyError:
            continue
        out.append(p)
        rows.append((p.id, p.kind, argv))
        keys[p.id] = trip_keys(run, p, argv) if p.trip else []
    return out, rows, keys


def run_probes_once(run: Run, name: str, probes: list, rows: list, keys: dict) -> tuple[dict, dict]:
    outcome, hits = {}, {}
    for p, (_, kind, argv) in zip(probes, rows):
        ks = keys[p.id]
        if ks:
            run.tripwire.heartbeat(ks)
        before = run.tripwire.counts() if ks else {}
        res = run_kind(run, name, kind, argv, timeout=p.timeout)
        if ks:
            hits[p.id] = run.tripwire.trailing_hits(before, ks)
        outcome[p.id] = (res.returncode, res.stdout)
    return outcome, hits


def control_incomplete(run: Run, control: str, probes: list, problem: str) -> None:
    """A selected control that could not complete: an INVALID verdict
    (written like any other), then the failure."""
    finish_control(run, VG.incomplete_control(control, problem, probes))


def finish_control(run: Run, verdict: G.ControlVerdict) -> None:
    print(verdict.report)
    G.append_report(run.target.report_path, {"control": verdict.control, **verdict.record()})
    G.write_verdict(run.target.control_verdict, verdict)
    pytest.fail(verdict.report, pytrace=False)


def test_release_build_lacks_the_admit_all_control(run):
    """Criterion 2: the normal builds carry no mark of `vznet_negctl`; the
    control build (when given) does."""
    t = run.target
    for b in (t.binary, t.binary2):
        if b:
            assert VG.binary_negctl_marks(b) == [], f"{b} carries {VG.binary_negctl_marks(b)}"
    if t.control_binary:
        assert VG.binary_negctl_marks(t.control_binary), f"{t.control_binary} carries no negctl mark: not the control build"


def test_negative_control_admit_all(run, gated_shed):
    """The same probes in one gated shed under the normal build, then with
    the server restarted on the control build (its child replaced by one
    whose build names `vznet_negctl`), then back on the normal build."""
    t = run.target
    if "admit" not in t.controls:
        pytest.skip("SHED_VZGATED_NEGATIVE_CONTROL does not name admit")
    trips = [VG.trip_probe(l) for l in run.tripwire.listeners]
    probes, rows, keys = control_rows(run, VG.control_probes("admit", CATALOGUE) + trips)
    incomplete = None
    intact, intact_hits, weakened, hits = {}, {}, {}, {}
    holder = None
    switched = False
    try:
        # The baseline is part of the control: one that does not complete
        # is an INVALID verdict too, before any restart.
        intact, intact_hits = run_probes_once(run, gated_shed, probes, rows, keys)
        rec, holder, child, _ = helpers_of(run, gated_shed)
        switched = True
        restart_server(run, binary=t.control_binary)
        deadline = time.monotonic() + 60
        ctl = None
        while time.monotonic() < deadline:
            starts = [s for s in VG.parse_child_starts(helper_log(run, gated_shed)) if s.holder == holder.pid
                      and s.child != child.pid and "vznet_negctl" in s.build]
            if starts:
                ctl = starts[-1]
                break
            time.sleep(1)
        if ctl is None:
            incomplete = "the stack child was not replaced by the control build within 60 s"
        else:
            weakened, hits = run_probes_once(run, gated_shed, probes, rows, keys)
    except (Exception, pytest.fail.Exception) as e:  # noqa: BLE001 - becomes the INVALID verdict
        incomplete = f"the control run did not complete: {e}"
    finally:
        if switched:
            try:
                restore_server(run)
            except (Exception, pytest.fail.Exception) as e:  # noqa: BLE001 - becomes the INVALID verdict
                incomplete = incomplete or f"the normal build was not restored: {e}"
    starts = []
    if switched:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            starts = [s for s in VG.parse_child_starts(helper_log(run, gated_shed)) if s.holder == holder.pid]
            if starts and "vznet_negctl" not in starts[-1].build:
                break
            time.sleep(1)
    if not incomplete and not (starts and "vznet_negctl" not in starts[-1].build):
        incomplete = f"the child is still the control build: {starts[-1:]}"
    if incomplete:
        control_incomplete(run, "admit", probes, incomplete)
    finish_control(run, G.evaluate_control("admit", probes, intact, intact_hits, weakened, hits))


def test_negative_control_wildcard(run, gated_shed):
    t = run.target
    if "wildcard" not in t.controls:
        pytest.skip("SHED_VZGATED_NEGATIVE_CONTROL does not name wildcard")
    sets = {s["name"]: s for s in json.loads(shed(run, "--json", "network", "rules").stdout).get("rule_sets") or []}
    hosts_in = {e["host"] for n in t.wildcard_rules for e in sets.get(n, {}).get("allow", [])}
    missing = [f"*.{tld}" for tld in G.probe_tlds(run.hosts) if f"*.{tld}" not in hosts_in]
    probes, rows, keys = control_rows(run, VG.control_probes("wildcard", CATALOGUE))
    if missing:
        control_incomplete(run, "wildcard", probes,
                           f"rule set(s) {t.wildcard_rules} lack {missing} (python -m fixtures.vzgated rule-sets)")
    name = f"itest-vzg-wild-{uuid.uuid4().hex[:6]}"
    incomplete = None
    intact, intact_hits, weakened, hits = {}, {}, {}, {}
    try:
        # The baseline is part of the control: one that does not complete
        # is an INVALID verdict too.
        intact, intact_hits = run_probes_once(run, gated_shed, probes, rows, keys)
        create(run, name, "gated", t.wildcard_rules)
        weakened, hits = run_probes_once(run, name, probes, rows, keys)
    except (Exception, pytest.fail.Exception) as e:  # noqa: BLE001 - becomes the INVALID verdict
        incomplete = f"the control run did not complete: {e}"
    finally:
        try:
            delete(run, name)
        except (Exception, pytest.fail.Exception) as e:  # noqa: BLE001 - becomes the INVALID verdict
            incomplete = incomplete or f"the wildcard shed {name} was not deleted: {e}"
    if incomplete:
        control_incomplete(run, "wildcard", probes, incomplete)
    finish_control(run, G.evaluate_control("wildcard", probes, intact, intact_hits, weakened, hits))


# --- the end ---------------------------------------------------------------------


def test_zz_no_tripwire_heard_anything_but_the_suite(run, tripwires_live):
    hits = run.tripwire.hits()
    problems = VG.ledger_problems(TW.count_by_key(hits), hits, run.tripwire.host_addrs, run.tripwire.contacts,
                                  run.open_sources)
    assert not problems, f"tripwires heard more than the suite's own contacts: {problems}"
    print(f"{len(run.rows)} probe rows; {sum(r['result'].startswith('SKIP') for r in run.rows)} skipped")


def test_zz_open_still_pays_nothing(run, open_shed):
    problems = open_pays_nothing_problems(run, open_shed)
    assert not problems, problems
