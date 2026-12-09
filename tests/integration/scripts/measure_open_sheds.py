"""Measure what an open shed costs (plan 043 §6, "Open sheds pay nothing").

Creates N sheds one after another with `--network open` (a flag v0.13.0
already takes, so the same script runs against the release), checks each
one is `open`, reads each create's `timing: create` line from the server's
log file (the suite's timing parser), and prints the p50 of `agent`,
`rootfs` and the whole create. Every create must give all three: a missing
sample fails the run. Then one throughput run each way between an open guest
and the host: a listener on the host (python3, as the SSH user, on the
address the guest routes through, at a high port) takes or sends a fixed
number of bytes, and bash's /dev/tcp in the guest sends or reads them. Up is
timed on the host (first byte to end), down in the guest. Run it against
the release, then against the branch, with the same arguments.

Before anything is created the server is verified as one process with the
bypass suite's identity inputs (`fixtures/serverid.py`): the pid from
--pidfile, under --private-root, runs a `shed-server` binary with --config,
that config names --table, --bridge, --gateway, the ports and state, socket
and instance directories under --private-root, those ports are that pid's,
and the CLI entry's API and SSH hosts are that host. The host listener is
pinned at launch and stopped through a pidfd. The log is the file
--log-path names; there is no fallback to a system journal.

    cd tests/integration
    uv run python scripts/measure_open_sheds.py --server NAME --host SSH_HOST \\
        --log-path FILE --config FILE --pidfile FILE --private-root DIR \\
        --table shed_NAME --bridge BRIDGE --gateway ADDR --https-port N --ssh-port N \\
        [--image base] [-n 10] [--mib 512] [--port 47390] [--json out.json]

**Plan 045 (criteria 8 and 9, `fixtures/measure.py`).** With `--branch-dir`
and `--main-dir` (directories on the host, each holding a build's
`shed-server` and `shed-gate`), `--install-dir` (where the launcher runs
them from) and `--launcher`, it measures open creates (create `total`,
`agent`, wall) on each build in turn, `--runs` rounds (at least and by
default 3), main first, switching the server between them (stop the verified pid,
install the build through a pinned descriptor of the install directory
(`fixtures/pinstage.py`: each binary staged exclusively, checked by digest
there, then renamed relative to the descriptor), start through the
launcher, verify the running binary by sha256). Each open create is also
checked, untimed, for CA work (a gate CA key in its instance directory, the
CA in the guest) and a source request (the server's log): either is a
problem. The install directory must be the verified scratch server's own
(its running binary's directory, under --private-root by its real path,
no destination a link out), checked on the host before anything is
stopped; both binaries of both builds are hashed at the start, before
each switch and, with the installed copies, after it. It judges criterion 8 (branch within 10% of main, create p50 and
agent_p50). With `--gate-credentials` and `--gated-rules` (a rule set
allowing the credentials' hosts) it then makes `-n` gated creates as the
itest user alice with gate credentials and `-n` without, in turn, the
reference source (`make provision-ref`) started for each, checks each
sample's credential state after it (`held` with, none without), and judges
criterion 9 (+1.5 s each, all must hold) on `agent_p50` (the plan's
threshold), `total` and the wall time, with the `delivery` phase beside
them (a sample without its `delivery` phase is no result). The server
needs the itest users (`auth.users`). Either skips the throughput run. Use
builds without the gatetest tag. `--json` is created at the start,
exclusively, in a directory of this user's own (an existing file is
refused).

    uv run python scripts/measure_open_sheds.py ...the identity above... \\
        --branch-dir DIR --main-dir DIR --install-dir DIR --launcher FILE [--runs 3] \\
        [--gate-credentials --gated-rules gatecred] [-n 10] [--json out.json]
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shlex
import statistics
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fixtures import measure as M  # noqa: E402
from fixtures import serverid as SID  # noqa: E402
from fixtures import tripwire as TW  # noqa: E402
from fixtures.measure import alternation, criterion8, render_table  # noqa: E402,F401
from fixtures.server import RemoteServer  # noqa: E402

# One connection, on the host: `up` reads until EOF and reports bytes and
# seconds from the first byte; `down` sends N zero bytes. Writes the result
# to RESULT and exits; gives up after 120 s.
HOST_LISTENER = r'''
import json, socket, sys, time
mode, addr, port, nbytes, result = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((addr, port)); s.listen(1); s.settimeout(120)
open(result + ".ready", "w").close()
c, src = s.accept(); c.settimeout(120)
got, first, buf = 0, None, bytearray(1 << 20)
if mode == "up":
    while True:
        n = c.recv_into(buf)
        if not n:
            break
        if first is None:
            first = time.monotonic()
        got += n
    secs = time.monotonic() - (first or time.monotonic())
else:
    chunk = bytes(1 << 20); left = nbytes; t0 = time.monotonic()
    while left > 0:
        c.sendall(chunk[:min(left, len(chunk))]); left -= min(left, len(chunk))
    got, secs = nbytes, time.monotonic() - t0
    c.shutdown(socket.SHUT_WR)
    c.recv(1)
c.close()
json.dump({"mode": mode, "bytes": got, "seconds": secs, "src": src[0]}, open(result, "w"))
'''

LISTENER_DIR_RE = re.compile(r"/tmp/shed-measure-[0-9a-f]{12}")


def p50(values: list[int]) -> Optional[float]:
    return statistics.median(values) if values else None


def listener_dir() -> str:
    return f"/tmp/shed-measure-{uuid.uuid4().hex[:12]}"


def start_listener_command(d: str, mode: str, addr: str, port: int, nbytes: int) -> str:
    """The host command that starts the listener detached and records its
    pid in d/pid."""
    if not LISTENER_DIR_RE.fullmatch(d):
        raise ValueError(f"listener directory {d!r}")
    prog = base64.b64encode(HOST_LISTENER.encode()).decode()
    q = shlex.quote
    return (f"set -e; umask 077; mkdir {q(d)}; echo {prog} | base64 -d > {q(d)}/l.py; "
            f"setsid nohup python3 {q(d)}/l.py {q(mode)} {q(addr)} {int(port)} {int(nbytes)} {q(d)}/result "
            f"> {q(d)}/err 2>&1 < /dev/null & echo $! > {q(d)}/pid")


def cleanup_command(d: str, pin: Optional[tuple[int, int]]) -> str:
    """The host command that stops the listener in d (the process pinned
    when it became ready, through a pidfd: TW.pidfd_stop_command), removes
    d, and fails when d is still there. Unpinned, nothing is signalled (the
    listener ends after its one connection or its timeout)."""
    if not LISTENER_DIR_RE.fullmatch(d):
        raise ValueError(f"listener directory {d!r}")
    q = shlex.quote
    stop = TW.pidfd_stop_command(pin, f"{d}/l.py") + "; " if pin else ""
    return f"{stop}rm -rf {q(d)}; test ! -e {q(d)}"


def guest_gateway(server: RemoteServer, name: str) -> str:
    r = server.exec(name, ["bash", "-c", "ip -4 route show default | awk '{print $3; exit}'"])
    gw = r.stdout.strip()
    if r.returncode != 0 or not gw:
        raise RuntimeError(f"cannot read the guest's gateway: {r.stdout} {r.stderr}")
    return gw


def throughput(server: RemoteServer, name: str, gw: str, port: int, nbytes: int, mode: str) -> dict:
    d = listener_dir()
    failed, pin = True, None
    try:
        r = server.ssh_run(start_listener_command(d, mode, gw, port, nbytes))
        if r.returncode != 0:
            raise RuntimeError(f"host listener: {r.stderr}")
        # The pid file is written as the listener starts: its command line
        # can read empty while it execs, so the pin is retried briefly.
        pin = None
        for _ in range(20):
            pin = TW.parse_pin(server.ssh_run(TW.pin_program_command(d, f"{d}/l.py")).stdout)
            if pin is not None:
                break
            time.sleep(0.1)
        if pin is None:
            raise RuntimeError(f"cannot pin the host listener in {d}")
        for _ in range(50):
            if server.ssh_run(f"test -e {d}/result.ready").returncode == 0:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError(f"host listener not ready: {server.ssh_run(f'cat {d}/err').stdout}")
        if mode == "up":
            guest = f"head -c {nbytes} /dev/zero > /dev/tcp/{gw}/{port}"
        else:
            guest = (f"t0=$(date +%s%N); n=$(cat < /dev/tcp/{gw}/{port} | wc -c); t1=$(date +%s%N); "
                     f"echo $n $(( (t1 - t0) / 1000 ))")
        g = server.exec(name, ["bash", "-c", guest], timeout=300)
        if g.returncode != 0:
            raise RuntimeError(f"guest {mode}: {g.stdout} {g.stderr}")
        host = {}
        for _ in range(100):
            out = server.ssh_run(f"cat {d}/result 2>/dev/null").stdout
            if out.strip():
                host = json.loads(out)
                break
            time.sleep(0.2)
        if mode == "up":
            nb, secs = host.get("bytes", 0), host.get("seconds", 0.0)
        else:
            n, us = g.stdout.split()
            nb, secs = int(n), int(us) / 1e6
        if nb != nbytes:
            raise RuntimeError(f"{mode}: moved {nb} bytes, not {nbytes}")
        failed = False
        return {"mode": mode, "bytes": nb, "seconds": round(secs, 3), "mib_per_s": round(nb / (1 << 20) / secs, 1) if secs else None}
    finally:
        c = server.ssh_run(cleanup_command(d, pin))
        if c.returncode != 0:
            msg = f"cleaning up the host listener in {d} failed: {c.stdout} {c.stderr}"
            if not failed:
                raise RuntimeError(msg)
            print(msg, file=sys.stderr)


def shed_mode(name: str, server_name: str) -> Optional[str]:
    r = subprocess.run(["shed", "-s", server_name, "--json", "list"], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"shed list: {r.stderr}")
    rec = next((s for s in json.loads(r.stdout) if s.get("name") == name), None)
    return rec.get("network_profile") if rec else None


def incomplete(creates: list[dict]) -> list[str]:
    """The creates missing a timing sample, or not open, or (criterion 8)
    that did CA work or sent a source request."""
    out = []
    for c in creates:
        out += c.get("problems") or []
        missing = [k for k in ("agent_ms", "rootfs_ms", "total_ms") if c.get(k) is None]
        if missing:
            out.append(f"{c['name']}: no {', '.join(missing)}")
        if c.get("mode") != "open":
            out.append(f"{c['name']}: network {c.get('mode')!r}, not open")
    return out


def ca_key_exists(server: RemoteServer, instance_dir: str, name: str) -> Optional[bool]:
    """Whether the shed's instance directory holds a gate CA key (None: it
    could not be checked)."""
    if not instance_dir:
        return None
    path = os.path.join(instance_dir, name, M.CA_KEY_FILE)
    r = server.ssh_run(f"if sudo -n test -e {shlex.quote(path)}; then echo CA-YES; else echo CA-NO; fi")
    out = r.stdout.split() if r.returncode == 0 else []
    return True if "CA-YES" in out else False if "CA-NO" in out else None


def open_rows(server: RemoteServer, image: str, n: int, prefix: str, instance_dir: str = "") -> list[dict]:
    """n open creates, one after another, each deleted before the next
    (fail-loud between samples: a shed left running would share the host
    with the next create). With instance_dir (criterion 8), each create is
    checked, untimed, for CA work and a source request
    (M.open_create_problems: its row's problems)."""
    rows = []
    for i in range(n):
        name = f"{prefix}-{i}"
        try:
            offset = server._log_offset()
            t0 = time.monotonic()
            handle = server.create(name, image=image, network="open", timeout=300)
            wall = round((time.monotonic() - t0) * 1000)
            row = M.row_of(name, handle.timings, wall, shed_mode(name, server.name))
            if instance_dir:
                guest = M.guest_ca_exists(server, name)
                row["problems"] = M.open_create_problems(name, server._read_log_since(offset),
                                                         ca_key_exists(server, instance_dir, name), guest)
            rows.append(row)
            print(f"{name}: {row['mode']}, wall {wall} ms, agent {row['agent_ms']} ms, total {row['total_ms']} ms",
                  file=sys.stderr)
        finally:
            server.delete(name, ignore_missing=True)
    return rows


def host_load(server: RemoteServer) -> dict:
    """The host's load average and free memory (/proc/loadavg, /proc/meminfo), recorded beside each
    run so a noisy host shows in the table."""
    r = server.ssh_run("cat /proc/loadavg; grep -E '^(MemFree|MemAvailable):' /proc/meminfo")
    out: dict = {}
    lines = r.stdout.splitlines() if r.returncode == 0 else []
    if lines:
        f = lines[0].split()
        if len(f) >= 3:
            out["load1"], out["load5"], out["load15"] = (float(x) for x in f[:3])
    for line in lines[1:]:
        k, _, v = line.partition(":")
        if v.strip().endswith("kB"):
            out[k.strip().lower() + "_mib"] = int(v.split()[0]) // 1024
    return out


def criterion8_run(server: RemoteServer, args, src, expect, result: dict) -> list[str]:
    """The alternating open-create runs; their table and verdict. Returns
    the problems (an incomplete run, or the criterion missed)."""
    log = lambda m: print(m, file=sys.stderr)  # noqa: E731
    sw = M.FcSwitcher(server, src, expect, args.launcher, args.install_dir,
                      {"branch": args.branch_dir, "main": args.main_dir}, log=log)
    samples: dict[str, dict[str, list]] = {lab: {"agent_ms": [], "total_ms": [], "wall_ms": []} for lab in ("main", "branch")}
    table, runs, problems = [], [], []
    for i, label in enumerate(alternation(["main", "branch"], args.runs)):
        sw.switch(label)
        before = host_load(server)
        rows = open_rows(server, args.image, args.n, M.unique_prefix(f"c8{label[0]}{i}"), sw.ident.instance_dir)
        after = host_load(server)
        bad = incomplete(rows)
        problems += [f"run {i + 1} ({label}): {b}" for b in bad]
        for k in samples[label]:
            samples[label][k] += [r[k] for r in rows if r.get(k) is not None]
        runs.append({"run": i + 1, "build": label, "creates": rows, "host_before": before, "host_after": after})
        table.append([i + 1, label, len(rows), M.p50([r["agent_ms"] for r in rows]), M.p50([r["total_ms"] for r in rows]),
                      M.p50([r["wall_ms"] for r in rows]), M.p50([r["rootfs_ms"] for r in rows]),
                      before.get("load1"), after.get("load1"), before.get("memavailable_mib"), after.get("memavailable_mib")])
    sw.switch("branch")
    rounds = M.rounds_problem(runs)
    if rounds:
        problems.append(f"criterion 8: {rounds}")
    print(render_table(["run", "build", "creates", "agent_p50", "total_p50", "wall_p50", "rootfs_p50", "load1_before",
                        "load1_after", "memavail_mib_before", "memavail_mib_after"], table))
    verdicts = {}
    for metric in ("total_ms", "agent_ms"):
        ok, why = criterion8({lab: samples[lab][metric] for lab in samples}, "branch", "main")
        verdicts[metric] = {"ok": ok, "why": why}
        print(f"criterion 8 ({metric.replace('_ms', '')} p50): {why}")
        if not ok:
            problems.append(f"criterion 8 ({metric}): {why}")
    result["criterion8"] = {"runs": runs, "verdicts": verdicts, "digests": sw.digests}
    return problems


def criterion9_run(server: RemoteServer, args, result: dict) -> list[str]:
    import tempfile

    log = lambda m: print(m, file=sys.stderr)  # noqa: E731
    with tempfile.TemporaryDirectory(prefix="measure-gatecred-") as work:
        os.chmod(work, 0o700)
        before = host_load(server)
        with M.CredsLegs(server, "fc", args.image, args.gated_rules, args.host, work, log=log) as legs:
            got = legs.run(args.n, M.unique_prefix("c9"))
        after = host_load(server)
    print(M.creds_table(got))
    print(f"host load before {before}, after {after}")
    ok, why, problems = M.judge_criterion9(got)
    print(f"criterion 9: {why}")
    result["criterion9"] = {"legs": got, "ok": ok, "why": why, "host_before": before, "host_after": after}
    return problems


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--server", required=True, help="~/.shed/config.yaml entry of the server")
    ap.add_argument("--host", required=True, help="SSH host of that server (its log, the host listener)")
    ap.add_argument("--log-path", required=True, help="the server's log file on the host")
    SID.add_identity_args(ap)
    ap.add_argument("--image", default="base")
    ap.add_argument("-n", type=int, default=10, help="open-shed creates (default 10)")
    ap.add_argument("--mib", type=int, default=512, help="MiB per throughput run (default 512)")
    ap.add_argument("--port", type=int, default=47390, help="the host listener's port (a high port)")
    ap.add_argument("--json", dest="json_path")
    ap.add_argument("--branch-dir", help="plan 045 criterion 8: the branch's build on the host (shed-server, shed-gate)")
    ap.add_argument("--main-dir", help="criterion 8: current main's build on the host")
    ap.add_argument("--install-dir", help="criterion 8: the directory the launcher runs shed-server from")
    ap.add_argument("--launcher", help="criterion 8: the third server's launcher (sudo -n <launcher> <config>)")
    ap.add_argument("--runs", type=int, default=3, help="criterion 8: rounds of main then branch (default 3)")
    ap.add_argument("--gate-credentials", action="store_true", help="plan 045 criterion 9: gated creates with and "
                    "without gate credentials (as alice, the reference source started for each)")
    ap.add_argument("--gated-rules", default="", help="criterion 9: the gated sheds' rule set(s)")
    args = ap.parse_args(argv)
    if not 1024 < args.port < 65536:
        ap.error("--port must be a high port")
    if args.n < 1:
        ap.error("-n must be at least 1")
    c8 = any((args.branch_dir, args.main_dir, args.install_dir, args.launcher))
    if c8 and not all((args.branch_dir, args.main_dir, args.install_dir, args.launcher)):
        ap.error("criterion 8 needs --branch-dir, --main-dir, --install-dir and --launcher")
    if c8 and args.runs < M.CRITERION8_MIN_ROUNDS:
        ap.error(f"--runs must be at least {M.CRITERION8_MIN_ROUNDS} (criterion 8 is three alternating rounds)")
    if args.gate_credentials and not args.gated_rules:
        ap.error("--gate-credentials needs --gated-rules (a rule set allowing the credentials' hosts)")

    try:
        report = M.open_report(args.json_path)
    except ValueError as e:
        print(f"refused, nothing is read or created: --json: {e}", file=sys.stderr)
        return 2
    try:
        return run(args, c8, report)
    finally:
        if report is not None:
            report.close()


def run(args, c8: bool, report) -> int:
    server = RemoteServer(ssh_host=args.host, name=args.server, backend="firecracker", remote_log_path=args.log_path)
    entry = SID.cli_entry(args.server)
    if entry is None:
        print(f"~/.shed/config.yaml has no entry {args.server!r}", file=sys.stderr)
        return 2
    try:
        src, expect = SID.expect_from_args(args, args.host, entry)
    except ValueError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    try:
        ident = SID.fetch(server.ssh_run, src, expect)
    except ValueError as e:
        print(f"the server cannot be verified, so nothing is created: {e}", file=sys.stderr)
        return 2
    if not server.available():
        print(f"{args.server} on {args.host} is not reachable", file=sys.stderr)
        return 2
    version = server.server_version()
    print(f"server {args.server}: pid {ident.pid}, {ident.exe}, {version}", file=sys.stderr)
    if c8 or args.gate_credentials:
        result45: dict = {"server": args.server, "image": args.image, "n": args.n}
        problems: list[str] = []
        try:
            if c8:
                problems += criterion8_run(server, args, src, expect, result45)
            if args.gate_credentials:
                problems += criterion9_run(server, args, result45)
        except (RuntimeError, ValueError) as e:
            problems.append(f"stopped: {e}")
        result45.update(complete=not problems, problems=problems)
        if report is not None:
            json.dump(result45, report, indent=2)
        for p in problems:
            print(f"PROBLEM: {p}", file=sys.stderr)
        return 1 if problems else 0
    prefix = f"measure-open-{uuid.uuid4().hex[:6]}"
    agent, rootfs, total, creates, names = [], [], [], [], []
    result: dict = {"server": args.server, "version": version, "image": args.image, "n": args.n, "pid": ident.pid}
    try:
        for i in range(args.n):
            name = f"{prefix}-{i}"
            names.append(name)
            handle = server.create(name, image=args.image, network="open", timeout=300)
            t = handle.timings
            row = {"name": name, "mode": shed_mode(name, args.server), "agent_ms": t.agent_ms if t else None,
                   "rootfs_ms": t.rootfs_ms if t else None, "total_ms": t.total_ms if t else None}
            creates.append(row)
            print(f"{name}: {row['mode']}, agent {row['agent_ms']} ms, rootfs {row['rootfs_ms']} ms, total {row['total_ms']} ms",
                  file=sys.stderr)
            for key, acc in (("agent_ms", agent), ("rootfs_ms", rootfs), ("total_ms", total)):
                if row[key] is not None:
                    acc.append(row[key])
            if row["mode"] != "open":
                break
            if i < args.n - 1:
                server.delete(name, ignore_missing=True)
        bad = incomplete(creates)
        if not bad:
            keep = names[-1]
            gw = guest_gateway(server, keep)
            nbytes = args.mib << 20
            result["throughput"] = [throughput(server, keep, gw, args.port, nbytes, m) for m in ("up", "down")]
    finally:
        for name in names:
            server.delete(name, ignore_missing=True)
    bad = incomplete(creates)
    result.update(creates=creates, agent_p50_ms=p50(agent), rootfs_p50_ms=p50(rootfs), total_p50_ms=p50(total),
                  complete=not bad, problems=bad)
    if report is not None:
        json.dump(result, report, indent=2)
    if bad:
        print("incomplete run, no result: " + "; ".join(bad), file=sys.stderr)
        return 1
    print(f"server {args.server} ({version}), {len(creates)}/{args.n} open creates, every one timed")
    print(f"agent_p50 {result['agent_p50_ms']} ms, rootfs_p50 {result['rootfs_p50_ms']} ms, total_p50 {result['total_p50_ms']} ms")
    for t in result["throughput"]:
        print(f"{t['mode']:>4}: {t['bytes'] >> 20} MiB in {t['seconds']} s = {t['mib_per_s']} MiB/s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
