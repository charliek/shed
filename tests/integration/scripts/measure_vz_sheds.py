"""Measure what an open VZ shed costs, and a gated one's create budget
(plan 044 criteria 3 and 9), on the Mac against a scratch server.

Creates N sheds one after another with `--network open` (v0.14.1 takes the
flag, so the same script runs against the release binary as a second
scratch server and against the branch), checks each is `open`, reads each
create's `timing: create` line from the server's log (`fixtures/timing.py`)
and the client's wall time, and prints the p50 of the create, `agent` and
`rootfs`. Every create must give all of them: a missing sample fails the
run. Then guest<->host throughput both ways with the last open shed: a sink
on the Mac (python3 from this run, bound to the vmnet gateway address the
guest routes through, read from the guest and checked to be a bridge
address of this Mac, at a high port; started detached in its own session,
pinned by pid, start time and argv, and stopped by that verified pid),
and `dd` with 1 MiB blocks over bash's /dev/tcp in the guest, `--streams`
connections at once. Both directions are timed on the Mac, from the first
accepted connection to the last one finished. With `--gated-rules` it then
makes N `gated` creates too and checks criterion 9 (gated `agent_p50` at
most the open one's plus 500 ms; a release server without the VZ fence
refuses them, so leave it out there).

The throughput tool is a python3 streaming sink and `dd`, not the spike's
Go `cmd/perf`: nothing new is built or copied into a guest, and it runs
unchanged against the release. It measures the same quantity (bytes moved
over the guest's NIC per second, one or more TCP streams); compare one run
against the spike's tool on the same Mac before relying on its absolute
numbers. Criterion 3 compares release against branch with the same tool.

Before anything is created the server is verified as one process
(`fixtures/serverid_mac.py`: the pid file under --private-root runs
--binary as `serve --config --config`, with this HOME, listening alone on
the ports, its state and socket directories those given, under the private
root). The Mac's load average is recorded before and after.

    cd tests/integration
    uv run python scripts/measure_vz_sheds.py --server NAME --private-root DIR --pidfile FILE \\
        --binary FILE --config FILE --state-dir DIR --socket-dir DIR --https-port N --ssh-port N \\
        --log-path FILE [--image base] [-n 10] [--mib 1024] [--streams 1] [--port 47390] \\
        [--gated-rules bypass] [--json out.json]

**Plan 045 (criteria 8 and 9, `fixtures/measure.py`).** With
`--branch-binary` and `--main-binary` (both under --private-root by their
real paths, different by sha256; --binary is the one the server runs now)
it copies each into a fresh directory of its own under the private root,
pinned by a descriptor (`fixtures/pinstage.py`: staged exclusively, checked
by digest there, renamed relative to it), and measures open creates
(create `total`, `agent`, wall) on each in turn, `--runs` rounds (at least
and by default 3), main first, restarting the server on the other build's
verified copy between runs (the copy checked by digest through the
descriptor; stop the verified pid, start the copy with the same config and
environment, verify it), checks each open create, untimed, for CA work and
a source request (the server's log), and judges criterion 8 (branch within 10% of main, create p50 and
agent_p50). With `--gate-credentials` (and `--gated-rules`, a rule set
allowing the credentials' hosts) it makes `-n` gated creates as the itest
user alice with gate credentials and `-n` without, in turn, the reference
source (`make provision-ref`) started for each, checks each sample's
credential state after it (`held` with, none without), and judges
criterion 9 (+1.5 s each, all must hold) on `agent_p50` (the plan's
threshold), `total` and the wall time, with the `delivery` phase beside
them (`agent` excludes delivery; a sample without it is no result). The
server needs the itest users (`auth.users`). `--json` is created at the
start, exclusively, in a directory of this user's own (an existing file is
refused). Either replaces the 044 runs (throughput and its gated
loop). Use builds without the gatetest tag.

    uv run python scripts/measure_vz_sheds.py ...the identity above... \\
        --branch-binary FILE --main-binary FILE [--runs 3] \\
        [--gate-credentials --gated-rules gatecred] [-n 10] [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fixtures import macproc as MP  # noqa: E402
from fixtures import measure as M  # noqa: E402
from fixtures import serverid as SID  # noqa: E402
from fixtures import serverid_mac as SM  # noqa: E402
from fixtures import vzgated as VG  # noqa: E402
from fixtures.measure import alternation, criterion8, criterion9, render_table  # noqa: E402,F401
from fixtures.server import LocalServer  # noqa: E402

# The Mac's sink: accepts STREAMS connections; `up` reads each to EOF, `down`
# sends NBYTES on each and waits for the guest to close. Writes RESULT (JSON)
# and exits; gives up after 300 s.
SINK_SOURCE = r'''
import json, socket, sys, threading, time
mode, addr, port, streams, nbytes, result = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((addr, port)); s.listen(streams); s.settimeout(300)
open(result + ".ready", "w").close()
rows, lock = [], threading.Lock()
def serve(c):
    c.settimeout(300)
    t0, n = time.monotonic(), 0
    if mode == "up":
        buf = bytearray(1 << 20)
        while True:
            k = c.recv_into(buf)
            if not k:
                break
            n += k
    else:
        chunk, left = memoryview(bytes(1 << 20)), nbytes
        while left > 0:
            k = min(left, len(chunk)); c.sendall(chunk[:k]); left -= k; n += k
        c.shutdown(socket.SHUT_WR)
        while c.recv(65536):
            pass
    with lock:
        rows.append((t0, time.monotonic(), n))
    c.close()
threads = []
for _ in range(streams):
    c, src = s.accept()
    t = threading.Thread(target=serve, args=(c,)); t.start(); threads.append(t)
for t in threads:
    t.join()
secs = max(r[1] for r in rows) - min(r[0] for r in rows)
with open(result + ".tmp", "w") as f:
    json.dump({"mode": mode, "bytes": [r[2] for r in rows], "seconds": secs, "src": src[0]}, f)
import os; os.rename(result + ".tmp", result)
'''


def loadavg() -> str:
    r = subprocess.run(["sysctl", "-n", "vm.loadavg"], capture_output=True, text=True, timeout=10)
    return r.stdout.strip()


def freemem() -> str:
    """The Mac's free memory (vm_stat: free, and free + inactive + speculative), for each run's record."""
    r = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=10)
    pages, size = {}, 4096
    for line in r.stdout.splitlines():
        if "page size of" in line:
            size = int(line.split("page size of")[1].split()[0])
        k, _, v = line.partition(":")
        if v.strip().rstrip(".").isdigit():
            pages[k.strip()] = int(v.strip().rstrip("."))
    gib = lambda n: n * size / 2**30  # noqa: E731
    f = pages.get("Pages free", 0)
    avail = f + pages.get("Pages inactive", 0) + pages.get("Pages speculative", 0)
    return f"free {gib(f):.1f} GiB, free+inactive+speculative {gib(avail):.1f} GiB"


def shed_mode(server: str, name: str) -> Optional[str]:
    r = subprocess.run(["shed", "-s", server, "--json", "list"], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"shed list: {r.stderr}")
    rec = next((s for s in json.loads(r.stdout) if s.get("name") == name), None)
    return rec.get("network_profile") if rec else None


def create(server: LocalServer, name: str, image: str, network: str, rules: str = "") -> dict:
    cmd = ["shed", "-s", server.name, "create", name, "--image", image, "--network", network]
    if rules:
        cmd += ["--rules", rules]
    offset = server._log_offset()
    t0 = time.monotonic()
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    wall = round((time.monotonic() - t0) * 1000)
    if r.returncode != 0:
        raise RuntimeError(f"create {name}: {r.stdout} {r.stderr}")
    t, _ = server._read_timing(name, offset)
    return {"name": name, "mode": shed_mode(server.name, name), "wall_ms": wall,
            "agent_ms": t.agent_ms if t else None, "rootfs_ms": t.rootfs_ms if t else None,
            "total_ms": t.total_ms if t else None}


def incomplete(creates: list[dict], network: str) -> list[str]:
    out = []
    for c in creates:
        out += c.get("problems") or []
        missing = [k for k in ("agent_ms", "rootfs_ms", "total_ms") if c.get(k) is None]
        if missing:
            out.append(f"{c['name']}: no {', '.join(missing)}")
        if c.get("mode") != network:
            out.append(f"{c['name']}: network {c.get('mode')!r}, not {network}")
    return out


def summary(creates: list[dict]) -> dict:
    return {f"{k}_p50": VG.p50([c[k] for c in creates if c.get(k) is not None])
            for k in ("wall_ms", "agent_ms", "rootfs_ms", "total_ms")}


def throughput(server: LocalServer, name: str, root: str, port: int, mib: int, streams: int, mode: str) -> dict:
    lease = VG.parse_lease(server.exec(name, ["bash", "-c", "d=$(ip -4 -o route show default | awk '{print $5; exit}'); "
                                              "echo NIC $d; ip -4 -o addr show dev $d; ip -4 route show default"]).stdout)
    gw = lease.router
    bridge = [a for a in VG.mac_addresses() if a.addr == gw]
    if not bridge or bridge[0].role != VG.ROLE_BRIDGE:
        raise RuntimeError(f"the guest's gateway {gw} is not a bridge address of this Mac ({bridge})")
    d = os.path.join(root, f"measure-{uuid.uuid4().hex[:12]}")
    os.mkdir(d, 0o700)
    prog, result = os.path.join(d, "sink.py"), os.path.join(d, "result")
    with open(prog, "w") as f:
        f.write(SINK_SOURCE)
    per = (mib << 20) // streams
    with open(os.path.join(d, "err"), "wb") as err:
        p = subprocess.Popen([sys.executable, prog, mode, gw, str(port), str(streams), str(per), result],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err,
                             start_new_session=True, close_fds=True)
    pinned = None
    try:
        for _ in range(50):
            if os.path.exists(result + ".ready"):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError(f"the sink is not ready: {Path(d, 'err').read_text()[-500:]}")
        seen = MP.read(p.pid)
        if prog not in seen.argv:
            raise RuntimeError(f"the sink pid {p.pid} runs {seen.argv}")
        pinned = seen
        tcp = f"/dev/tcp/{gw}/{port}"
        if mode == "up":
            one = f"dd if=/dev/zero bs=1M count={per >> 20} 2>/dev/null > {tcp}"
        else:
            one = f"dd of=/dev/null bs=1M 2>/dev/null < {tcp}"
        guest = f"for i in $(seq {streams}); do ( {one} ) & done; wait"
        g = server.exec(name, ["bash", "-c", guest], timeout=600)
        if g.returncode != 0:
            raise RuntimeError(f"guest {mode}: {g.stdout} {g.stderr}")
        for _ in range(300):
            if os.path.exists(result):
                break
            time.sleep(0.2)
        with open(result) as f:
            got = json.load(f)
        moved = sum(got["bytes"])
        if moved != per * streams:
            raise RuntimeError(f"{mode}: moved {moved} bytes, not {per * streams}")
        secs = got["seconds"]
        return {"mode": mode, "streams": streams, "bytes": moved, "seconds": round(secs, 3),
                "mib_per_s": round(moved / (1 << 20) / secs, 1), "gbit_per_s": round(moved * 8 / secs / 1e9, 2)}
    finally:
        if pinned is not None:
            if not MP.gone(pinned):
                MP.stop_verified(pinned, timeout=5)
        elif p.poll() is None:
            # Never verified: stop the direct child through its own handle.
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        subprocess.run(["rm", "-rf", "--", d], check=False)


def ca_key_exists(instance_dir: str, name: str) -> Optional[bool]:
    """Whether the shed's instance directory holds a gate CA key (None: it
    could not be checked)."""
    if not instance_dir:
        return None
    try:
        os.lstat(os.path.join(instance_dir, name, M.CA_KEY_FILE))
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return None


def open_rows(server: LocalServer, image: str, n: int, prefix: str, instance_dir: str = "") -> list[dict]:
    """n open creates, each deleted before the next (fail-loud). With
    instance_dir (criterion 8), each create is checked, untimed, for CA
    work and a source request (M.open_create_problems: its row's
    problems)."""
    rows = []
    for i in range(n):
        name = f"{prefix}-{i}"
        try:
            offset = server._log_offset()
            row = create(server, name, image, "open")
            row["delivery_ms"] = None
            if instance_dir:
                guest = M.guest_ca_exists(server, name)
                row["problems"] = M.open_create_problems(name, server._read_log_since(offset),
                                                         ca_key_exists(instance_dir, name), guest)
            rows.append(row)
            print(f"{name}: {row['mode']}, wall {row['wall_ms']} ms, agent {row['agent_ms']} ms, "
                  f"total {row['total_ms']} ms", file=sys.stderr)
        finally:
            server.delete(name, ignore_missing=True)
    return rows


def criterion8_run(server: LocalServer, args, expect, result: dict) -> list[str]:
    log = lambda m: print(m, file=sys.stderr)  # noqa: E731
    sw = M.VzSwitcher(args.server, expect, {"branch": args.branch_binary, "main": args.main_binary}, log=log)
    samples: dict[str, dict[str, list]] = {lab: {"agent_ms": [], "total_ms": [], "wall_ms": []} for lab in ("main", "branch")}
    table, runs, problems = [], [], []
    for i, label in enumerate(alternation(["main", "branch"], args.runs)):
        sw.switch(label)
        load, mem = loadavg(), freemem()
        log(f"run {i + 1} ({label}): load {load}; {mem}")
        rows = open_rows(server, args.image, args.n, M.unique_prefix(f"c8{label[0]}{i}"), sw.ident.instance_dir)
        problems += [f"run {i + 1} ({label}): {b}" for b in incomplete(rows, "open")]
        for k in samples[label]:
            samples[label][k] += [r[k] for r in rows if r.get(k) is not None]
        runs.append({"run": i + 1, "build": label, "load": load, "memory": mem, "creates": rows})
        table.append([i + 1, label, len(rows), M.p50([r["agent_ms"] for r in rows]), M.p50([r["total_ms"] for r in rows]),
                      M.p50([r["wall_ms"] for r in rows]), M.p50([r["rootfs_ms"] for r in rows]), load, mem])
    sw.switch("branch")
    rounds = M.rounds_problem(runs)
    if rounds:
        problems.append(f"criterion 8: {rounds}")
    print(render_table(["run", "build", "creates", "agent_p50", "total_p50", "wall_p50", "rootfs_p50", "load", "memory"],
                       table))
    verdicts = {}
    for metric in ("total_ms", "agent_ms"):
        ok, why = criterion8({lab: samples[lab][metric] for lab in samples}, "branch", "main")
        verdicts[metric] = {"ok": ok, "why": why}
        print(f"criterion 8 ({metric.replace('_ms', '')} p50): {why}")
        if not ok:
            problems.append(f"criterion 8 ({metric}): {why}")
    result["criterion8"] = {"runs": runs, "verdicts": verdicts}
    return problems


def criterion9_run(server: LocalServer, args, result: dict) -> list[str]:
    log = lambda m: print(m, file=sys.stderr)  # noqa: E731
    work = os.path.join(os.path.normpath(args.private_root), f"measure-gatecred-{uuid.uuid4().hex[:8]}")
    os.mkdir(work, 0o700)
    log(f"criterion 9: load {loadavg()}; {freemem()}")
    try:
        with M.CredsLegs(server, "vz", args.image, args.gated_rules, None, work, log=log) as legs:
            got = legs.run(args.n, M.unique_prefix("c9"))
        log(f"criterion 9 done: load {loadavg()}; {freemem()}")
    finally:
        subprocess.run(["rm", "-rf", "--", work], check=False)
    print(M.creds_table(got))
    ok, why, problems = M.judge_criterion9(got)
    print(f"criterion 9 (plan 045): {why}")
    result["criterion9_045"] = {"legs": got, "ok": ok, "why": why}
    return problems


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--server", required=True, help="the scratch ~/.shed/config.yaml entry of the server")
    ap.add_argument("--private-root", required=True)
    ap.add_argument("--pidfile", required=True)
    ap.add_argument("--binary", required=True, help="the shed-server the server runs (branch or release)")
    ap.add_argument("--config", required=True)
    ap.add_argument("--state-dir", required=True)
    ap.add_argument("--socket-dir", required=True)
    ap.add_argument("--https-port", type=int, required=True)
    ap.add_argument("--ssh-port", type=int, required=True)
    ap.add_argument("--log-path", required=True)
    ap.add_argument("--image", default="base")
    ap.add_argument("-n", type=int, default=10, help="creates per mode (default 10)")
    ap.add_argument("--mib", type=int, default=1024, help="MiB per throughput run (default 1024)")
    ap.add_argument("--streams", type=int, default=1, help="TCP streams per throughput run (default 1)")
    ap.add_argument("--port", type=int, default=47390, help="the sink's port (a high port)")
    ap.add_argument("--gated-rules", default="", help="also N gated creates with these rule sets (criterion 9)")
    ap.add_argument("--json", dest="json_path")
    ap.add_argument("--branch-binary", help="plan 045 criterion 8: the branch's shed-server (under --private-root)")
    ap.add_argument("--main-binary", help="criterion 8: current main's shed-server (under --private-root)")
    ap.add_argument("--runs", type=int, default=3, help="criterion 8: rounds of main then branch (default 3)")
    ap.add_argument("--gate-credentials", action="store_true", help="plan 045 criterion 9: gated creates with and "
                    "without gate credentials (as alice, the reference source started for each)")
    args = ap.parse_args(argv)
    if sys.platform != "darwin":
        ap.error("runs on the Mac (darwin) only")
    c8 = bool(args.branch_binary or args.main_binary)
    if c8 and not (args.branch_binary and args.main_binary) or c8 and args.runs < M.CRITERION8_MIN_ROUNDS:
        ap.error(f"criterion 8 needs --branch-binary and --main-binary, and --runs at least {M.CRITERION8_MIN_ROUNDS} "
                 "(three alternating rounds)")
    if args.gate_credentials and not args.gated_rules:
        ap.error("--gate-credentials needs --gated-rules (a rule set allowing the credentials' hosts)")
    if not 1024 < args.port < 65536 or args.n < 1 or args.streams < 1 or args.mib < args.streams \
            or args.mib % args.streams:
        ap.error("--port must be a high port, -n and --streams at least 1, --mib a multiple of --streams "
                 "(each stream moves whole MiB, the same count both ways)")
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
    root = os.path.normpath(args.private_root)
    bad = SM.root_problem(os.path.realpath(root), os.path.realpath(SM.account_home())) or SM.cli_dir_problem(root)
    if bad:
        print(f"refused, nothing is read or created: {bad}", file=sys.stderr)
        return 2
    expect = SM.Expect(private_root=root, pid_file=args.pidfile, binary=args.binary, config=args.config,
                       https_port=args.https_port, ssh_port=args.ssh_port, state_dir=os.path.normpath(args.state_dir),
                       socket_dir=os.path.normpath(args.socket_dir), log_path=args.log_path,
                       cli_entry=SID.cli_entry(args.server) or {})
    if c8:
        builds = {"branch": args.branch_binary, "main": args.main_binary}
        bad = M.vz_builds_problem(builds, root, {lab: M.file_sha256(os.path.realpath(b)) for lab, b in builds.items()})
        if bad:
            print(f"refused, nothing is read or created: {bad}", file=sys.stderr)
            return 2
    try:
        ident = SM.verify(expect, tuple(b for b in (args.binary, args.branch_binary, args.main_binary) if b))
    except (ValueError, OSError) as e:
        print(f"the server cannot be verified, so nothing is created: {e}", file=sys.stderr)
        return 2
    server = LocalServer(name=args.server, backend="vz", log_path=Path(args.log_path))
    if not server.available():
        print(f"{args.server} does not answer", file=sys.stderr)
        return 2
    version = server.server_version()
    print(f"server {args.server}: pid {ident.pid}, {ident.exe}, {version}", file=sys.stderr)
    if c8 or args.gate_credentials:
        result45: dict = {"server": args.server, "image": args.image, "n": args.n, "load_before": loadavg()}
        problems: list[str] = []
        try:
            if c8:
                problems += criterion8_run(server, args, expect, result45)
            if args.gate_credentials:
                problems += criterion9_run(server, args, result45)
        except (RuntimeError, ValueError) as e:
            problems.append(f"stopped: {e}")
        result45.update(load_after=loadavg(), complete=not problems, problems=problems)
        if report is not None:
            json.dump(result45, report, indent=2)
        for p in problems:
            print(f"PROBLEM: {p}", file=sys.stderr)
        return 1 if problems else 0
    result: dict = {"server": args.server, "version": version, "binary": ident.exe, "image": args.image, "n": args.n,
                    "load_before": loadavg()}
    prefix = f"measure-vz-{uuid.uuid4().hex[:6]}"
    names: list[str] = []
    bad: list[str] = []
    try:
        for network, rules in (("open", ""), ("gated", args.gated_rules)):
            if network == "gated" and not rules:
                continue
            creates = []
            for i in range(args.n):
                name = f"{prefix}-{network[0]}{i}"
                names.append(name)
                row = create(server, name, args.image, network, rules)
                creates.append(row)
                print(f"{name}: {row['mode']}, wall {row['wall_ms']} ms, agent {row['agent_ms']} ms, "
                      f"rootfs {row['rootfs_ms']} ms, total {row['total_ms']} ms", file=sys.stderr)
                if row["mode"] != network:
                    break
                if i < args.n - 1 or network != "open":
                    # Fail-loud between samples: a shed left running would
                    # share the Mac with the next create.
                    server.delete(name)
            problems = incomplete(creates, network)
            bad += problems
            result[network] = {"creates": creates, **summary(creates)}
            if network == "open" and not problems:
                keep = names[-1]
                result["throughput"] = [throughput(server, keep, root, args.port, args.mib, args.streams, m)
                                        for m in ("up", "down")]
                server.delete(keep)
    finally:
        for name in names:
            server.delete(name, ignore_missing=True)
    result["load_after"] = loadavg()
    if "gated" in result and "open" in result and not bad:
        o, g = result["open"]["agent_ms_p50"], result["gated"]["agent_ms_p50"]
        result["criterion9"] = {"open_agent_p50": o, "gated_agent_p50": g, "budget_ms": 500, "ok": g <= o + 500}
    result.update(complete=not bad, problems=bad)
    if report is not None:
        json.dump(result, report, indent=2)
    if bad:
        print("incomplete run, no result: " + "; ".join(bad), file=sys.stderr)
        return 1
    print(f"server {args.server} ({version}), load {result['load_before']} -> {result['load_after']}")
    for network in ("open", "gated"):
        if network in result:
            r = result[network]
            print(f"{network}: {len(r['creates'])} creates: wall_p50 {r['wall_ms_p50']} ms, agent_p50 {r['agent_ms_p50']} ms, "
                  f"rootfs_p50 {r['rootfs_ms_p50']} ms, total_p50 {r['total_ms_p50']} ms")
    for t in result.get("throughput", []):
        print(f"{t['mode']:>4}: {t['bytes'] >> 20} MiB over {t['streams']} stream(s) in {t['seconds']} s = "
              f"{t['mib_per_s']} MiB/s ({t['gbit_per_s']} Gbit/s)")
    if "criterion9" in result:
        c = result["criterion9"]
        print(f"criterion 9: gated agent_p50 {c['gated_agent_p50']} ms vs open {c['open_agent_p50']} ms + 500: "
              f"{'ok' if c['ok'] else 'OVER BUDGET'}")
        return 0 if c["ok"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
