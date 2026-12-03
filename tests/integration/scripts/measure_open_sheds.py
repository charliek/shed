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
"""

from __future__ import annotations

import argparse
import base64
import json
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

from fixtures import serverid as SID  # noqa: E402
from fixtures import tripwire as TW  # noqa: E402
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
    """The creates missing a timing sample, or not open."""
    out = []
    for c in creates:
        missing = [k for k in ("agent_ms", "rootfs_ms", "total_ms") if c.get(k) is None]
        if missing:
            out.append(f"{c['name']}: no {', '.join(missing)}")
        if c.get("mode") != "open":
            out.append(f"{c['name']}: network {c.get('mode')!r}, not open")
    return out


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
    args = ap.parse_args(argv)
    if not 1024 < args.port < 65536:
        ap.error("--port must be a high port")
    if args.n < 1:
        ap.error("-n must be at least 1")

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
    if args.json_path:
        with open(args.json_path, "w") as f:
            json.dump(result, f, indent=2)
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
