"""Network modes (`open`, `isolated`, `none`; `gated` without rule sets) on a
Firecracker server.

Firecracker only, against the FC dev server by default, which runs mtls: its
committed config carries the `itest` service client with no `network:` in its
policy (so its sheds are isolated by default). Every value that ties the test
to that server (its table, gateway, bridge, ports, paths, image and how to
stop and start it) comes from the environment, so it runs against another
Firecracker server on the same host too: `fixtures/netpol.py` lists the
variables and their defaults.

What it shows, live, from inside real guests (probes are
`timeout 5 bash -c 'exec 3<>/dev/tcp/HOST/PORT'`, and `curl` for a source
address): an isolated shed reaches the internet and resolves names, and cannot
reach the gateway's ports (the dev server's SSH and HTTPS), the host's LAN and
tailnet addresses, cloud metadata, or another shed; a second address it adds
to its NIC gets nowhere; an open shed next to it is unchanged; the service
client's shed is isolated without asking. On the host, `nft` shows the
server's tables with exactly the guarded addresses; stopping the server
(`SHED_NETPOL_STOP_CMD`) removes only those two tables (the bridge, the NAT
rule and the FORWARD rules compare equal), and starting it
(`SHED_NETPOL_START_CMD`) rebuilds them from metadata; a table deleted by hand
is back within 40 s with only isolated sheds (the watch, logged); the tables
are gone once the last guarded shed is deleted.

A `none` shed reaches nothing (the internet, DNS, the gateway, the LAN,
another shed) while `shed exec` and `shed console` still work; a deleted
table is back within five seconds, and a connection the guest opened in the
gap is dead afterwards (when a probe connects inside a gap at all; see that
case); the server lists `gated` among its modes, and a create with
`--network gated` on a server with no `network.default_rules` (the dev
server's config) is refused before anything is made (400
NETWORK_RULES_REQUIRED: naming rule sets on create is the next milestone's).

The rule set itself is proven first, as root inside network namespaces, by
`make test-netns-remote`.

Run: `make build && make dev-server-restart-fc &&
make test-integration-dev-fc PYTEST_ARGS="test_network_profiles.py"`.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import shlex
import ssl
import subprocess
import time
import uuid
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import pytest
import yaml

from fixtures.compute import run_with_tty
from fixtures.netpol import (
    GAP_PROBE,
    SHED_SERVER_PIDS_COMMAND,
    lan_pick_command,
    listener_pid_command,
    ownership_problem,
    parse_listener_pid,
    parse_shed_server_pids,
    reapply_wait,
    stop_check_problem,
    target_from_env,
)
from fixtures.tlsclient import fingerprint, server_cert_pem

# No auth-mode gate: the FC dev server is always mtls, and `_load_entry`
# skips cleanly when the dev entry has no mtls client certificate.

T = target_from_env()
DEV_BIN, DEV_CONFIG, DEV_LOG = T.bin_path, T.config_path, T.log_path
TABLE = T.table
GATEWAY = T.gateway
BRIDGE = T.bridge
DEV_SSH_PORT, DEV_HTTPS_PORT = T.ssh_port, T.https_port
SPOOF_IP = T.spoof_ip  # a bridge address no shed holds (checked below)
IMAGE = T.image
CLIENT, PREFIX = "itest", "itest-svc-"
CREATE_TIMEOUT = 300


class Pinned:
    """An HTTPS client with a client certificate, trusting exactly the pinned
    server certificate."""

    def __init__(self, host: str, port: int, pin: str, cert_file: str, key_file: str) -> None:
        self.host, self.port = host, port
        pem = server_cert_pem(host, port)
        assert fingerprint(pem) == pin, "the dev server's certificate does not match the pin"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.load_verify_locations(cadata=pem)
        ctx.load_cert_chain(cert_file, key_file)
        self.ctx = ctx

    def request(self, method: str, path: str, body: Optional[dict] = None, timeout: float = 60) -> tuple[int, dict | None]:
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)
        try:
            data = json.dumps(body).encode() if body is not None else None
            headers = {"Content-Type": "application/json"} if data is not None else {}
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw.strip() else None)
        finally:
            conn.close()


def shed(server, *args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["shed", "-s", server.name, *args], capture_output=True, text=True, timeout=timeout)


def reach(server, name: str, host: str, port: int) -> bool:
    """Whether a TCP connection from inside shed `name` to host:port opens."""
    r = server.exec(name, ["bash", "-c", f"timeout 5 bash -c 'exec 3<>/dev/tcp/{host}/{port}'"], timeout=60)
    return r.returncode == 0


def https_from(server, name: str, source: Optional[str] = None) -> bool:
    """Whether `curl https://example.com` from shed `name` (optionally bound
    to source) completes."""
    argv = ["curl", "-sS", "-o", "/dev/null", "-m", "8"]
    if source:
        argv += ["--interface", source]
    r = server.exec(name, argv + ["https://example.com"], timeout=60)
    return r.returncode == 0


def host_run(server, command: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return server.ssh_run(command, timeout=timeout)


def guarded_ips(server) -> Optional[set[str]]:
    """The server's guarded4 set on its host, or None when its table is gone."""
    r = host_run(server, f"sudo -n nft -j list set inet {TABLE} guarded4")
    if r.returncode != 0:
        return None
    for item in json.loads(r.stdout)["nftables"]:
        if "set" in item:
            return set(item["set"].get("elem", []))
    return set()


def require_own_table(server, shed_name: str) -> None:
    """Skip, before a case deletes a table or stops a server, unless the
    configured table is the one guarding `shed_name` (just created by this
    module) on the configured bridge: the table name and the SSH target are
    separate settings, and a mismatch would reach another server's table."""
    r = host_run(server, f"sudo -n nft list table bridge {TABLE}")
    problem = ownership_problem(r.stdout if r.returncode == 0 else "", guarded_ips(server), TABLE, BRIDGE, shed_ip(server, shed_name))
    if problem:
        pytest.skip(f"not deleting or stopping anything: {problem} (check SHED_NETPOL_TABLE and SHED_NETPOL_BRIDGE against the server under test)")


def tables(server) -> set[str]:
    r = host_run(server, "sudo -n nft list tables")
    assert r.returncode == 0, r.stderr
    return set(line.strip() for line in r.stdout.splitlines() if line.strip())


def shared_host_state(server) -> str:
    """The shared bridge, NAT and FORWARD state no step may change."""
    r = host_run(
        server,
        # The bridge's existence, kind and address (not its carrier flags,
        # which follow the TAPs on it).
        f"ip -d -o link show {BRIDGE} | grep -o '{BRIDGE}: \\|bridge '; ip -4 -o addr show dev {BRIDGE} | awk '{{print $4}}'; "
        "sudo -n iptables -t nat -S POSTROUTING; sudo -n iptables -S FORWARD",
    )
    assert r.returncode == 0, r.stderr
    return r.stdout


def shed_ip(server, name: str) -> str:
    r = shed(server, "--json", "list")
    assert r.returncode == 0, r.stderr
    for s in json.loads(r.stdout):
        if s["name"] == name:
            return s["ip_address"]
    raise AssertionError(f"{name} not listed")


def shed_json(server, name: str) -> dict:
    r = shed(server, "--json", "list")
    assert r.returncode == 0, r.stderr
    return next(s for s in json.loads(r.stdout) if s["name"] == name)


def ensure_running(server, name: str) -> None:
    if shed_json(server, name)["status"] != "running":
        server.start(name, timeout=CREATE_TIMEOUT)


def run_local(command: Optional[str], what: str, timeout: int = 300, env: Optional[dict] = None) -> subprocess.CompletedProcess:
    """Run the server's stop or start command (SHED_NETPOL_STOP_CMD /
    SHED_NETPOL_START_CMD) through the local shell, with env added to its
    environment."""
    assert command, f"no {what} command"
    r = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=timeout, env={**os.environ, **(env or {})})
    assert r.returncode == 0, f"{what} ({command}) failed: {r.stdout[-2000:]} {r.stderr[-2000:]}"
    return r


def server_pids(server) -> tuple[Optional[int], set[int]]:
    """The pid listening on the server's HTTPS port on its host (the server
    under test; None when it cannot be told), and every shed-server pid
    there."""
    r = host_run(server, listener_pid_command(DEV_HTTPS_PORT))
    pid = parse_listener_pid(r.stdout) if r.returncode == 0 else None
    r = host_run(server, SHED_SERVER_PIDS_COMMAND)
    assert r.returncode == 0, r.stderr
    return pid, parse_shed_server_pids(r.stdout)


def wait_listed(server, timeout: float = 90) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if shed(server, "list", timeout=20).returncode == 0:
            return
        time.sleep(2)
    raise AssertionError("dev server did not come back")


def _load_entry(name: str) -> dict:
    data = yaml.safe_load((Path.home() / ".shed" / "config.yaml").read_text()) or {}
    entry = (data.get("servers") or {}).get(name)
    if not entry or entry.get("auth_mode") != "mtls" or not entry.get("client_cert_file"):
        pytest.skip(f"~/.shed/config.yaml has no mtls entry {name!r} with a client certificate")
    return entry


@pytest.fixture(scope="module")
def entry(fc_server_dev) -> dict:
    return _load_entry(fc_server_dev.name)


@pytest.fixture(scope="module")
def admin(entry) -> Pinned:
    url = urlparse(entry["api_url"])
    return Pinned(url.hostname, url.port, entry["tls_cert_fingerprint"], entry["client_cert_file"], entry["client_key_file"])


@pytest.fixture(scope="module")
def svc(fc_server_dev, entry, tmp_path_factory) -> Pinned:
    r = fc_server_dev.ssh_run(f"sudo -n {shlex.quote(DEV_BIN)} client issue {CLIENT} --config {shlex.quote(DEV_CONFIG)}", timeout=60)
    assert r.returncode == 0, f"client issue failed: {r.stderr}"
    b = json.loads(r.stdout)
    d = tmp_path_factory.mktemp("netsvc")
    for fname, key in (("client.pem", "client_cert"), ("client.key", "client_key")):
        (d / fname).write_text(b[key])
        (d / fname).chmod(0o600)
    host = urlparse(entry["api_url"]).hostname
    return Pinned(host, b["https_port"], b["tls_cert_fingerprint"], str(d / "client.pem"), str(d / "client.key"))


@pytest.fixture(scope="module")
def baseline(fc_server_dev) -> str:
    return shared_host_state(fc_server_dev)


@pytest.fixture(scope="module")
def sheds(fc_server_dev, svc, baseline):
    """An isolated admin shed, an open admin shed and a service client's shed
    (which asks for no profile)."""
    suffix = uuid.uuid4().hex[:8]
    iso, opn, cli = f"itest-net-iso-{suffix}", f"itest-net-open-{suffix}", f"{PREFIX}net-{suffix}"
    names = [iso, opn, cli]
    try:
        r = shed(fc_server_dev, "create", iso, "--image", IMAGE, "--network", "isolated", "--no-sync", timeout=CREATE_TIMEOUT)
        assert r.returncode == 0, f"create --network isolated failed: {r.stdout!r} {r.stderr!r}"
        fc_server_dev.create(opn, image=IMAGE, timeout=CREATE_TIMEOUT)
        status, body = svc.request("POST", "/api/sheds", {"name": cli, "image": IMAGE}, timeout=CREATE_TIMEOUT)
        assert status == 201, (status, body)
        yield {"iso": iso, "open": opn, "client": cli, "client_body": body}
    finally:
        for n in names:
            fc_server_dev.delete(n, ignore_missing=True)


def test_feature_and_profiles(admin, fc_server_dev, sheds):
    status, info = admin.request("GET", "/api/info")
    assert status == 200 and "network_profiles" in info["features"], info
    assert "network_modes" in info["features"], info
    # The Firecracker backend enforces all four modes (plan 043 added gated).
    assert info.get("network_modes") == ["open", "isolated", "gated", "none"], info
    assert shed_json(fc_server_dev, sheds["iso"])["network_profile"] == "isolated"
    assert shed_json(fc_server_dev, sheds["open"])["network_profile"] == "open"
    assert shed_json(fc_server_dev, sheds["iso"])["isolation"] == "firewall"
    assert shed_json(fc_server_dev, sheds["open"])["isolation"] == "none"
    # The client asked for nothing; its policy pins isolated.
    assert sheds["client_body"]["network_profile"] == "isolated"
    r = shed(fc_server_dev, "-v", "list")
    assert r.returncode == 0
    header = r.stdout.splitlines()[0].split()
    row = next(l.split() for l in r.stdout.splitlines() if l.startswith(sheds["iso"] + " "))
    assert row[header.index("NETWORK")] == "isolated", r.stdout


def test_nft_holds_exactly_the_guarded_addresses(fc_server_dev, sheds):
    want = {shed_ip(fc_server_dev, sheds["iso"]), shed_ip(fc_server_dev, sheds["client"])}
    assert guarded_ips(fc_server_dev) == want
    assert shed_ip(fc_server_dev, sheds["open"]) not in want
    assert {f"table bridge {TABLE}", f"table inet {TABLE}"} <= tables(fc_server_dev)


def test_isolated_reaches_the_internet(fc_server_dev, sheds):
    name = sheds["iso"]
    assert reach(fc_server_dev, name, "example.com", 443)
    r = fc_server_dev.exec(name, ["getent", "ahostsv4", "example.com"])
    assert r.returncode == 0 and r.stdout.strip(), r.stderr
    assert https_from(fc_server_dev, name)


def test_isolated_reaches_nothing_else(fc_server_dev, sheds):
    lan = host_run(fc_server_dev, lan_pick_command(BRIDGE)).stdout.strip()
    ts = host_run(fc_server_dev, "ip -4 -o addr show dev tailscale0 | awk '{sub(/\\/.*/, \"\", $4); print $4; exit}'").stdout.strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+\.\d+", lan), lan
    iso, opn = sheds["iso"], sheds["open"]
    open_ip, client_ip = shed_ip(fc_server_dev, opn), shed_ip(fc_server_dev, sheds["client"])

    # Positive controls: an open shed reaches the dev server's SSH port on
    # the gateway, the LAN and the tailnet address, and the other open
    # shed's sshd, so the failures below are the profile's doing. (The
    # server under test listens on every address.)
    assert reach(fc_server_dev, opn, GATEWAY, DEV_SSH_PORT)
    assert reach(fc_server_dev, opn, lan, DEV_SSH_PORT)
    if ts:
        assert reach(fc_server_dev, opn, ts, DEV_SSH_PORT)
    assert reach(fc_server_dev, opn, open_ip, 22)
    # A guarded shed refuses new inbound connections, even from an open one.
    assert not reach(fc_server_dev, opn, shed_ip(fc_server_dev, iso), 22)

    targets = [
        (GATEWAY, DEV_SSH_PORT), (GATEWAY, DEV_HTTPS_PORT), (lan, DEV_SSH_PORT),
        ("169.254.169.254", 80), (open_ip, 22), (client_ip, 22),
    ]
    if ts:
        targets.append((ts, DEV_SSH_PORT))
    for host, port in targets:
        assert not reach(fc_server_dev, iso, host, port), f"isolated shed reached {host}:{port}"
    # The client's shed is isolated too.
    assert not reach(fc_server_dev, sheds["client"], GATEWAY, DEV_SSH_PORT)
    assert reach(fc_server_dev, sheds["client"], "example.com", 443)


def test_isolated_cannot_use_another_source(fc_server_dev, sheds):
    iso = sheds["iso"]
    r = host_run(fc_server_dev, f"ip neigh show {SPOOF_IP} dev {BRIDGE}")
    assert SPOOF_IP not in r.stdout, f"{SPOOF_IP} is in use on the bridge: {r.stdout}"
    r = fc_server_dev.exec(iso, ["sudo", "ip", "addr", "add", f"{SPOOF_IP}/24", "dev", "eth0"])
    assert r.returncode == 0, r.stderr
    try:
        assert not https_from(fc_server_dev, iso, SPOOF_IP), "a spoofed source reached the internet"
        assert https_from(fc_server_dev, iso, shed_ip(fc_server_dev, iso)), "the shed's own address stopped working"
    finally:
        fc_server_dev.exec(iso, ["sudo", "ip", "addr", "del", f"{SPOOF_IP}/24", "dev", "eth0"])


def test_down_removes_only_its_tables_and_up_rebuilds(fc_server_dev, sheds, baseline):
    if not (T.stop_cmd and T.start_cmd):
        pytest.skip(f"set SHED_NETPOL_STOP_CMD and SHED_NETPOL_START_CMD to stop and start the server of table {TABLE}")
    require_own_table(fc_server_dev, sheds["iso"])
    before = guarded_ips(fc_server_dev)
    assert before
    # Bind the stop to the server under test: the process listening on its
    # HTTPS port, which must be a shed-server.
    pid, pids_before = server_pids(fc_server_dev)
    if pid is None or pid not in pids_before:
        pytest.skip(f"not stopping anything: no single shed-server process listens on port {DEV_HTTPS_PORT} on the server's host (check SHED_NETPOL_HTTPS_PORT)")
    run_local(T.stop_cmd, "stop", env={"SHED_NETPOL_SERVER_PID": str(pid)})
    deadline = time.monotonic() + 30
    while True:
        _, pids_after = server_pids(fc_server_dev)
        if pid not in pids_after or time.monotonic() > deadline:
            break
        time.sleep(1)
    if pid in pids_after:
        pytest.fail(f"SHED_NETPOL_STOP_CMD ({T.stop_cmd}) did not stop the server under test: {stop_check_problem(pid, pids_before, pids_after)}")
    try:
        problem = stop_check_problem(pid, pids_before, pids_after)
        if problem:
            pytest.fail(f"SHED_NETPOL_STOP_CMD ({T.stop_cmd}) did not stop exactly the server under test: {problem}")
        assert not {f"table bridge {TABLE}", f"table inet {TABLE}"} & tables(fc_server_dev), "teardown left a table"
        assert shared_host_state(fc_server_dev) == baseline, "stopping the server changed the bridge, NAT or FORWARD rules"
    finally:
        run_local(T.start_cmd, "start")
        wait_listed(fc_server_dev)
    assert guarded_ips(fc_server_dev) == before, "the rebuild from metadata differs"
    r = host_run(fc_server_dev, f"sudo -n grep -c 'Network policy: tables bridge/inet {TABLE} installed' {shlex.quote(DEV_LOG)}")
    assert r.stdout.strip() not in ("", "0"), "no install line in the new server's log"
    ensure_running(fc_server_dev, sheds["iso"])
    assert not reach(fc_server_dev, sheds["iso"], GATEWAY, DEV_SSH_PORT)
    assert reach(fc_server_dev, sheds["iso"], "example.com", 443)


def test_deleted_table_is_reapplied(fc_server_dev, sheds):
    require_own_table(fc_server_dev, sheds["iso"])
    before = guarded_ips(fc_server_dev)
    r = host_run(fc_server_dev, f"sudo -n nft delete table inet {TABLE}")
    assert r.returncode == 0, r.stderr
    wait = reapply_wait(any_closed=False)  # only isolated sheds here
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and guarded_ips(fc_server_dev) is None:
        time.sleep(2)
    assert guarded_ips(fc_server_dev) == before, f"the table did not come back within {wait:.0f} s"
    r = host_run(fc_server_dev, f"sudo -n grep -c 'tables {TABLE} reapplied' {shlex.quote(DEV_LOG)}")
    assert r.stdout.strip() not in ("", "0"), "no reapply line in the log"


def test_open_shed_unchanged_and_tables_go_with_the_last_guarded_shed(fc_server_dev, sheds, baseline):
    opn = sheds["open"]
    ensure_running(fc_server_dev, opn)
    assert reach(fc_server_dev, opn, GATEWAY, DEV_SSH_PORT)
    assert reach(fc_server_dev, opn, "example.com", 443)

    iso_ip = shed_ip(fc_server_dev, sheds["iso"])
    fc_server_dev.delete(sheds["iso"])
    remaining = guarded_ips(fc_server_dev)
    assert remaining is not None and iso_ip not in remaining
    fc_server_dev.delete(sheds["client"])
    assert not {f"table bridge {TABLE}", f"table inet {TABLE}"} & tables(fc_server_dev), "tables kept with no guarded shed"
    assert shared_host_state(fc_server_dev) == baseline


# --- none ------------------------------------------------------------------
#
# After the cases above, which end with no guarded shed: a none shed is made
# here, beside the module's open shed, so the watch runs every second.


@pytest.fixture(scope="module")
def none_shed(fc_server_dev, sheds):
    name = f"itest-net-none-{uuid.uuid4().hex[:8]}"
    try:
        r = shed(fc_server_dev, "create", name, "--image", IMAGE, "--network", "none", "--no-sync", timeout=CREATE_TIMEOUT)
        assert r.returncode == 0, f"create --network none failed: {r.stdout!r} {r.stderr!r}"
        yield name
    finally:
        fc_server_dev.delete(name, ignore_missing=True)


def closed_ips(server) -> Optional[set[str]]:
    """The server's closed4 set, or None when the table or the set is gone."""
    r = host_run(server, f"sudo -n nft -j list set inet {TABLE} closed4")
    if r.returncode != 0:
        return None
    for item in json.loads(r.stdout)["nftables"]:
        if "set" in item:
            return set(item["set"].get("elem", []))
    return set()


def test_none_record_and_sets(fc_server_dev, sheds, none_shed):
    s = shed_json(fc_server_dev, none_shed)
    assert s["network_profile"] == "none", s
    assert s["isolation"] == "firewall", s
    ip = shed_ip(fc_server_dev, none_shed)
    assert closed_ips(fc_server_dev) == {ip}
    assert ip in (guarded_ips(fc_server_dev) or set())
    r = shed(fc_server_dev, "-v", "list")
    header = r.stdout.splitlines()[0].split()
    row = next(l.split() for l in r.stdout.splitlines() if l.startswith(none_shed + " "))
    assert row[header.index("NETWORK")] == "none", r.stdout


def test_none_reaches_nothing_and_exec_and_console_work(fc_server_dev, sheds, none_shed):
    name, opn = none_shed, sheds["open"]
    ensure_running(fc_server_dev, opn)
    lan = host_run(fc_server_dev, lan_pick_command(BRIDGE)).stdout.strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+\.\d+", lan), lan
    open_ip = shed_ip(fc_server_dev, opn)
    # Positive controls from the open shed.
    assert reach(fc_server_dev, opn, "example.com", 443)
    assert reach(fc_server_dev, opn, GATEWAY, DEV_SSH_PORT)
    assert reach(fc_server_dev, opn, lan, DEV_SSH_PORT)

    example = host_run(fc_server_dev, "getent ahostsv4 example.com | awk '{print $1; exit}'").stdout.strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+\.\d+", example), example
    for host, port in [
        (example, 443), (example, 80), ("8.8.8.8", 53), ("1.1.1.1", 443),
        (GATEWAY, DEV_SSH_PORT), (GATEWAY, DEV_HTTPS_PORT), (GATEWAY, 53), (lan, DEV_SSH_PORT),
        ("169.254.169.254", 80), (open_ip, 22),
    ]:
        assert not reach(fc_server_dev, name, host, port), f"none shed reached {host}:{port}"
    # No name resolution (the guest's resolver is unreachable).
    r = fc_server_dev.exec(name, ["timeout", "8", "getent", "ahostsv4", "example.com"], timeout=60)
    assert r.returncode != 0, f"none shed resolved a name: {r.stdout!r}"
    # Nothing reaches it either, not even an open shed next to it.
    assert not reach(fc_server_dev, opn, shed_ip(fc_server_dev, name), 22)

    # The shed itself is fine: exec and the console work (over vsock).
    r = fc_server_dev.exec(name, ["echo", "none-exec-ok"])
    assert r.returncode == 0 and "none-exec-ok" in r.stdout, r
    env = dict(os.environ, TERM="dumb")
    run = run_with_tty(["shed", "-s", fc_server_dev.name, "console", name], env,
                       input=b"echo none-console-$((40+2)); exit\n", resend_every=5)
    assert run.code == 0 and "none-console-42" in run.text(), str(run)


def start_gap_probe(server, name: str, host: str, port: int, kind: str, d: str) -> None:
    """Start fixtures.netpol.GAP_PROBE detached in shed `name`."""
    b64 = base64.b64encode(GAP_PROBE.encode()).decode()
    r = server.exec(name, ["bash", "-c", f"echo {b64} | base64 -d > /tmp/gapprobe.sh"], timeout=60)
    assert r.returncode == 0, r.stderr
    r = server.exec(name, ["bash", "-c",
                           f"setsid nohup bash /tmp/gapprobe.sh {host} {port} {kind} {d} >/dev/null 2>&1 </dev/null &"], timeout=60)
    assert r.returncode == 0, r.stderr


def probe_file(server, name: str, path: str) -> str:
    r = server.exec(name, ["bash", "-c", f"cat {path} 2>/dev/null || true"], timeout=60)
    return r.stdout.strip()


def wait_probe_file(server, name: str, path: str, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    while True:
        got = probe_file(server, name, path)
        if got or time.monotonic() >= deadline:
            return got
        time.sleep(0.5)


def probe_targets(server) -> list[tuple[str, int, str]]:
    """The gateway's SSH port (the host's input path) and a public web
    address (the forward path)."""
    example = host_run(server, "getent ahostsv4 example.com | awk '{print $1; exit}'").stdout.strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+\.\d+", example), example
    return [(GATEWAY, DEV_SSH_PORT, "ssh"), (example, 80, "http")]


def test_gap_probe_control_from_an_open_shed(fc_server_dev, sheds, none_shed):
    """The probe's positive control: from an open shed a connection kept for
    as long as the gap case keeps one still answers, so a "dead" result in
    the gap case is the fence's doing."""
    opn = sheds["open"]
    ensure_running(fc_server_dev, opn)
    for host, port, kind in probe_targets(fc_server_dev):
        d = f"/tmp/gap-{kind}"
        start_gap_probe(fc_server_dev, opn, host, port, kind, d)
        assert wait_probe_file(fc_server_dev, opn, f"{d}/state", 15) == "opened", f"{kind}: no connection from the open shed"
        time.sleep(8)
        fc_server_dev.exec(opn, ["touch", f"{d}/go"])
        assert wait_probe_file(fc_server_dev, opn, f"{d}/result", 15) == "reply", f"{kind}: the control connection did not answer"


def test_none_deleted_table_recloses_and_gap_connections_die(fc_server_dev, sheds, none_shed):
    """A `none` shed's deleted inet table is back within the fast watch's
    limit (asserted on every try), and a connection the guest opened in the
    gap is dead afterwards. With only the inet table gone the bridge table
    still filters the shed's port, and the watch repairs a table in about
    one second, so a probe rarely connects: when no try of three lets every
    target's probe connect, the gap-connection assertion is skipped, not
    failed. The network-namespace test (`TestNetnsNoneMode`, `make test-netns-remote`)
    proves that case every time."""
    name = none_shed
    ensure_running(fc_server_dev, name)
    require_own_table(fc_server_dev, name)
    targets = probe_targets(fc_server_dev)
    for attempt in range(3):
        fc_server_dev.exec(name, ["bash", "-c", "pkill -f gapprobe.sh || true"])
        for host, port, kind in targets:
            start_gap_probe(fc_server_dev, name, host, port, kind, f"/tmp/gap-{kind}")
        time.sleep(2)
        for _, _, kind in targets:
            assert probe_file(fc_server_dev, name, f"/tmp/gap-{kind}/state") == "", f"{kind}: opened before the gap"

        r = host_run(fc_server_dev, f"sudo -n nft delete table inet {TABLE}")
        assert r.returncode == 0, r.stderr
        deleted = time.monotonic()
        wait = reapply_wait(any_closed=True)
        while time.monotonic() - deleted < wait and closed_ips(fc_server_dev) is None:
            time.sleep(0.25)
        took = time.monotonic() - deleted
        assert closed_ips(fc_server_dev) == {shed_ip(fc_server_dev, name)}, f"the table did not come back within {wait:.0f} s"
        assert took <= wait, f"re-closed after {took:.1f} s"

        states = {kind: wait_probe_file(fc_server_dev, name, f"/tmp/gap-{kind}/state", 5) for _, _, kind in targets}
        if not all(v == "opened" for v in states.values()):
            continue  # the gap was too short for a probe; try again
        time.sleep(2)  # well past the repair
        for _, _, kind in targets:
            fc_server_dev.exec(name, ["touch", f"/tmp/gap-{kind}/go"])
        for _, _, kind in targets:
            result = wait_probe_file(fc_server_dev, name, f"/tmp/gap-{kind}/result", 15)
            assert result == "dead", f"{kind}: a connection opened in the gap still answers after the repair ({result!r})"
        assert_reapply_logged(fc_server_dev)
        return
    # Each repair came (and was asserted above) before a probe could open
    # a connection: the fence held throughout, but the gap-connection part
    # proved nothing, so it is skipped rather than failed.
    assert_reapply_logged(fc_server_dev)
    pytest.skip(
        f"the table was repaired in time in all three gaps, but each repair came before the probes could open a "
        f"connection (last probe states: {states}); the gap-connection check did not run (the netns test covers it)"
    )


def assert_reapply_logged(server) -> None:
    r = host_run(server, f"sudo -n grep -c 'tables {TABLE} reapplied' {shlex.quote(DEV_LOG)}")
    assert r.stdout.strip() not in ("", "0"), "no reapply line in the log"


def test_gated_needs_rule_sets(admin, fc_server_dev, sheds):
    status, info = admin.request("GET", "/api/info")
    assert status == 200, (status, info)
    assert "gated" in info.get("network_modes", []), info
    name = f"itest-net-gated-{uuid.uuid4().hex[:8]}"
    status, body = admin.request("POST", "/api/sheds", {"name": name, "image": IMAGE, "network": "gated"})
    assert status == 400, (status, body)
    assert body and body["error"]["code"] == "NETWORK_RULES_REQUIRED", body
    assert "gated" in body["error"]["message"], body
    r = shed(fc_server_dev, "create", name, "--image", IMAGE, "--network", "gated", "--no-sync", timeout=60)
    assert r.returncode != 0, r.stdout
    assert "rule sets" in (r.stdout + r.stderr), r.stderr
    fc_server_dev.delete(name, ignore_missing=True)
