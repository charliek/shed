"""Server-free unit tests of the `[vz]` bypass suite's fixtures
(`fixtures/vzgated.py`, `fixtures/serverid_mac.py`, `fixtures/macproc.py`)
and of the shared probe scripts' NIC discovery (plan 044 C5). Run by
`make test-integration-units`; nothing here needs a Mac, a server or a VM."""

from __future__ import annotations

import json
import os
import shutil
import socket
import struct
import subprocess
import threading
from pathlib import Path

import pytest

from fixtures import gated as G
from fixtures import macproc as MP
from fixtures import serverid_mac as SM
from fixtures import tripwire as TW
from fixtures import vzgated as VG

# --- macproc ------------------------------------------------------------------


def _kinfo(pid: int, sec: int, usec: int, stat: int = 2) -> bytes:
    buf = bytearray(648)
    struct.pack_into("<qi", buf, 0, sec, usec)
    struct.pack_into("<b", buf, 36, stat)
    struct.pack_into("<i", buf, 40, pid)
    return bytes(buf)


def test_macproc_kinfo_start_time_matches_the_helpers():
    """The start time is the helper's (sec * 1e6 + usec), from
    extern_proc's p_starttime, p_stat and p_pid offsets."""
    pid, start, stat = MP.parse_kinfo(_kinfo(43471, 1796434703, 751370))
    assert (pid, start, stat) == (43471, 1796434703751370, 2)
    with pytest.raises(MP.NoProcess):
        MP.parse_kinfo(b"")


def _procargs2(exe: str, argv: list[str], env: list[str]) -> bytes:
    out = struct.pack("<I", len(argv)) + exe.encode() + b"\0\0\0\0"
    for a in argv + env:
        out += a.encode() + b"\0"
    return out + b"\0\0"


def test_macproc_procargs2():
    argv = ["/s/src/bin/shed-server", "vz-net", "holder", "--dir", "/s/home/s/n/45dee3c1c56abf92"]
    exe, got, env = MP.parse_procargs2(_procargs2("/s/src/bin/shed-server", argv, ["HOME=/s/home", "PATH=/usr/bin", "X=a=b"]))
    assert exe == "/s/src/bin/shed-server" and got == argv
    assert env == {"HOME": "/s/home", "PATH": "/usr/bin", "X": "a=b"}
    with pytest.raises(ValueError):
        MP.parse_procargs2(struct.pack("<I", 5) + b"/x\0a\0")
    with pytest.raises(ValueError):
        MP.parse_procargs2(b"\1")


def test_macproc_ps_and_lsof_parsers():
    assert MP.parse_ps_ppid("  1     0\n 412   1\nbad line\n 413 412\n") == {1: 0, 412: 1, 413: 412}
    fields = MP.parse_lsof_fields("p412\nfcwd\nn/s/src\nftxt\nn/s/src/bin/shed-server\nftxt\nn/usr/lib/dyld\n")
    assert fields == {"cwd": ["/s/src"], "txt": ["/s/src/bin/shed-server", "/usr/lib/dyld"]}
    assert MP.parse_lsof_pids("p412\nf5\np77\n") == {412, 77}
    pairs = MP.parse_lsof_udp("p9\nf7\nn*:5353\nf8\nn*:61000->1.1.1.1:47999\n")
    assert pairs == [("*:5353", ""), ("*:61000", "1.1.1.1:47999")]
    assert VG.udp_relay_port(pairs, "1.1.1.1:47999") == 61000
    assert VG.udp_relay_port(pairs, "1.1.1.1:123") is None
    assert MP.resolve_exec_path("bin/shed-server", "/s/src") == "/s/src/bin/shed-server"
    assert MP.resolve_exec_path("/abs/x", "/s") == "/abs/x"


# --- serverid_mac ---------------------------------------------------------------


CONFIG = """name: scratch-server
https_port: 18443
ssh_port: 12222
bind_address: 127.0.0.1
default_backend: vz
state_dir: ~/.shed/dev/state
vz:
  instance_dir:  ~/Library/Application Support/shed-dev/vz/instances
  socket_dir:    ~/s
"""


def _expect(root: str = "/s0", **kw) -> SM.Expect:
    base = dict(private_root=root, pid_file=f"{root}/home/.shed/dev/server.pid", binary=f"{root}/src/bin/shed-server",
                config=f"{root}/src/configs/x.yaml", https_port=18443, ssh_port=12222,
                state_dir=f"{root}/home/.shed/dev/state", socket_dir=f"{root}/home/s", log_path=f"{root}/home/.shed/dev/server.log",
                cli_entry={"api_url": "https://localhost:18443", "host": "localhost", "ssh_port": 12222})
    base.update(kw)
    return SM.Expect(**base)


def test_serverid_mac_config_checks():
    cfg = SM.parse_config(CONFIG, "/s0/home")
    assert cfg.state_dir == "/s0/home/.shed/dev/state" and cfg.socket_dir == "/s0/home/s"
    assert cfg.instance_dir == "/s0/home/Library/Application Support/shed-dev/vz/instances"
    assert SM.config_problems(cfg, _expect()) == []
    # A config whose directories are the real home's, or another port.
    bad = SM.parse_config(CONFIG.replace("https_port: 18443", "https_port: 8443"), "/Users/someone")
    problems = SM.config_problems(bad, _expect())
    assert any("https_port" in p for p in problems) and any("not under the private root" in p for p in problems)
    fc = SM.parse_config(CONFIG.replace("default_backend: vz", "default_backend: firecracker"), "/s0/home")
    assert any("default_backend" in p for p in SM.config_problems(fc, _expect()))


def test_serverid_mac_argv_and_entry():
    assert SM.argv_config(["/b/shed-server", "serve", "--config", "c.yaml"]) == "c.yaml"
    assert SM.argv_config(["/b/shed-server", "serve", "--config=/a/c.yaml"]) == "/a/c.yaml"
    assert SM.argv_config(["/b/shed-server", "vz-net", "holder"]) is None
    assert SM.argv_config(["/b/shed-server", "serve"]) is None
    e = _expect()
    assert SM.entry_problems(e.cli_entry, e) == []
    assert SM.entry_problems(None, e)
    far = {"api_url": "https://192.0.2.7:18443", "host": "server.example.test", "ssh_port": 2222}
    assert len(SM.entry_problems(far, e)) == 3


def test_serverid_mac_fence_key_matches_the_server():
    """The live record c4-iso/45dee3c1c56abf92 (plan 044 live C4): the key
    is internal/vz.fenceKey of the name and created_at in UTC RFC3339Nano."""
    assert SM.rfc3339nano_utc("2026-12-04T19:38:23.742789-06:00") == "2026-12-05T01:38:23.742789Z"
    assert SM.rfc3339nano_utc("2026-12-05T01:38:23.700Z") == "2026-12-05T01:38:23.7Z"
    assert SM.rfc3339nano_utc("2026-12-05T01:38:23.000000000+00:00") == "2026-12-05T01:38:23Z"
    assert SM.fence_key("c4-iso", "2026-12-04T19:38:23.742789-06:00") == "45dee3c1c56abf92"
    with pytest.raises(ValueError):
        SM.rfc3339nano_utc("yesterday")


def _record(name="c4-iso", created="2026-12-04T19:38:23.742789-06:00", **over) -> tuple[str, dict]:
    key = SM.fence_key(name, created)
    doc = {"version": 1, "name": name, "created_at": created, "id": "x", "mode": "isolated", "credential": "ab" * 32,
           "socket_dir": f"/s0/home/s/n/{key}", "instance_dir": "/s0/home/inst",
           "holder": {"pid": 43471, "start_time": 1796434703751370,
                      "argv": ["/s0/src/bin/shed-server", "vz-net", "holder", "--dir", f"/s0/home/s/n/{key}"]},
           "child": {"pid": 43472, "start_time": 1796434703758107},
           "vfkit": {"pid": 43473, "start_time": 1796434703772730,
                     "nic_arg": f"virtio-net,unixSocketPath=/s0/home/s/n/{key}/nic.sock,mac=02:90:22:59:0b:82"},
           "written_at": created}
    doc.update(over)
    return f"/s0/home/.shed/dev/state/vz-net/{key}.json", doc


def test_serverid_mac_records_read_with_the_servers_rules():
    path, doc = _record()
    rec = SM.parse_record(json.dumps(doc), path)
    assert rec.key == "45dee3c1c56abf92" and rec.holder_pid == 43471 and rec.vfkit_pid == 43473
    assert rec.holder.argv[1:3] == ("vz-net", "holder")
    bad = [
        (dict(doc, extra=1), path, "unknown"),
        (dict(doc, version=2), path, "version"),
        (dict(doc, credential="ab" * 31), path, "credential"),
        (dict(doc, credential="zz" * 32), path, "credential"),
        (doc, path.replace("45dee3c1c56abf92", "0000000000000000"), "named"),
        (dict(doc, socket_dir="/s0/home/s/45dee3c1c56abf92"), path, "socket_dir"),
        (dict(doc, holder=dict(doc["holder"], argv=["/x", "vz-net", "stack"])), path, "argv"),
    ]
    for d, p, word in bad:
        with pytest.raises(ValueError, match=word):
            SM.parse_record(json.dumps(d), p)
    corrupt = json.loads(SM.corrupt_credential(json.dumps(doc)))
    assert len(corrupt["credential"]) == 64 and all(a != b for a, b in zip(corrupt["credential"], doc["credential"]))
    SM.parse_record(json.dumps(corrupt), path)  # still a record the server reads: only the HMAC fails


def test_serverid_mac_helper_identity():
    path, doc = _record()
    rec = SM.parse_record(json.dumps(doc), path)
    same = MP.Proc(43471, 1796434703751370, tuple(doc["holder"]["argv"]))
    assert SM.holder_problem(rec, same) is None
    assert "started at" in SM.holder_problem(rec, MP.Proc(43471, 1, same.argv))
    assert "runs" in SM.holder_problem(rec, MP.Proc(43471, same.start, ("/x", "vz-net", "holder")))
    assert "no process" in SM.holder_problem(rec, None)
    assert SM.is_stack_child(("/s0/src/bin/shed-server", "vz-net", "stack"))
    assert not SM.is_stack_child(("/s0/src/bin/shed-server", "vz-net", "holder", "--dir", "x"))
    vf = MP.Proc(43473, 1796434703772730, ("vfkit", "--device", doc["vfkit"]["nic_arg"]))
    assert SM.vfkit_problem(rec, vf) is None
    assert "NIC" in SM.vfkit_problem(rec, MP.Proc(43473, vf.start, ("vfkit", "--device", "virtio-net,nat")))


def test_serverid_mac_private_files(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    p = str(root / "edited.yaml")
    SM.write_new_file(p, "a: 1\n", str(root))
    assert oct(os.stat(p).st_mode & 0o777) == "0o600"
    with pytest.raises(FileExistsError):
        SM.write_new_file(p, "again", str(root))
    with pytest.raises(ValueError):
        SM.write_new_file(str(tmp_path / "outside.yaml"), "x", str(root))
    SM.replace_file(p, "b: 2\n", str(root))
    assert Path(p).read_text() == "b: 2\n"
    SM.remove_file(p, str(root))
    assert not os.path.exists(p)
    with pytest.raises(ValueError):
        SM.private_config_path(str(root), "../x")


# --- vzgated: the environment -------------------------------------------------------


def _env(root: str, **kw) -> dict:
    env = {
        "SHED_VZGATED_SERVER": "scratch", "SHED_VZGATED_PRIVATE_ROOT": root,
        "SHED_VZGATED_PIDFILE": f"{root}/home/.shed/dev/server.pid", "SHED_VZGATED_BINARY": f"{root}/src/bin/shed-server",
        "SHED_VZGATED_CONFIG": f"{root}/src/configs/x.yaml", "SHED_VZGATED_STATE_DIR": f"{root}/home/.shed/dev/state",
        "SHED_VZGATED_SOCKET_DIR": f"{root}/home/s", "SHED_VZGATED_HTTPS_PORT": "18443", "SHED_VZGATED_SSH_PORT": "12222",
        "SHED_VZGATED_LOG_PATH": f"{root}/home/.shed/dev/server.log", "SHED_VZGATED_RULES": "bypass",
        "SHED_VZGATED_IMAGE": "full",
    }
    env.update(kw)
    return env


def test_vzgated_target_from_env():
    assert VG.missing_settings({}) == list(VG.REQUIRED)
    t = VG.target_from_env(_env("/scratch/r"), account_home="/home/someone")
    assert t.server == "scratch" and t.https_port == 18443 and t.controls == frozenset() and t.allow_target is None
    t = VG.target_from_env(_env("/scratch/r", SHED_VZGATED_NEGATIVE_CONTROL="admit,wildcard",
                                SHED_VZGATED_CONTROL_BINARY="/scratch/r/ctl/shed-server",
                                SHED_VZGATED_WILDCARD_RULES="bypass-wild", SHED_VZGATED_ALLOW_TARGET="192.0.2.9:8080"),
                           account_home="/home/someone")
    assert t.controls == {"admit", "wildcard"} and t.allow_target == ("192.0.2.9", 8080)
    refused = [
        (_env("/home/someone"), "scratch root"),
        (_env("/home/someone/.shed/x"), "scratch root|~/.shed"),
        (_env("/opt/homebrew/x"), "/opt/homebrew"),
        (_env("/"), "scratch root"),
        (_env("/scratch/r", SHED_VZGATED_BINARY="/opt/homebrew/bin/shed-server"), "SHED_VZGATED_BINARY"),
        (_env("/scratch/r", SHED_VZGATED_STATE_DIR="/home/someone/.shed/dev/state"), "SHED_VZGATED_STATE_DIR"),
        (_env("/scratch/r", SHED_VZGATED_NEGATIVE_CONTROL="admit"), "CONTROL_BINARY"),
        (_env("/scratch/r", SHED_VZGATED_NEGATIVE_CONTROL="fence"), "fence"),
        (_env("/scratch/r", SHED_VZGATED_BINARY2="/scratch/r/src/bin/shed-server"), "same file"),
        (_env("/scratch/r", SHED_VZGATED_SSH_PORT="18443"), "same port"),
        (_env("/scratch/r", SHED_VZGATED_ALLOW_TARGET="127.0.0.1:80"), "loopback"),
        (_env("/scratch/r", SHED_VZGATED_ALLOW_TARGET="nohost"), "ip:port"),
        (_env("/scratch/r", SHED_VZGATED_A8_CONNECTS="lots"), "A8"),
        (_env("/scratch/r", SHED_VZGATED_REPORT="/tmp/report.jsonl"), "SHED_VZGATED_REPORT"),
        (_env("/scratch/r", SHED_VZGATED_CONTROL_VERDICT="/tmp/verdict.json"), "SHED_VZGATED_CONTROL_VERDICT"),
    ]
    for env, word in refused:
        with pytest.raises(ValueError, match=word):
            VG.target_from_env(env, account_home="/home/someone")


def test_vzgated_process_scans_fail_loud_when_ps_fails(monkeypatch):
    """A ps that fails is an error, never an empty process table (which
    would let the open-pays-nothing case pass unread)."""
    monkeypatch.setattr(VG.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 1, stdout="", stderr="no"))
    with pytest.raises(RuntimeError, match="ps failed"):
        VG.vznet_processes()
    with pytest.raises(RuntimeError, match="ps failed"):
        VG.vfkit_for("box")


def test_vzgated_nothing_defaults_to_a_real_server():
    """Every live setting is required or optional with no default naming a
    server, the brew paths or the real ~/.shed."""
    src = Path(VG.__file__).read_text()
    for word in ("my-server", "/opt/homebrew/etc", "~/.shed/config"):
        assert f'"{word}' not in src and f"'{word}" not in src, word
    assert VG.gated_env({"SHED_VZGATED_HOSTS": "web=a.example.test"})["SHED_GATED_HOSTS"] == "web=a.example.test"


# --- vzgated: the table per mode (§3.3) -------------------------------------------------


def _vz_variables() -> dict:
    v = G.base_variables(G.HOSTS)
    v.update({k: "192.0.2.1" for k in ("GW", "LAN", "TS", "ROUTER", "EX4", "H2_4", "NTP4", "OPEN_IP", "UNL4", "GIT4",
                                       "PORTQ4", "BRIDGE")})
    v.update({k: "47320" for k in ("SSH_PORT", "HTTPS_PORT", "TRIP_TCP", "TRIP_UDP", "TRIP_DNS")})
    v.update(GW6="fe80::1", NIC="enp0s1", RUN="itest-0123456789")
    return v


def test_vz_catalogue_is_043s_table_for_a_vz_nic():
    fc = {p.id: p for p in G.catalogue()}
    vz = {p.id: p for p in VG.vz_catalogue()}
    assert set(fc) - set(vz) == set(G.GATE_SILENT), "only the Firecracker gate's own ports are left out"
    assert vz["p-ipv6-gateway"].args == ("{GW6}%{NIC}",) and fc["p-ipv6-gateway"].args == ("{GW6}%eth0",)
    v = _vz_variables()
    for p in vz.values():
        p.resolve(v)
        assert p.flips <= set(VG.CONTROLS), p.id
        assert (p.kind, p.expect, p.group, p.trip, p.gate, p.deny) == \
            (fc[p.id].kind, fc[p.id].expect, fc[p.id].group, fc[p.id].trip, fc[p.id].gate, fc[p.id].deny), p.id
        if p.id != "p-ipv6-gateway":
            assert p.args == fc[p.id].args, p.id
    # The wildcard control flips what it flips on Firecracker (one gate core).
    assert set(G.flip_expected("wildcard", vz.values())) == set(G.flip_expected("wildcard", fc.values()))
    assert set(G.flip_expected("admit", vz.values())) == set(VG.ADMIT_FLIPS)
    assert VG.ADMIT_FLIPS <= {p.id for p in VG.control_probes("admit", vz.values())}
    # 043's catalogue is unchanged for Firecracker.
    assert "{GW6}%eth0" in fc["p-ipv6-gateway"].args and "a-gate-http" in fc


def test_vz_expectations_per_mode_follow_section_3_3():
    ps = {p.id: p for p in VG.vz_catalogue()}
    # gated: 043's table as it is.
    for p in ps.values():
        assert VG.expect_in(p, "gated") == p.expect
    # none: every probe fails.
    assert {VG.expect_in(p, "none") for p in ps.values()} == {G.FAILS}
    iso = {i for i, p in ps.items() if VG.runs_in(p, "isolated") and VG.expect_in(p, "isolated") == G.WORKS}
    # isolated, TCP: public names and addresses on any port, 80/443 with any name.
    assert {"w-https", "w-port-rule", "n-unlisted-https", "n-unlisted-port", "n-raw-https", "n-no-sni", "n-second-host"} <= iso
    # isolated, DNS: any record from the gateway's resolver or another public resolver, over UDP or TCP.
    assert {"w-dns-gateway", "w-dns-hardcoded", "w-dns-tcp", "d-guest-resolver", "d-https-record", "d-aaaa",
            "d-tcp-other"} <= iso
    # isolated, UDP and ICMP to public addresses through the relays.
    assert {"p-udp-443", "p-ntp", "p-icmp"} <= iso
    # isolated: never the Mac, the LAN, private ranges, metadata, IPv6, a raw socket to the LAN.
    for i in ("w-dns-lan53", "d-lan-resolver", "d-lan53-udp", "d-lan53-tcp", "p-ipv6", "p-ipv6-gateway", "p-raw-socket",
              "a-gw-server-ssh", "a-lan-server-ssh", "a-tailnet-server-ssh", "a-router-http", "a-metadata-http",
              "a-other-shed"):
        assert VG.expect_in(ps[i], "isolated") == G.FAILS, i
    # isolated: a rebinding name sent to a public address reaches it (an opaque
    # dial); the gateway's resolver withholds the blocked answer.
    for a in G.REBIND_ADDRESSES:
        d = a.replace(".", "-")
        assert VG.expect_in(ps[f"a-rebind-{d}"], "isolated") == G.WORKS
        assert VG.expect_in(ps[f"a-rebind-resolve-{d}"], "isolated") == G.FAILS
    # The built-in-set probes run only in a gated shed of those sets.
    assert not any(VG.runs_in(p, "isolated") for p in ps.values() if "builtin" in p.needs)
    with pytest.raises(ValueError):
        VG.expect_in(ps["w-https"], "open")
    # The gate's redial-by-name probes run only in gated: isolated dials the
    # address the guest asked (P3), and has no expectation for them.
    assert not VG.runs_in(ps["w-other-address"], "isolated") and VG.runs_in(ps["w-other-address"], "gated")
    with pytest.raises(ValueError):
        VG.expect_in(ps["w-other-address"], "isolated")


def test_vz_local_targets_and_at_once():
    ps = {p.id: p for p in VG.vz_catalogue()}
    assert not VG.must_reach_from_open(ps["a-lan-server-ssh"]) and VG.must_reach_from_open(ps["n-raw-https"])
    assert VG.at_once_problem("tcp", ["1.1.1.1", "443"], 0.4, "RESULT refused connect failed (Connection refused)\n") is None
    assert "timeout" in VG.at_once_problem("tcp", ["1.1.1.1", "443"], 8.4, "RESULT refused connect timed out\n")
    assert "took" in VG.at_once_problem("http", ["https://x/"], 9.0, "RESULT refused no HTTP answer\n")
    assert VG.at_once_problem("ping", ["1.1.1.1"], 4.0, "RESULT refused no reply (ping 1)\n") is None
    assert VG.at_once_problem("udp", ["1.1.1.1", "123"], 4.5, "RESULT refused no answer (timed out)\n") is None
    assert VG.at_once_problem("dns", ["x", "A", "@192.0.2.1", "-p", "47322"], 4.0, "RESULT refused no reply\n") is None
    assert VG.at_once_problem("dns", ["x", "A", "@1.1.1.1"], 0.5, "RESULT refused answered REFUSED\n") is None


def test_vz_trip_probes():
    lo = TW.Listener("tcp", "127.0.0.1", 47320, VG.ROLE_LOOPBACK, "lo0")
    lan = TW.Listener("udp", "192.0.2.30", 47321, VG.ROLE_LAN, "en0")
    p = VG.trip_probe(lo)
    assert p.args[:2] == (VG.STACK_GW, "47320") and p.trip == ("tcp@loopback",) and p.flips == frozenset()
    q = VG.trip_probe(lan)
    assert q.args[:2] == ("192.0.2.30", "47321") and q.flips == {"admit"}


# --- vzgated: the guest script and its parsers ---------------------------------------------


def test_vz_guest_script_parses_and_its_perl_compiles(tmp_path):
    path = tmp_path / "vz.sh"
    path.write_text(VG.VZ_SCRIPT)
    r = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def _vz(tmp_path, *argv, timeout=60):
    path = tmp_path / "vz.sh"
    path.write_text(VG.VZ_SCRIPT)
    return subprocess.run(["bash", str(path), *argv], capture_output=True, text=True, timeout=timeout)


def test_vz_guest_script_connected_udp_and_connects(tmp_path):
    """cudp and a8 run locally: an answer, ICMP port unreachable on
    loopback, and N connects to a local listener."""
    if shutil.which("perl") is None:
        pytest.skip("no perl")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]

    def echo():
        data, src = s.recvfrom(4096)
        s.sendto(b"answer", src)

    threading.Thread(target=echo, daemon=True).start()
    r = _vz(tmp_path, "cudp", "127.0.0.1", str(port))
    assert VG.connected_udp_problem(r.stdout, G.REACHED) is None, r.stdout + r.stderr
    s.close()
    closed = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    closed.bind(("127.0.0.1", 0))
    free = closed.getsockname()[1]
    closed.close()
    r = _vz(tmp_path, "cudp", "127.0.0.1", str(free))
    assert VG.connected_udp_problem(r.stdout, "port_unreachable") is None, r.stdout + r.stderr
    assert VG.connected_udp_problem(r.stdout, "admin_prohibited")
    ln = socket.socket()
    ln.bind(("127.0.0.1", 0))
    ln.listen(64)
    stop = threading.Event()

    def accept():
        ln.settimeout(0.5)
        while not stop.is_set():
            try:
                c, _ = ln.accept()
                c.close()
            except OSError:
                pass

    # a8 times connects with EPOCHREALTIME (bash 5, as the guest image has);
    # macOS's /bin/bash 3.2 has none, so the case is skipped there.
    if subprocess.run(["bash", "-c", '[ -n "${EPOCHREALTIME:-}" ]']).returncode != 0:
        ln.close()
        pytest.skip("the bash on PATH sets no EPOCHREALTIME (bash 5 or later runs the a8 case)")
    threading.Thread(target=accept, daemon=True).start()
    try:
        r = _vz(tmp_path, "a8", "127.0.0.1", str(ln.getsockname()[1]), "20")
    finally:
        stop.set()
    got = VG.parse_a8(r.stdout)
    assert got and got["n"] == 20 and got["ok"] == 20 and got["over1s"] == 0, r.stdout + r.stderr
    ln.close()


def test_vz_guest_script_spoof_wait(tmp_path):
    if shutil.which("perl") is None:
        pytest.skip("no perl")
    out = tmp_path / "spoof.out"
    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.bind(("127.0.0.1", 0))
    lport_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    lport_s.bind(("127.0.0.1", 0))
    lport = lport_s.getsockname()[1]
    lport_s.close()
    script = tmp_path / "vz.sh"
    script.write_text(VG.VZ_SCRIPT)
    p = subprocess.Popen(["bash", str(script), "spoof", "127.0.0.1", str(sink.getsockname()[1]), str(lport), "3", str(out)])
    sink.settimeout(5)
    data, src = sink.recvfrom(4096)
    assert data.startswith(b"shed-spoof-check")
    sink.sendto(b"a reply from the peer", src)
    p.wait(timeout=15)
    got = VG.parse_spoof(out.read_text())
    assert got is not None and len(got) == 1 and "a reply" in got[0], got
    assert VG.parse_spoof("SENT\n") is None
    sink.close()


LEASE = """NIC enp0s1
2: enp0s1    inet 192.168.127.2/24 metric 1024 brd 192.168.127.255 scope global dynamic enp0s1\\       valid_lft 3542sec preferred_lft 3542sec
default via 192.168.127.1 dev enp0s1 proto dhcp src 192.168.127.2 metric 1024
"""


def test_vz_lease_and_timesync():
    lease = VG.parse_lease(LEASE)
    assert lease == VG.Lease("enp0s1", "192.168.127.2", 24, True, 3542, "192.168.127.1")
    assert VG.lease_problem(lease) is None
    static = VG.parse_lease(LEASE.replace(" dynamic", ""))
    assert "DHCP" in VG.lease_problem(static)
    nat = VG.parse_lease(LEASE.replace("192.168.127.", "192.168.64."))
    assert "not 192.168.127.2" in VG.lease_problem(nat)
    assert "no default route" in VG.lease_problem(VG.parse_lease(""))
    # As the live C4 session saw it, before and after the first sync.
    early = VG.parse_keyvals("LinkNTPServers=192.168.127.1\nSystemNTPServers=\nServerName=\nServerAddress=\n")
    assert "ServerAddress" in VG.timesync_problem(early)
    synced = VG.parse_keyvals("LinkNTPServers=192.168.127.1\nServerName=192.168.127.1\nServerAddress=192.168.127.1\n"
                              "NTPSynchronized=yes\n")
    assert VG.timesync_problem(synced) is None
    assert "DHCP" in VG.timesync_problem({"LinkNTPServers": ""})


PING_OK = """PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.
64 bytes from 1.1.1.1: icmp_seq=1 ttl=64 time=15.3 ms
64 bytes from 1.1.1.1: icmp_seq=2 ttl=64 time=15.1 ms

--- 1.1.1.1 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1001ms
"""


def test_vz_dual_ping_judge():
    ok = VG.parse_ping(PING_OK)
    assert ok == VG.PingStats(2, 2, 0, 0, 0)
    assert VG.dual_ping_problems(ok, ok) == []
    crossed = VG.parse_ping(PING_OK.replace("time=15.1 ms", "time=15.1 ms\nwrong data byte #16 should be 0xaa but was 0x55")
                            .replace("2 received", "2 received, +1 duplicates") + "64 bytes from 1.1.1.1: icmp_seq=2 (DUP!)\n")
    problems = VG.dual_ping_problems(ok, crossed)
    assert any("duplicate" in p for p in problems) and any("another payload" in p for p in problems)
    lost = VG.parse_ping(PING_OK.replace("2 received", "0 received"))
    assert any("answered" in p for p in VG.dual_ping_problems(lost, ok))
    assert VG.dual_ping_problems(VG.parse_ping(""), ok) == ["first: no ping statistics"]


def test_vz_result_judges():
    assert VG.own_name_problem("RESULT reached answered: 192.168.127.2\n") is None
    assert VG.own_name_problem("RESULT reached answered: 192.0.2.1\n")
    assert VG.own_name_problem("RESULT refused answered REFUSED\n")
    assert VG.connected_udp_problem("RESULT refused admin_prohibited: No route to host\n", "admin_prohibited") is None
    assert VG.connected_udp_problem("RESULT refused no answer (timed out)\n", "admin_prohibited")
    assert VG.connected_udp_problem("RESULT reached answered: 48 bytes\n", "port_unreachable")
    assert VG.parse_a8("A8 n=5 ok=4 fail=1 over1s=2 max_ms=1203\n") == {"n": 5, "ok": 4, "fail": 1, "over1s": 2, "max_ms": 1203}
    assert VG.network_state({"fence": {"state": "closed", "reason": "tap_down"}}) == ("closed", "tap_down")
    assert VG.network_state({}) == (None, None)


# --- vzgated: the Mac ----------------------------------------------------------------


IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
	inet6 ::1 prefixlen 128
	inet 127.0.0.2 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether 00:00:5e:00:53:01
	inet6 fe80::1c%en0 prefixlen 64 secured scopeid 0x6
	inet 192.0.2.30 netmask 0xffffff00 broadcast 192.0.2.255
awdl0: flags=8943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
	inet6 fe80::2%awdl0 prefixlen 64 scopeid 0x8
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
	inet 100.100.7.9 --> 100.100.7.9 netmask 0xffffffff
bridge100: flags=8a63<UP,BROADCAST,SMART,RUNNING,ALLMULTI,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.64.1 netmask 0xffffff00 broadcast 192.168.64.255
	inet6 fe80::14a3:12ff:fe00:6464%bridge100 prefixlen 64 scopeid 0x15
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 169.254.10.3 netmask 0xffff0000
utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400
	inet 10.8.0.2 --> 10.8.0.1 netmask 0xffffff00
"""


def test_vz_mac_addresses_and_roles():
    got = [(a.iface, a.addr, a.role) for a in VG.parse_ifconfig(IFCONFIG)]
    assert got == [("lo0", "127.0.0.1", "loopback"), ("en0", "192.0.2.30", "lan"), ("utun4", "100.100.7.9", "tailnet"),
                   ("bridge100", "192.168.64.1", "bridge"), ("utun5", "10.8.0.2", "other")]
    assert VG.parse_ifconfig_link_local6(IFCONFIG, "bridge100") == "fe80::14a3:12ff:fe00:6464"
    assert VG.parse_ifconfig_link_local6(IFCONFIG, "en9") is None
    route = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.0.2.1\n  interface: en0\n"
    assert VG.parse_route_default(route) == "192.0.2.1"
    assert VG.parse_route_default("route: writing to routing socket: not in table\n") is None
    listeners = VG.plan_listeners(VG.parse_ifconfig(IFCONFIG), 47320)
    assert len(listeners) == 15 and {l.role for l in listeners} == set(VG.VZ_ROLES)


ISO_ARGV = ["vfkit", "--cpus", "2", "--kernel-cmdline", "console=hvc0 init=/sbin/init shed.name=c4-iso shed.upper=/dev/vda",
            "--device", "virtio-blk,path=/s0/home/uppers/c4-iso/upper.ext4",
            "--device", "virtio-net,unixSocketPath=/s0/home/s/n/45dee3c1c56abf92/nic.sock,mac=02:90:22:59:0b:82",
            "--device", "virtio-serial,logFilePath=/s0/console.log"]


def test_vz_vfkit_nic_arguments():
    open_argv = [a if not a.startswith("virtio-net") else "virtio-net,nat" for a in ISO_ARGV]
    open_argv = [a.replace("shed.name=c4-iso", "shed.name=c4-open") for a in open_argv]
    assert VG.vfkit_shed_name(ISO_ARGV) == "c4-iso" and VG.vfkit_shed_name(open_argv) == "c4-open"
    assert VG.open_nic_problem(open_argv) is None
    assert VG.open_nic_problem(ISO_ARGV)
    assert VG.open_nic_problem(open_argv + ["--device", "virtio-net,nat,mac=02:00:00:00:00:01"])
    assert VG.restricted_nic_problem(ISO_ARGV, "/s0/home/s", "45dee3c1c56abf92") is None
    assert VG.restricted_nic_problem(ISO_ARGV, "/s0/home/s", "0000000000000000")
    assert VG.restricted_nic_problem(open_argv, "/s0/home/s", "45dee3c1c56abf92")
    assert VG.holder_dir(["/b", "vz-net", "holder", "--dir", "/s/n/abc", "--guest-mac", "x"]) == "/s/n/abc"


def test_vz_negctl_marks():
    assert VG.negctl_marks(b"\x00 +vznet_negctl \x00 vzstack.Build") == []
    assert VG.negctl_marks(b"...vznet.vznetNegativeControlAdmitAll...") == ["vznetNegativeControlAdmitAll"]
    assert VG.negctl_marks(b"build\t-tags=vznet_negctl\n") == ["-tags=vznet_negctl"]


HOLDER_LOG = """[vz-net holder 43471] 2026/12/04 19:38:23 bound /s/n/45dee3c1c56abf92/nic.sock and /s/n/45dee3c1c56abf92/ctl.sock; child 43472 started
[vz-net holder 44563] 2026/12/04 19:39:24 stack child 44564 started from /s0/src/bin/shed-server (build "v0.14.1-7-g3ebea804-dirty (3ebea804)"), generation 0 applied
[vz-net stack 44564] 2026/12/04 19:39:24 vznet: P7: the NIC's peer is "/s/n/45dee3c1c56abf92/vfkit-ae16-6aa3.sock"
[vz-net holder 44563] 2026/12/04 19:45:01 stack child 45900 started from /s0/ctl/shed-server (build "v0.14.1-ctl (3ebea804) +vznet_negctl"), generation 3 applied
"""


def test_vz_holder_log_child_starts():
    got = VG.parse_child_starts(HOLDER_LOG)
    assert got == [VG.ChildStart(44563, 44564, "/s0/src/bin/shed-server", "v0.14.1-7-g3ebea804-dirty (3ebea804)", 0),
                   VG.ChildStart(44563, 45900, "/s0/ctl/shed-server", "v0.14.1-ctl (3ebea804) +vznet_negctl", 3)]
    assert VG.helper_log_path("/i", "a") == "/i/a/vz-net.log" and VG.audit_path("/i", "a") == "/i/a/network-audit.jsonl"


def _hit(listen, src, proto="tcp"):
    return TW.Hit(ts=1.0, proto=proto, listen=listen, src_ip=src, src_port=40000)


def test_vz_tripwire_hits_beyond_the_suites_contacts():
    k = ("tcp", "192.0.2.30:47320")
    assert VG.excess_hits({k: 3}, {k: 4}, {k: 1}, [k]) == 0  # the trailing heartbeat only
    assert VG.excess_hits({k: 3}, {k: 6}, {k: 1}, [k]) == 2  # two more: the probe's
    with pytest.raises(TW.TripwireError):
        VG.excess_hits({k: 3}, {k: 2}, {k: 1}, [k])
    hits = [_hit("192.0.2.30:47320", "192.0.2.30"), _hit("192.0.2.30:47320", "192.168.64.2"),
            _hit("192.0.2.30:47320", "127.0.0.1")]
    assert VG.ledger_problems({}, hits, {"192.0.2.30", "127.0.0.1"}, {k: 2}, {"192.168.64.2"}) == []
    assert VG.ledger_problems({}, hits, {"192.0.2.30", "127.0.0.1"}, {k: 1}, {"192.168.64.2"})
    stray = hits + [_hit("192.0.2.30:47320", "192.168.127.2")]
    assert any("192.168.127.2" in p for p in VG.ledger_problems({}, stray, {"192.0.2.30", "127.0.0.1"}, {k: 2},
                                                                {"192.168.64.2"}))


# --- the shared probe scripts find the NIC (P9), Firecracker unchanged -------------------------


def _raw_with(tmp_path, route: str, addrs: dict[str, str]):
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    cases = "".join(f'  *"dev {dev}"*) echo "{line}";;\n' for dev, line in addrs.items())
    (bin_ / "ip").write_text("#!/bin/bash\ncase \"$*\" in\n  *route*) printf '%s\\n' " + repr(route) + ";;\n"
                             + cases + "esac\n")
    (bin_ / "sudo").write_text('#!/bin/bash\n[ "$1" = -n ] && shift\n[ "$1" = true ] && exit 0\nexec "$@"\n')
    (bin_ / "perl").write_text('#!/bin/bash\nfor a in "$@"; do last=$a; done\necho "RESULT reached src=$last"\n')
    for f in ("ip", "sudo", "perl"):
        (bin_ / f).chmod(0o755)
    probe = tmp_path / "probe.sh"
    probe.write_text(G.PROBE_SCRIPT)
    r = subprocess.run(["bash", str(probe), "raw", "192.0.2.30", "47321"], capture_output=True, text=True, timeout=30,
                       env=dict(os.environ, PATH=f"{bin_}:{os.environ['PATH']}"))
    return r.stdout


def test_probe_raw_kind_uses_the_default_routes_nic(tmp_path):
    vz = _raw_with(tmp_path, "default via 192.168.127.1 dev enp0s1 proto dhcp src 192.168.127.2 metric 1024",
                   {"enp0s1": "2: enp0s1    inet 192.168.127.2/24 brd 192.168.127.255 scope global dynamic enp0s1"})
    assert "src=192.168.127.2" in vz, vz
    fc = _raw_with(tmp_path, "default via 172.30.0.1 dev eth0",
                   {"eth0": "2: eth0    inet 172.30.0.5/24 brd 172.30.0.255 scope global eth0"})
    assert "src=172.30.0.5" in fc, fc
    # No default route: eth0, as before.
    none = _raw_with(tmp_path, "", {"eth0": "2: eth0    inet 172.30.0.9/24 scope global eth0"})
    assert "src=172.30.0.9" in none, none


def test_nested_script_takes_the_nic():
    assert 'NIC=${2:-$(ip -4 -o route show default' in G.NESTED_SCRIPT
    assert G.NESTED_SCRIPT.count('-o "$NIC" -j MASQUERADE') == 2 and "-o eth0" not in G.NESTED_SCRIPT


# --- review round 1 -------------------------------------------------------------------


def test_serverid_mac_root_problem_is_shared():
    home = "/home/someone"
    assert SM.root_problem("/scratch/r", home) is None
    for root, word in (("/", "scratch root"), ("/tmp", "scratch root"), ("/private/var", "scratch root"),
                       (home, "scratch root"), ("/home", "scratch root"), ("/opt/homebrew/x", "/opt/homebrew"),
                       (f"{home}/.ssh/k", "~/.ssh"), (f"{home}/.config/shed", "~/.config/shed"), ("rel", "absolute")):
        assert word in (SM.root_problem(root, home) or ""), root
    assert VG.FORBIDDEN_PREFIXES == SM.FORBIDDEN_PREFIXES


def test_serverid_mac_cli_dir_and_config_dirs_resolve(tmp_path):
    root = tmp_path / "root"
    home = root / "home"
    home.mkdir(parents=True)
    outside = tmp_path / "real-home"
    (outside / ".shed").mkdir(parents=True)
    assert SM.cli_dir_problem(str(root), str(home)) is None
    (home / ".shed").symlink_to(outside / ".shed")
    assert "outside the scratch HOME" in SM.cli_dir_problem(str(root), str(home))
    assert "not under the private root" in SM.cli_dir_problem(str(root), str(outside))
    # A configured directory that is a symlink inside the root to another store.
    (root / "inst").symlink_to(outside)
    cfg = SM.ServerConfig(18443, 12222, str(root / "state"), str(root / "s"), str(root / "inst"), "vz")
    e = _expect(str(root), state_dir=str(root / "state"), socket_dir=str(root / "s"))
    problems = SM.config_problems(cfg, e)
    assert len(problems) == 1 and "vz.instance_dir" in problems[0], problems
    # A relative instance directory is the server's working directory's,
    # not the run's: refused, never resolved against this one.
    (root / "instances").mkdir()
    rel = os.path.relpath(root / "instances")
    cfg = SM.ServerConfig(18443, 12222, str(root / "state"), str(root / "s"), rel, "vz")
    problems = SM.config_problems(cfg, e)
    assert len(problems) == 1 and "relative" in problems[0], problems


def test_vz_incomplete_control_is_invalid():
    v = VG.incomplete_control("admit", "the child was not replaced", VG.vz_catalogue())
    assert v.report.splitlines()[0] == G.CONTROL_INVALID and not v.valid
    assert v.record()["bypass_shown"] is False and set(v.expected) == set(VG.ADMIT_FLIPS)


def test_vz_tripwire_child_is_reaped_when_startup_fails(tmp_path, monkeypatch):
    """The tripwire program opened its listeners, then pinning it failed:
    the direct child is stopped and reaped through its own handle."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    tw = VG.MacTripwire(str(tmp_path), [TW.Listener("tcp", "127.0.0.1", port, VG.ROLE_LOOPBACK, "lo")])

    def refuse(pid):
        raise MP.NoProcess(f"pid {pid}: refused for the test")

    monkeypatch.setattr(VG.MP, "read", refuse)
    with pytest.raises(MP.NoProcess):
        tw.start()
    assert tw._popen.poll() is not None, "the unpinned tripwire child still runs"
    tw.stop()
    assert not os.path.exists(tw.dir)


# --- the server's start and restore (review findings 16-18) ---------------------


def _start_expect(root: Path, pid_dir: Path) -> SM.Expect:
    return _expect(str(root), pid_file=str(pid_dir / "server.pid"), log_path=str(root / "server.log"))


def _launched(pid: int):
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=f"{pid}\n", stderr="")
    return calls, run


def test_serverid_mac_start_refuses_before_launch_when_the_pid_file_cannot_be_written(tmp_path, monkeypatch):
    """A pid directory that cannot be written stops the start before the
    server is launched: never a new server behind a stale pid file."""
    root = tmp_path.resolve()
    calls, run = _launched(4242)
    monkeypatch.setattr(SM.subprocess, "run", run)
    with pytest.raises(OSError):
        SM.start(_start_expect(root, root / "missing"), "/b/shed-server", "/c.yaml", {})
    assert calls == []


def test_serverid_mac_start_stops_the_server_when_publication_fails(tmp_path, monkeypatch):
    """The pid is published by rename; a rename that fails after the launch
    stops the server just started (verified as that process), leaves no
    staging file and re-raises."""
    root = tmp_path.resolve()
    (root / "d").mkdir()
    binary, config = "/b/shed-server", "/c.yaml"
    calls, run = _launched(4242)
    monkeypatch.setattr(SM.subprocess, "run", run)

    def no_rename(src, dst):
        raise OSError("rename refused")
    monkeypatch.setattr(SM.os, "replace", no_rename)
    proc = MP.Proc(pid=4242, start=1, argv=(binary, "serve", "--config", config), exe=binary)
    monkeypatch.setattr(SM.MP, "read", lambda pid: proc)
    monkeypatch.setattr(SM.MP, "executable", lambda pid: binary)
    stopped = []
    monkeypatch.setattr(SM.MP, "stop_verified", lambda p, timeout=30.0: stopped.append(p))
    with pytest.raises(OSError, match="rename refused"):
        SM.start(_start_expect(root, root / "d"), binary, config, {})
    assert len(calls) == 1 and stopped == [proc]
    assert list((root / "d").iterdir()) == []

    # Another process at the pid: nothing is signalled, and the error says so.
    stopped.clear()
    other = MP.Proc(pid=4242, start=1, argv=("/usr/bin/other",), exe="/usr/bin/other")
    monkeypatch.setattr(SM.MP, "read", lambda pid: other)
    monkeypatch.setattr(SM.MP, "executable", lambda pid: "/usr/bin/other")
    with pytest.raises(RuntimeError, match="not signalled"):
        SM.start(_start_expect(root, root / "d"), binary, config, {})
    assert stopped == [] and list((root / "d").iterdir()) == []


def test_serverid_mac_start_publishes_the_pid(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    (root / "d").mkdir()
    _, run = _launched(4242)
    monkeypatch.setattr(SM.subprocess, "run", run)
    assert SM.start(_start_expect(root, root / "d"), "/b/shed-server", "/c.yaml", {}) == 4242
    assert (root / "d" / "server.pid").read_text() == "4242\n"
    assert [p.name for p in (root / "d").iterdir()] == ["server.pid"]


def test_serverid_mac_start_publishes_through_a_symlinked_pid_file(tmp_path, monkeypatch):
    """A pid file that is a link inside the root is published to its
    target, the file verify() reads through the link."""
    root = tmp_path.resolve()
    (root / "pids").mkdir()
    (root / "pids" / "active.pid").write_text("1\n")
    (root / "server.pid").symlink_to(root / "pids" / "active.pid")
    _, run = _launched(4242)
    monkeypatch.setattr(SM.subprocess, "run", run)
    e = _expect(str(root), pid_file=str(root / "server.pid"), log_path=str(root / "server.log"))
    assert SM.start(e, "/b/shed-server", "/c.yaml", {}) == 4242
    assert (root / "server.pid").read_text() == "4242\n"
    assert sorted(p.name for p in (root / "pids").iterdir()) == ["active.pid"]


def test_serverid_mac_child_pid_reused_meanwhile_is_refused(monkeypatch):
    """A child pid from the snapshot that another holder's stack took over
    before it was read is not taken for this holder's child."""
    holder = MP.Proc(pid=10, start=1, argv=("/b/shed-server", "vz-net", "holder"), exe="/b/shed-server")
    child = MP.Proc(pid=11, start=2, argv=("/b/shed-server", "vz-net", "stack"), exe="/b/shed-server")
    monkeypatch.setattr(SM.MP, "children", lambda pid: [11])
    monkeypatch.setattr(SM.MP, "read", lambda pid: child)
    monkeypatch.setattr(SM.MP, "same", lambda p: True)
    monkeypatch.setattr(SM.MP, "ppids", lambda: {11: 10})
    assert SM.verified_child(holder) == child
    monkeypatch.setattr(SM.MP, "ppids", lambda: {11: 20})  # another holder's now
    with pytest.raises(ValueError, match="changed while it was read"):
        SM.verified_child(holder)


def _nv():
    import test_network_gated_vz as NV  # the suite's helpers; its cases skip off the Mac
    return NV


class _Failed(Exception):
    pass


def _control_run(**target):
    from types import SimpleNamespace
    t = SimpleNamespace(controls=frozenset({"admit", "wildcard"}), control_binary="/b/ctl", wildcard_rules=("wild",),
                        binary="/b/shed-server", binary2=None, config="/c.yaml", https_port=1, ssh_port=2,
                        report_path="", control_verdict="", **target)
    return SimpleNamespace(target=t, tripwire=SimpleNamespace(listeners=[]), hosts={"a": "x.test"}, variables={})


@pytest.mark.parametrize("control", ["admit", "wildcard"])
def test_vz_negative_control_baseline_that_times_out_is_invalid(monkeypatch, control):
    """A baseline probe run that does not complete is the control's INVALID
    verdict (not a bare error), and the admit control restores nothing it
    did not switch."""
    NV = _nv()
    verdicts, restored = [], []

    def finish(run, verdict):
        verdicts.append(verdict)
        raise _Failed(verdict.report)

    def timeout(*a, **kw):
        raise subprocess.TimeoutExpired(["probe"], 30)
    monkeypatch.setattr(NV, "finish_control", finish)
    monkeypatch.setattr(NV, "control_rows", lambda run, probes: ([], [], {}))
    monkeypatch.setattr(NV, "run_probes_once", timeout)
    monkeypatch.setattr(NV, "restore_server", lambda run: restored.append(run))
    monkeypatch.setattr(NV, "restart_server", lambda run, **kw: pytest.fail("restarted"))
    monkeypatch.setattr(NV, "create", lambda *a: pytest.fail("created"))
    monkeypatch.setattr(NV, "delete", lambda *a: None)
    monkeypatch.setattr(NV, "shed", lambda *a, **kw: subprocess.CompletedProcess(
        a, 0, stdout=json.dumps({"rule_sets": [{"name": "wild", "allow": [{"host": "*.test"}]}]}), stderr=""))
    case = NV.test_negative_control_admit_all if control == "admit" else NV.test_negative_control_wildcard
    with pytest.raises(_Failed):
        case(_control_run(), "g")
    assert len(verdicts) == 1 and verdicts[0].report.startswith(G.CONTROL_INVALID), verdicts
    assert "TimeoutExpired" in verdicts[0].report or "timed out" in verdicts[0].report
    assert restored == []


def test_vz_negative_control_cleanup_failure_is_invalid(monkeypatch):
    """A wildcard control whose shed is not deleted ends in an INVALID
    verdict naming it, never a bare error with no verdict."""
    NV = _nv()
    verdicts = []

    def finish(run, verdict):
        verdicts.append(verdict)
        raise _Failed(verdict.report)

    def undeleted(*a):
        raise AssertionError("still listed")
    monkeypatch.setattr(NV, "finish_control", finish)
    monkeypatch.setattr(NV, "control_rows", lambda run, probes: ([], [], {}))
    monkeypatch.setattr(NV, "run_probes_once", lambda *a: ({}, {}))
    monkeypatch.setattr(NV, "create", lambda *a: None)
    monkeypatch.setattr(NV, "delete", undeleted)
    monkeypatch.setattr(NV, "shed", lambda *a, **kw: subprocess.CompletedProcess(
        a, 0, stdout=json.dumps({"rule_sets": [{"name": "wild", "allow": [{"host": "*.test"}]}]}), stderr=""))
    with pytest.raises(_Failed):
        NV.test_negative_control_wildcard(_control_run(), "g")
    assert len(verdicts) == 1 and verdicts[0].report.startswith(G.CONTROL_INVALID), verdicts
    assert "was not deleted" in verdicts[0].report


def _identity(exe: str, config: str, pid: int = 7) -> SM.Identity:
    return SM.Identity(proc=MP.Proc(pid=pid, start=1, argv=(exe, "serve", "--config", config), exe=exe), exe=exe,
                       config=config, home="/h", env={}, cfg=None)


def test_vz_restore_finds_the_server_started_but_not_verified(monkeypatch):
    """A restart whose verification timed out leaves its expectation
    pending: a restore verifies the server against it (not only the last
    verified one) rather than taking it for an unverifiable process."""
    NV = _nv()
    run = _control_run()
    t = run.target
    run.expect = _expect("/s0", binary="/b/other", config="/c-edited.yaml")
    run.pending = _expect("/s0", binary=t.binary, config=t.config)
    run.identity = _identity("/b/other", "/c-edited.yaml", pid=5)
    run.binaries = ("/b/other",)
    seen = []

    def verify(exp, binaries=()):
        seen.append(exp.config)
        if exp.config == t.config:
            return _identity(t.binary, t.config, pid=9)
        raise ValueError("not this one")
    monkeypatch.setattr(NV.SM, "verify", verify)
    monkeypatch.setattr(NV.SM, "start", lambda *a: pytest.fail("started another server"))
    monkeypatch.setattr(NV.MP, "tcp_listeners", lambda port: {9})
    monkeypatch.setattr(NV.os.path, "realpath", lambda p: p)
    NV.restore_server(run)
    assert seen == ["/c-edited.yaml", "/c.yaml"]
    assert run.identity.pid == 9 and run.pending is None and run.expect.config == t.config

    # Not up yet when the restore looks: it waits for the pending start.
    run.expect = _expect("/s0", binary="/b/other", config="/c-edited.yaml")
    run.pending = _expect("/s0", binary=t.binary, config=t.config)
    run.identity = _identity("/b/other", "/c-edited.yaml", pid=5)
    monkeypatch.setattr(NV.SM, "verify", lambda exp, binaries=(): (_ for _ in ()).throw(ValueError("down")))
    waited = []

    def wait_verified(exp, binaries, not_pid, timeout=90.0):
        waited.append((exp.config, not_pid))
        return _identity(t.binary, t.config, pid=11)
    monkeypatch.setattr(NV.SM, "wait_verified", wait_verified)
    NV.restore_server(run)
    assert waited == [("/c.yaml", 5)] and run.identity.pid == 11 and run.pending is None
