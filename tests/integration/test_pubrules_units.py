"""Server-free unit tests of plan 047 S11's live fixtures
(`fixtures/pubrules.py`; the directory link in `fixtures/serverid.py`,
`fixtures/serverid_mac.py`, `fixtures/gated.py` and `fixtures/vzgated.py`).
Runs in `make test-integration-units` (CI)."""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import subprocess
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from fixtures import gated as G
from fixtures import pubrules as P
from fixtures import serverid as SID
from fixtures import serverid_mac as SM
from fixtures import vzgated as VG

REPO = Path(__file__).resolve().parents[2]
ISSUER = "http://127.0.0.1:47400"
CID = "srv_" + "0123456789abcdef" * 2


def _env(**over):
    env = {"SHED_PUBRULES_CONTROL": "/var/tmp/pubrules/control", "SHED_PUBRULES_ISSUER": ISSUER,
           "SHED_PUBRULES_SERVER_NAME": "third"}
    env.update(over)
    return env


def _settings(tmp: Path) -> P.Settings:
    return P.settings_from_env(_env(SHED_PUBRULES_CONTROL=str(tmp / "pr" / "control")))


def _local(cmd: str, input=None) -> subprocess.CompletedProcess:
    return P.Host(None).run(cmd, input=input, timeout=30)


# --- settings ----------------------------------------------------------------


def test_settings_from_env_and_its_refusals():
    s = P.settings_from_env(_env())
    assert (s.control, s.issuer, s.server_name, s.root, s.port, s.listen) == (
        "/var/tmp/pubrules/control", ISSUER, "third", "/var/tmp/pubrules", 47400, "127.0.0.1:47400")
    assert (s.out, s.err, s.pidfile, s.file("rules.json")) == (
        "/var/tmp/pubrules/service.out", "/var/tmp/pubrules/service.err", "/var/tmp/pubrules/service.pid",
        "/var/tmp/pubrules/control/rules.json")
    assert P.settings_from_env(_env(SHED_PUBRULES_CONTROL="/var/tmp/pubrules/control/")).control == s.control
    for over, words in (
        ({"SHED_PUBRULES_CONTROL": "var/tmp/pubrules/control"}, "not an absolute path"),
        ({"SHED_PUBRULES_CONTROL": "/var/tmp/pubrules/ctl"}, "<dir>/control"),
        ({"SHED_PUBRULES_CONTROL": "/tmp/control"}, "shared directory"),
        ({"SHED_PUBRULES_CONTROL": "/Users/control"}, "shared directory"),
        ({"SHED_PUBRULES_ISSUER": "https://127.0.0.1:47400"}, "not http://127.0.0.1"),
        ({"SHED_PUBRULES_ISSUER": "http://localhost:47400"}, "not http://127.0.0.1"),
        ({"SHED_PUBRULES_ISSUER": "http://192.0.2.1:47400"}, "not http://127.0.0.1"),
        ({"SHED_PUBRULES_ISSUER": "http://127.0.0.1:47400/"}, "not http://127.0.0.1"),
        ({"SHED_PUBRULES_ISSUER": "http://127.0.0.1:80"}, "high port"),
        ({"SHED_PUBRULES_ISSUER": "http://127.0.0.1:07400"}, "high port"),
        ({"SHED_PUBRULES_SERVER_NAME": "third server"}, "not 1 to 63"),
        ({"SHED_PUBRULES_SERVER_NAME": "-third"}, "not 1 to 63"),
        ({"SHED_PUBRULES_SERVER_NAME": ""}, "unset: SHED_PUBRULES_SERVER_NAME"),
    ):
        with pytest.raises(ValueError, match=re.escape(words)):
            P.settings_from_env(_env(**over))


def test_unset_variables_are_named_for_each_backend():
    assert P.missing_settings({}) == list(P.VARIABLES)
    assert P.missing_settings(_env(SHED_PUBRULES_ISSUER=" ")) == ["SHED_PUBRULES_ISSUER"]
    why = P.unavailable("fc", _env(SHED_PUBRULES_ISSUER=""))
    assert "SHED_PUBRULES_ISSUER" in why and "SHED_GATED_SERVER" in why and "SHED_NETPOL_TABLE" in why
    why = P.unavailable("vz", _env(), platform="darwin")
    assert "SHED_VZGATED_SERVER" in why and "SHED_PUBRULES" not in why
    assert P.unavailable("vz", _env(), platform="linux") == "the [vz] case runs on the Mac"
    gated_env = {k: "x" for k in G.REQUIRED}
    assert P.unavailable("fc", {**_env(), **gated_env}) is None
    with pytest.raises(ValueError):
        P.unavailable("remote", _env())


def test_the_module_skips_naming_the_unset_variables(tmp_path):
    """Collected with nothing set, every case skips before any fixture,
    naming the suite's variables (no server is reached)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SHED_PUBRULES_", "SHED_GATED_", "SHED_VZGATED_"))}
    env["SHED_PUBRULES_ISSUER"] = ISSUER
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", "test_published_rules.py"],
                       cwd=Path(__file__).parent, env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    cases = len(re.findall(r"^def test_", (Path(__file__).parent / "test_published_rules.py").read_text(), re.M))
    assert cases >= 17 and f"{cases * len(P.BACKENDS)} skipped" in r.stdout, r.stdout
    assert "passed" not in r.stdout and "error" not in r.stdout.lower(), r.stdout
    assert "SHED_PUBRULES_CONTROL, SHED_PUBRULES_SERVER_NAME" in r.stdout, r.stdout
    assert "SHED_PUBRULES_ISSUER" not in r.stdout.split("short test summary")[-1], r.stdout


def test_placement_of_the_service_directory():
    s = P.settings_from_env(_env(SHED_PUBRULES_CONTROL="/srv/third/pubrules/control"))
    assert P.placement_problems(s, ["/srv/third/state", "/srv/third/run", ""]) == []
    assert P.placement_problems(s, ["/srv/third"]) == ["the service's directory /srv/third/pubrules overlaps the server's directory /srv/third"]
    assert P.placement_problems(s, ["/srv/third/pubrules/control/x"]) != []
    assert P.placement_problems(s, ["/srv/third/pubrules"]) != []
    # The Mac: under the scratch root, and still outside the server's directories.
    assert P.placement_problems(s, ["/srv/third/state"], private_root="/srv/third") == []
    assert P.placement_problems(s, [], private_root="/srv/other") == [
        "the service's directory /srv/third/pubrules is not under the scratch root /srv/other"]


# --- the host commands, run here -------------------------------------------------------


def test_write_remove_size_and_read_round_trip(tmp_path):
    d = tmp_path / "control"
    d.mkdir(mode=0o700)
    f = d / "rules.json"
    r = _local(P.write_command(str(f)), input="one\n")
    assert r.returncode == 0 and "WROTE" in r.stdout.split(), r.stderr
    assert f.read_text() == "one\n" and stat.S_IMODE(f.stat().st_mode) == 0o600
    # Replaced whole, never appended; no temporary file left.
    r = _local(P.write_command(str(f)), input="two\n")
    assert r.returncode == 0 and f.read_text() == "two\n"
    assert sorted(p.name for p in d.iterdir()) == ["rules.json"]
    # A link where a file was is replaced, never written through.
    target = tmp_path / "elsewhere"
    target.write_text("keep\n")
    f.unlink()
    f.symlink_to(target)
    assert _local(P.write_command(str(f)), input="three\n").returncode == 0
    assert target.read_text() == "keep\n" and not f.is_symlink() and f.read_text() == "three\n"
    assert _local(P.size_command(str(f))).stdout.strip() == "6"
    assert _local(P.size_command(str(d / "missing"))).stdout.strip() == "0"
    assert _local(P.read_from_command(str(f), 2)).stdout == "ree\n"
    assert _local(P.read_from_command(str(f), 0)).stdout == "three\n"
    with pytest.raises(ValueError):
        P.read_from_command(str(f), -1)
    r = _local(P.remove_command(str(f)))
    assert r.returncode == 0 and "REMOVED" in r.stdout and not f.exists()
    assert _local(P.remove_command(str(f))).returncode == 0  # already gone


def test_the_rules_writer(tmp_path):
    s = _settings(tmp_path)
    svc = P.Service(P.Host(None), s)
    svc.prepare()
    assert stat.S_IMODE(Path(s.control).stat().st_mode) == 0o700 and stat.S_IMODE(Path(s.root).stat().st_mode) == 0o700
    doc = P.rules_document(5, {"org-web": {"rules": [{"host": "example.com"}]}},
                           {"default_mode": "gated", "modes": ["gated", "none"], "default_rule_sets": ["org-web"]},
                           servers={"third": {"modes": ["none"]}})
    svc.write_rules(doc)
    rules = Path(s.file(P.RULES_FILE))
    assert json.loads(rules.read_text()) == {"revision": 5, "document": {
        "rule_sets": {"org-web": {"rules": [{"host": "example.com"}]}},
        "people": {"default_mode": "gated", "modes": ["gated", "none"], "default_rule_sets": ["org-web"]},
        "servers": {"third": {"modes": ["none"]}}}}
    assert stat.S_IMODE(rules.stat().st_mode) == 0o600
    raw = b'{"version":1,"revision":4,"rule_sets":{},"people":{}}'
    svc.write_member(raw)
    assert Path(s.file(P.MEMBER_FILE)).read_bytes() == raw
    with pytest.raises(ValueError):
        svc.write_member(b"")
    # A malformed rules file is refused before anything is written.
    for bad in (b"[]", b'{"revision": 6}', b'{"revision": 0, "document": {"rule_sets": {}, "people": {}}}',
                b'{"revision": 6, "document": {"rule_sets": {}, "people": {}, "extra": {}}}', b"not json"):
        with pytest.raises(ValueError):
            svc.write_rules(bad)
    assert json.loads(rules.read_text())["revision"] == 5
    svc.write_member(None)
    assert not Path(s.file(P.MEMBER_FILE)).exists() and rules.exists()
    svc.write_member(raw)
    svc.clear()
    assert not rules.exists() and not Path(s.file(P.MEMBER_FILE)).exists()
    svc.write_codes({"third": "c0de"})
    assert Path(s.file(P.CODES_FILE)).read_text() == "third c0de\n"
    svc.write_codes({})
    assert Path(s.file(P.CODES_FILE)).read_text() == ""


def test_rules_document_shape():
    assert json.loads(P.rules_document(1, {}, {})) == {"revision": 1, "document": {"rule_sets": {}, "people": {}}}
    assert json.loads(P.rules_document(P.MAX_REVISION, {}, {}))["revision"] == 2 ** 53 - 1
    for args in ((0, {}, {}), (2 ** 53, {}, {}), (True, {}, {}), ("3", {}, {}), (1, [], {}), (1, {}, None)):
        with pytest.raises(ValueError):
            P.rules_document(*args)
    with pytest.raises(ValueError):
        P.rules_document(1, {}, {}, servers={"": {}})
    with pytest.raises(ValueError):
        P.rules_document(1, {}, {}, servers={"third": []})
    assert P.check_rules_file(P.rules_document(2, {}, {}, servers={})) == P.rules_document(2, {}, {}, servers={})


# A stand-in for shed-directory-ref: prints its address as the real one
# does, logs one pull, then waits.
FAKE_SERVICE = textwrap.dedent('''\
    #!/usr/bin/env python3
    import sys, time
    a = dict(zip(sys.argv[1::2], sys.argv[2::2]))
    print("listening on http://" + a["--listen"], flush=True)
    print("2026/12/11 10:00:00 directory pull by %s: rules version 0, revision accepted 0, revision in force 0"
          % "srv_0123456789abcdef0123456789abcdef", file=sys.stderr, flush=True)
    time.sleep(60)
''')


def test_start_and_stop_only_this_service(tmp_path):
    s = _settings(tmp_path)
    binary = tmp_path / "bin" / P.SERVICE_EXE
    binary.parent.mkdir()
    binary.write_text(FAKE_SERVICE)
    binary.chmod(0o755)
    svc = P.Service(P.Host(None), s)
    assert svc.start(str(binary), timeout=15) == ISSUER
    pid = int(Path(s.pidfile).read_text())
    try:
        # Refused while it runs.
        with pytest.raises(P.ServiceError, match="RUNNING"):
            svc.start(str(binary), timeout=5)
        pulls = svc.wait_pull(0, CID, timeout=10)
        assert [p.headers for p in pulls] == [(0, 0, 0)]
        assert svc.log_size() > 0 and svc.pulls_since(svc.log_size(), CID) == []
        assert svc.stop() == f"STOPPED {pid}"
        assert not Path(s.pidfile).exists()
    finally:
        _kill_quietly(pid)
    assert svc.stop() == "NOPID"
    # A pid file naming another process: refused, the process left alone.
    other = subprocess.Popen(["sleep", "30"])
    try:
        Path(s.pidfile).write_text(f"{other.pid}\n")
        with pytest.raises(P.ServiceError, match="NOTOURS"):
            svc.stop()
        assert other.poll() is None
    finally:
        other.kill()
        other.wait()
    # A pid file naming nothing that runs: removed.
    assert svc.stop() == f"GONE {other.pid}" and not Path(s.pidfile).exists()
    with pytest.raises(ValueError):
        P.start_command("shed-directory-ref", s)
    with pytest.raises(ValueError):
        P.start_command("/usr/bin/sleep", s)


def _kill_quietly(pid: int) -> None:
    try:
        os.kill(pid, 9)
    except OSError:
        pass


# --- the service's identity and its words -------------------------------------------------


def test_service_identity():
    s = P.settings_from_env(_env())
    good = {"pid": 77, "exe": "/home/u/bin/test/shed-directory-ref",
            "argv": ["/home/u/bin/test/shed-directory-ref", "--control", "/var/tmp/pubrules/control",
                     "--listen", "127.0.0.1:47400"]}
    assert P.service_problem([good], s) is None
    assert P.service_problem([{**good, "argv": good["argv"] + ["--issuer", ISSUER]}], s) is None
    assert P.service_problem([{**good, "argv": [good["argv"][0], "--control=/var/tmp/pubrules/control/",
                                                "-listen=127.0.0.1:47400"]}], s) is None
    for listeners, words in (
        ([], "0 processes listen on port 47400"),
        ([good, {**good, "pid": 78}], "2 processes"),
        ([{**good, "exe": "/usr/bin/python3"}], "not shed-directory-ref"),
        ([{**good, "argv": good["argv"][:3] + ["--listen", "127.0.0.1:47401"]}], "listens on '127.0.0.1:47401'"),
        ([{**good, "argv": [good["argv"][0], "--control", "/var/tmp/other/control", "--listen", "127.0.0.1:47400"]}],
         "serves the control directory '/var/tmp/other/control'"),
        ([{**good, "argv": [good["argv"][0], "--control", "control", "--listen", "127.0.0.1:47400"]}],
         "serves the control directory 'control'"),
        ([{**good, "argv": good["argv"] + ["--issuer", "http://127.0.0.1:47999"]}], "serves as"),
        ([{**good, "argv": good["argv"] + ["stray"]}], "not flags only"),
    ):
        assert words in (P.service_problem(listeners, s) or ""), (listeners, P.service_problem(listeners, s))


def _go_format(path: str, prefix: str) -> str:
    """The Go format string in path that starts with prefix."""
    text = (REPO / path).read_text()
    m = re.search(r'"(' + re.escape(prefix) + r'[^"%]*%[^"]*)"', text)
    assert m, f"{path} no longer holds a format starting {prefix!r}"
    return m.group(1).replace("\\n", "")


def _fill(fmt: str, *values) -> str:
    out = fmt
    for v in values:
        out = re.sub(r"%[sdq]", str(v).replace("\\", "\\\\"), out, count=1)
    assert "%" not in out, out
    return out


def test_the_parsers_follow_the_reference_services_own_words():
    """The regexes read what the Go code prints, so a reworded line fails
    here, not in a live run."""
    pull = _fill(_go_format("internal/directory/refserver/directory.go", "directory pull by "), CID, 1, 7, 6)
    log = f"2026/12/11 10:00:00 {pull}\n2026/12/11 10:00:01 token request: scope=\"directory:read\"\n"
    assert [p.headers for p in P.parse_pulls(log, CID)] == [(1, 7, 6)]
    listening = _fill(_go_format("internal/directory/refserver/cmd/shed-directory-ref/main.go", "listening on "), ISSUER)
    enrolled = _fill(_go_format("internal/directory/refserver/cmd/shed-directory-ref/main.go", "enrolled "), "third", CID)
    assert P.parse_issuer(listening + "\n") == ISSUER
    assert P.parse_enrolled(enrolled + "\n", "third") == CID
    report = _fill(_go_format("cmd/shed-server/directory_enroll.go", "Enrolled with the account service at "),
                   ISSUER, CID, "example", '"third"')
    assert P.parse_enrol_client_id(report) == CID


def test_pulls_and_the_headers_judge():
    other = "srv_" + "f" * 32
    log = "\n".join([
        f"2026/12/11 10:00:00 directory pull by {CID}: rules version 0, revision accepted 0, revision in force 0",
        f"2026/12/11 10:00:01 directory pull by {other}: rules version 1, revision accepted 9, revision in force 9",
        f"2026/12/11 10:00:02 directory pull by {CID}: rules version 1, revision accepted 5, revision in force 4",
        "2026/12/11 10:00:03 directory refused: no server has the token's client id",
    ]) + "\n"
    assert [p.headers for p in P.parse_pulls(log, CID)] == [(0, 0, 0), (1, 5, 4)]
    assert len(P.parse_pulls(log)) == 3
    assert P.headers_problem(P.parse_pulls(log, CID), (1, 5, 4)) is None
    assert "stated rules version 1, revision accepted 5, revision in force 4; expected 0, 0, 0" in \
        P.headers_problem(P.parse_pulls(log, CID), (0, 0, 0))
    assert P.headers_problem([], (0, 0, 0)) == "the service logged no pull by the server"
    assert P.headers_problem(P.parse_pulls(log, "srv_" + "1" * 32), (0, 0, 0)) is not None
    out = f"listening on {ISSUER}\nenrolled third {other}\nenrolled other {CID}\nenrolled third {CID}\n"
    assert P.parse_enrolled(out, "third") == CID and P.parse_enrolled(out, "fourth") is None
    assert P.parse_issuer("nothing\n") is None


# --- enrolment ------------------------------------------------------------------------


def test_the_enrol_command():
    assert P.enrol_command("/srv/third/bin/shed-server", "/srv/third/server.yaml", "third", sudo=True) == \
        "sudo -n /srv/third/bin/shed-server --config /srv/third/server.yaml directory enroll --name third"
    assert P.enrol_command("/Users/me/vzg/bin/shed-server", "/Users/me/vzg/server.yaml", "vzg", sudo=False,
                           home="/Users/me/vzg/home") == (
        "env HOME=/Users/me/vzg/home /Users/me/vzg/bin/shed-server --config /Users/me/vzg/server.yaml "
        "directory enroll --name vzg")
    for args in (("shed-server", "/c", "n"), ("/x", "c.yaml", "n"), ("/x", "/c", "a b")):
        with pytest.raises(ValueError):
            P.enrol_command(*args, sudo=True)


# A stand-in for the server's own `directory enroll`: reads the code on
# standard input, finds it in the service's codes file, records the
# enrolment as the service prints it, and reports as the command does.
FAKE_ENROL = textwrap.dedent('''\
    #!/usr/bin/env python3
    import os, sys
    root = os.environ["FAKE_ROOT"]
    code = sys.stdin.readline().strip()
    name = sys.argv[sys.argv.index("--name") + 1]
    codes = dict(l.split() for l in open(os.path.join(root, "control", "codes")) if l.strip())
    if codes.get(name) != code:
        print("ENROLMENT_CODE_INVALID", file=sys.stderr); sys.exit(1)
    with open(os.path.join(root, "service.out"), "a") as f:
        f.write("enrolled %s srv_0123456789abcdef0123456789abcdef\\n" % name)
    print('Enrolled with the account service at http://127.0.0.1:47400 as srv_0123456789abcdef0123456789abcdef '
          '(organization example, name "%s").' % name)
''')


def test_enrol_writes_a_code_runs_the_servers_command_and_removes_the_code(tmp_path, monkeypatch):
    s = _settings(tmp_path)
    svc = P.Service(P.Host(None), s)
    svc.prepare()
    Path(s.out).write_text(f"listening on {ISSUER}\n")
    exe = tmp_path / "shed-server"
    exe.write_text(FAKE_ENROL)
    exe.chmod(0o755)
    monkeypatch.setenv("FAKE_ROOT", s.root)
    server = P.Server(backend="vz", target=None, expect=None, host=P.Host(None), entry="vzg",
                      identity=SimpleNamespace(exe=str(exe), config=str(tmp_path / "server.yaml"), home=str(tmp_path)))
    assert P.enrol(server, svc) == CID
    assert Path(s.file(P.CODES_FILE)).read_text() == ""
    assert svc.client_id() == CID
    # The command refuses (a wrong code): the failure is raised and the
    # code still removed.
    exe.write_text(FAKE_ENROL.replace("codes.get(name) != code", "True"))
    with pytest.raises(P.ServiceError, match="directory enroll failed"):
        P.enrol(server, svc)
    assert Path(s.file(P.CODES_FILE)).read_text() == ""
    # A report naming a client id the service did not print for this name.
    exe.write_text(FAKE_ENROL.replace('f.write("enrolled %s srv_', 'f.write("enrolled other-%s srv_'))
    Path(s.out).write_text(f"listening on {ISSUER}\n")
    with pytest.raises(P.ServiceError, match="did not print the enrolment"):
        P.enrol(server, svc)
    # Enrolled again under the same name: the old client id is disabled
    # first, every id already disabled kept.
    exe.write_text(FAKE_ENROL)
    old_id = "srv_" + "ab" * 16
    Path(s.file(P.DISABLED_FILE)).write_text(old_id + "\n")
    assert P.enrol(server, svc, replacing=CID) == CID
    assert Path(s.file(P.DISABLED_FILE)).read_text() == f"{old_id}\n{CID}\n"
    with pytest.raises(ValueError, match="not a client id"):
        svc.disable("cid-old")


# --- the server's link: serverid, serverid_mac, gated, vzgated --------------------------


def _fc_fields(directory=None):
    cfg = {"name": "gated-test", "https_port": 18477, "ssh_port": 12277, "default_backend": "firecracker",
           "state_dir": "/srv/gated-test/state",
           "firecracker": {"bridge_name": "shed-br7", "bridge_cidr": "10.77.0.1/24", "socket_dir": "/srv/gated-test/run",
                           "instance_dir": "/srv/gated-test/fc/instances"}}
    if directory is not None:
        cfg["auth"] = {"mode": "mtls", "directory": directory}
    return {
        "PID": "4242", "EXE": "/opt/shed-test/bin/shed-server",
        "STAT": "4242 (shed-server) S 1 4242 4242 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 9 0 777001 1 1",
        "CMDLINE": "/opt/shed-test/bin/shed-server\0serve\0--config\0/srv/gated-test/server.yaml\0",
        "CONFIG": yaml.safe_dump(cfg),
        "HTTPS": 'LISTEN 0 4096 *:18477 *:* users:(("shed-server",pid=4242,fd=9))',
        "SSH": 'LISTEN 0 4096 *:12277 *:* users:(("shed-server",pid=4242,fd=8))',
        "ADDRS": "lo UNKNOWN 127.0.0.1/8\nenp1s0 UP 192.0.2.10/24\nshed-br7 UP 10.77.0.1/24\n",
    }


def _fc_target(**over) -> G.GatedTarget:
    kw = dict(server="gated-test", host="fc.example.test", log_path="/srv/gated-test/server.log", rules=("bypass",),
              table="shed_gated_test", gateway="10.77.0.1", bridge="shed-br7", ssh_port=12277, https_port=18477,
              image="itest", pid_source=SID.PidSource(pidfile="/srv/gated-test/server.pid"),
              config="/srv/gated-test/server.yaml", private_root="/srv/gated-test")
    kw.update(over)
    return G.GatedTarget(**kw)


ENTRY = {"host": "fc.example.test", "api_url": "https://fc.example.test:18477", "ssh_port": 12277}


def test_serverid_checks_the_link_to_the_service():
    t = _fc_target()
    linked = G.server_expect(t, ENTRY, ISSUER)
    standalone = G.server_expect(t, ENTRY)
    assert (linked.directory_url, standalone.directory_url) == (ISSUER, None)
    assert (linked.config, linked.table, linked.bridge, linked.private_root, linked.cli_entry) == (
        t.config, t.table, t.bridge, t.private_root, ENTRY)
    ident = SID.verify(_fc_fields({"url": ISSUER, "allow_plain_http": True}), linked)
    assert ident.directory_url == ISSUER and ident.pid == 4242
    assert SID.verify(_fc_fields({"url": ISSUER + "/"}), linked).directory_url == ISSUER + "/"
    # A standalone run checks no link, either way.
    assert SID.verify(_fc_fields(), standalone).directory_url == ""
    assert SID.verify(_fc_fields({"url": "http://127.0.0.1:1"}), standalone).pid == 4242
    for fields, words in (
        (_fc_fields(), "names no account service (auth.directory), not " + ISSUER),
        (_fc_fields({"url": "http://127.0.0.1:47401"}), "names the account service http://127.0.0.1:47401, not"),
        (_fc_fields({"url": "https://directory.example.test"}), "names the account service https://directory.example.test"),
        (_fc_fields({"refresh": "1m"}), "names no account service"),
    ):
        with pytest.raises(ValueError, match=re.escape(words)):
            SID.verify(fields, linked)
    # A dataclass copy for a restart's config keeps the link.
    import dataclasses

    assert dataclasses.replace(linked, config="/srv/gated-test/case.yaml").directory_url == ISSUER


def test_serverid_mac_checks_the_link_to_the_service(tmp_path):
    root = tmp_path / "vzg"
    (root / "home").mkdir(parents=True)
    t = VG.VzTarget(server="vzg", private_root=str(root), pid_file=str(root / "server.pid"),
                    binary=str(root / "bin" / "shed-server"), config=str(root / "server.yaml"),
                    state_dir=str(root / "home" / "state"), socket_dir=str(root / "s"), https_port=18443,
                    ssh_port=12222, log_path=str(root / "server.log"), rules=("bypass",), image="full")
    linked = VG.server_expect(t, {"host": "localhost"}, ISSUER)
    assert linked.directory_url == ISSUER and linked.cli_entry == {"host": "localhost"}
    assert VG.server_expect(t, None).cli_entry == {} and VG.server_expect(t, None).directory_url is None
    assert SM.with_binary(linked, str(root / "bin" / "shed-server2")).directory_url == ISSUER
    base = {"default_backend": "vz", "https_port": 18443, "ssh_port": 12222, "state_dir": str(root / "home" / "state"),
            "vz": {"socket_dir": str(root / "s"), "instance_dir": str(root / "home" / "inst")}}
    good = SM.parse_config(yaml.safe_dump({**base, "auth": {"mode": "mtls", "directory": {"url": ISSUER}}}), str(root / "home"))
    assert good.directory_url == ISSUER and SM.config_problems(good, linked) == []
    plain = SM.parse_config(yaml.safe_dump(base), str(root / "home"))
    assert plain.directory_url == "" and SM.config_problems(plain, VG.server_expect(t, {})) == []
    assert SM.config_problems(plain, linked) == [f"{t.config} names no account service (auth.directory), not {ISSUER}"]
    other = SM.parse_config(yaml.safe_dump({**base, "auth": {"directory": {"url": "http://127.0.0.1:1"}}}), str(root / "home"))
    assert SM.config_problems(other, linked) == [f"{t.config} names the account service http://127.0.0.1:1, not {ISSUER}"]


# --- what the server shows ---------------------------------------------------------------


def _status(**d):
    directory = {"url": ISSUER, "client_id": CID, "state": "trusted", "copy": "kept", "skipped": []}
    directory.update(d)
    return {"source": "directory", "directory": directory, "users": [
        {"name": "localadmin", "admin": True, "source": "local"},
        {"name": "itest-admin", "admin": True, "source": "directory"},
        {"name": "itest-alice", "admin": False, "source": "directory"},
        {"name": "itest-bob", "admin": False, "source": "directory"}]}


PEOPLE = [{"name": "itest-admin", "admin": True, "keys": []}, {"name": "itest-alice", "admin": False, "keys": []},
          {"name": "itest-bob", "admin": False, "keys": []}]


def test_the_linked_status_judge():
    s = P.settings_from_env(_env())
    assert P.linked_problems(_status(), s, CID) == []
    assert P.linked_problems(_status(url=ISSUER + "/"), s, CID) == []
    assert P.linked_problems({"source": "config", "users": []}, s, CID) == [
        "the server takes its users from 'config', not the account service"]
    assert "not " + ISSUER in P.linked_problems(_status(url="http://127.0.0.1:1"), s, CID)[0]
    assert "enrolled as" in P.linked_problems(_status(client_id="srv_" + "1" * 32), s, CID)[0]
    assert "'no-copy'" in P.linked_problems(_status(state="no-copy", last_error="boom"), s, CID)[0]
    assert P.linked_problems({"source": "directory"}, s, CID) == ["the status has no directory member"]
    assert P.people_problems(_status(), PEOPLE) == []
    st = _status()
    st["users"] = [u for u in st["users"] if u["name"] != "itest-bob"]
    assert P.people_problems(st, PEOPLE) == ["itest-bob is not a user of the server"]
    st = _status()
    st["users"][2] = {"name": "itest-alice", "admin": False, "source": "local"}
    assert "itest-alice is a 'local' user" in P.people_problems(st, PEOPLE)[0]
    st = _status()
    st["users"][2] = {"name": "itest-alice", "admin": True, "source": "directory"}
    assert P.people_problems(st, PEOPLE) != []


def test_the_rules_shown_judge():
    # Before plan 047 S2 the status has no rules at all.
    assert P.rules_shown_problems(_status(), "Users: from the account service\n") == []
    assert P.rules_shown_problems(_status(rules={"version": 0, "accepted": 0, "in_force": 0, "refused": ""}),
                                  "Users: ...\nRules: none published\n") == []
    # Since S12 the status states version 1: the server's own statement, not
    # rules held (the real member of a server that received nothing).
    fresh = {"state": "none", "sets": 0, "revision_accepted": 0, "revision_in_force": 0, "stated_version": 1,
             "received": False}
    assert P.rules_shown_problems(_status(rules=fresh), "Rules: none published\n") == []
    assert any("revision_accepted: 2" in p for p in
               P.rules_shown_problems(_status(rules=dict(fresh, revision_accepted=2)), "Rules: none published\n"))
    for status, text, words in (
        (_status(), "Rules: revision 7 in force (accepted 7), 3 sets; this server states version 1\n", "shows rules"),
        (_status(), "Rules: refused (rules_refused:entry), no rules kept\n", "shows rules"),
        (_status(), "Rules: none published\nRules: none published\n", "2 Rules lines"),
        (_status(rules={"accepted": 7}), "", "accepted: 7"),
        (_status(rules={"revision": {"in_force": 3}}), "", "in_force: 3"),
        (_status(rules={"marker": True}), "", "marker: true"),
        (_status(rules={"reason": "rules_refused:entry"}), "", "rules_refused:entry"),
        ({**_status(), "rules": {"accepted": 2}}, "", "status' status rules"),
    ):
        problems = P.rules_shown_problems(status, text)
        assert any(words in p for p in problems), (status, text, problems)


# --- the Make target -----------------------------------------------------------------------


def _recipe(target: str) -> str:
    text = (REPO / "Makefile").read_text()
    m = re.search(rf"^{re.escape(target)}:.*\n((?:\t.*\n)+)", text, re.M)
    assert m, f"the Makefile has no {target} target"
    return m.group(1)


def test_the_make_target_runs_the_module_and_no_owner_server():
    recipe = _recipe("test-integration-published")
    assert "uv run pytest -v -rA test_published_rules.py $(PYTEST_ARGS)" in recipe
    # Every installed, dev and remote server variable of the rest of the
    # suite is set empty, so nothing reaches the owner's servers.
    for var in ("SHED_VZ_SERVER", "SHED_VZ_DEV_SERVER", "SHED_VZ_LOG_PATH", "SHED_VZ_DEV_LOG_PATH", "SHED_FC_HOST",
                "SHED_FC_SERVER", "SHED_FC_DEV_SERVER", "SHED_FC_LOG_PATH", "SHED_FC_DEV_LOG_PATH",
                "SHED_REMOTE_SERVER", "SHED_ITEST_SOURCE", "SHED_ITEST_DIRECTORY_CONTROL", "SHED_ITEST_DIRECTORY_LOG"):
        assert re.search(rf"(?:^|\s){var}=\s*\\?$", recipe, re.M), f"{var} is not set empty by the target"
    for word in ("dev-server", "SHED_VZGATED_", "SHED_GATED_", "SHED_PUBRULES_"):
        assert word not in recipe, f"the target names {word}: it takes the run's own servers from the environment"
    assert "test-integration-published" in (REPO / "Makefile").read_text().splitlines()[0]
    assert "test_pubrules_units.py" in _recipe("test-integration-units")


def test_every_new_variable_is_documented():
    readme = (Path(__file__).parent / "README.md").read_text()
    claude = (REPO / "CLAUDE.md").read_text()
    for var in P.VARIABLES:
        assert f"`{var}`" in readme, var
        assert var in claude, var
    assert "make test-integration-published" in readme


def test_placement_compares_resolved_paths(tmp_path):
    """A link cannot carry the service's directory into a server directory
    or out of the scratch root: each path is resolved on its host first."""
    state = tmp_path / "srv" / "state"
    state.mkdir(parents=True)
    (tmp_path / "into-state").symlink_to(state)
    s = P.settings_from_env(_env(SHED_PUBRULES_CONTROL=str(tmp_path / "into-state" / "pubrules" / "control")))
    resolve = P.Host(None).resolver()
    # Named, the paths do not overlap; resolved, they do.
    assert P.placement_problems(s, [str(state)]) == []
    assert P.placement_problems(s, [str(state)], resolve=resolve) == [
        f"the service's directory {s.root} ({state}/pubrules) overlaps the server's directory {state}"]
    # A server directory named through a link is resolved too.
    ok = P.settings_from_env(_env(SHED_PUBRULES_CONTROL=str(tmp_path / "svc" / "pubrules" / "control")))
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc-link").symlink_to(tmp_path / "svc")
    assert P.placement_problems(ok, [str(tmp_path / "svc-link")], resolve=resolve) != []
    assert P.placement_problems(ok, [str(state)], resolve=resolve) == []
    # The scratch root: a link inside it that leads out of it.
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / "out").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    (tmp_path / "elsewhere").mkdir()
    esc = P.settings_from_env(_env(SHED_PUBRULES_CONTROL=str(scratch / "out" / "pubrules" / "control")))
    assert P.placement_problems(esc, [str(state)], private_root=str(scratch)) == []
    assert "is not under the scratch root" in P.placement_problems(
        esc, [str(state)], private_root=str(scratch), resolve=resolve)[0]
    inside = P.settings_from_env(_env(SHED_PUBRULES_CONTROL=str(scratch / "b" / "pubrules" / "control")))
    assert P.placement_problems(inside, [str(state)], private_root=str(scratch), resolve=resolve) == []
    with pytest.raises(ValueError):
        P.resolve_command(["relative/path"])


def test_the_fc_resolver_reads_the_servers_root_owned_directories_as_root(monkeypatch):
    """The Firecracker server's state directory is root's, 0700: the SSH
    user cannot `cd` into it, so on [fc] the paths are resolved as root
    (`sudo -n sh -c`); without sudo the command is run as it is."""
    seen = []

    def run(self, command, **kw):
        seen.append(command)
        return subprocess.CompletedProcess([], 0, "/a\n", "")

    monkeypatch.setattr(P.Host, "run", run)
    assert P.Host("h").resolver(sudo=True)(["/a"]) == ["/a"]
    assert P.Host("h").resolver()(["/a"]) == ["/a"]
    assert seen[0] == "sudo -n sh -c " + shlex.quote(P.resolve_command(["/a"]))
    assert seen[1] == P.resolve_command(["/a"])


def test_the_control_commands_run_on_bsd_chmod(tmp_path):
    """macOS's chmod takes the mode as its first operand, so `chmod 700 --
    path` names a file "--" there and fails ([vz]): the commands give chmod
    no `--` after the mode (every path is absolute)."""
    s = _settings(tmp_path)
    for cmd in (P.prepare_command(s), P.write_command(s.file(P.USERS_FILE))):
        assert not re.search(r"chmod [0-7]+ --", cmd), cmd


def test_a_control_file_is_never_written_into_a_directory(tmp_path):
    d = tmp_path / "control"
    d.mkdir()
    target = d / "rules.json"
    target.mkdir()
    r = _local(P.write_command(str(target)), input="x\n")
    assert r.returncode == 3 and "ISDIR" in r.stdout, (r.stdout, r.stderr)
    assert list(target.iterdir()) == [] and sorted(p.name for p in d.iterdir()) == ["rules.json"]
    # Nor into the directory a link leads to.
    other = tmp_path / "other"
    other.mkdir()
    link = d / "rules-member.json"
    link.symlink_to(other)
    assert _local(P.write_command(str(link)), input="x\n").returncode == 3
    assert list(other.iterdir()) == [] and link.is_symlink()
    # A regular file is still replaced whole.
    f = d / "users.json"
    f.write_text("old\n")
    assert _local(P.write_command(str(f)), input="new\n").returncode == 0 and f.read_text() == "new\n"


FAKE_SSH = textwrap.dedent('''\
    #!/bin/sh
    # ssh -o .. -o .. HOST COMMAND: run COMMAND here, standard input passed on.
    for last; do :; done
    exec bash -c "$last"
''')


@pytest.mark.parametrize("over_ssh", [False, True], ids=["local", "ssh"])
def test_a_rules_member_reaches_the_file_byte_for_byte(tmp_path, monkeypatch, over_ssh):
    raw = b'\xff\xfe{"version":1,\x00"revision":\xc3\x28 4}\r\n\x80'
    host = P.Host(None)
    if over_ssh:
        bindir = tmp_path / "bin"
        bindir.mkdir()
        (bindir / "ssh").write_text(FAKE_SSH)
        (bindir / "ssh").chmod(0o755)
        monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
        host = P.Host("fc.example.test")
    s = _settings(tmp_path)
    svc = P.Service(host, s)
    svc.prepare()
    svc.write_member(raw)
    assert Path(s.file(P.MEMBER_FILE)).read_bytes() == raw
    # Reading stays text: what is not UTF-8 is replaced, for the eye only.
    assert "�" in svc.read(s.file(P.MEMBER_FILE))
    with pytest.raises(TypeError):
        svc.write(P.MEMBER_FILE, raw.decode("latin-1"))


def test_the_itest_people_need_their_keys(tmp_path):
    from fixtures.identity import directory_users, ensure_keys

    with pytest.raises(ValueError, match="the itest keys are missing"):
        P.itest_people(tmp_path / "none")
    keys = ensure_keys(tmp_path / "keys")
    people = P.itest_people(keys)
    assert people == directory_users(keys)
    assert [p["name"] for p in people] == ["itest-admin", "itest-alice", "itest-bob"]
    assert json.loads(P.people_document(people)) == people


# --- S12: the published-rules cases' helpers ------------------------------------------------


def test_the_stated_version_is_the_builds():
    """The build states version 1 since S12 (A1); the Go constant and the
    suite's agree. Negative control: a source stating anything else is
    read as that."""
    src = (REPO / "internal" / "netrules" / "member.go").read_text()
    m = re.search(r"^const StatedVersion = (\d+)$", src, re.M)
    assert m and int(m.group(1)) == P.STATED_VERSION == 1
    assert not re.search(r"^const StatedVersion = (\d+)$", src.replace("StatedVersion = 1", "StatedVersion = 0"),
                         re.M).group(1) == "1"


def test_the_refused_and_lower_members():
    raw = P.refused_member(3)
    doc = json.loads(raw)
    assert doc["version"] == 1 and doc["revision"] == 3 and set(doc) == {"version", "revision", "rule_sets", "people"}
    assert [e["host"] for s in doc["rule_sets"].values() for e in s["allow"]] == [""]
    m = json.loads(P.member(4, {"team": P.allow("a.example.test")}, {"modes": ["gated"]}))
    assert m == {"version": 1, "revision": 4, "rule_sets": {"team": {"allow": [{"host": "a.example.test"}]}},
                 "people": {"modes": ["gated"]}}
    assert json.loads(P.VERSION_ZERO_MEMBER) == {"version": 0}
    for bad in (0, -1, True, 1.5, P.MAX_REVISION + 1):
        with pytest.raises(ValueError):
            P.refused_member(bad)
        with pytest.raises(ValueError):
            P.member(bad, {}, {})
    with pytest.raises(ValueError):
        P.member(1, [], {})


def test_allow_builds_entries():
    assert P.allow("a.example.test", "b.example.test") == {"allow": [{"host": "a.example.test"},
                                                                       {"host": "b.example.test"}]}
    assert P.allow("a.example.test", paths=["/"]) == {"allow": [{"host": "a.example.test", "paths": ["/"]}]}
    for bad in ((), ("",), (None,)):
        with pytest.raises(ValueError):
            P.allow(*bad)


def test_the_rules_status_judge():
    rules = {"state": "in_force", "revision": 4, "revision_accepted": 4, "revision_in_force": 3,
             "stated_version": 1, "received": True}
    status = {"source": "directory", "directory": {"rules": rules}}
    assert P.rules_status(status) == rules
    assert P.rules_status({"directory": {}}) == {}
    assert P.rules_state_problem(rules, state="in_force", accepted=4, in_force=3, received=True) is None
    # Negative controls: each wrong expectation is named.
    assert "in_force 3, not 4" in P.rules_state_problem(rules, in_force=4)
    assert "state" in P.rules_state_problem(rules, state="marker")
    assert "received" in P.rules_state_problem(rules, received=False)
    assert "stated" in P.rules_state_problem(dict(rules, stated_version=0))
    # A marker or a refusal is absent by default; None skips the check.
    marked = dict(rules, marker_reason="trust_ended", refused="rules_refused:revision")
    assert "marker" in P.rules_state_problem(marked)
    assert P.rules_state_problem(marked, marker="trust_ended", refused=None) is None
    assert P.rules_state_problem(marked, marker="trust_ended", refused="rules_refused:revision") is None


@pytest.mark.parametrize("field,value", [
    ("stated_version", True), ("revision_in_force", 3.0), ("revision_in_force", "3"), ("revision_accepted", None),
    ("received", "true"), ("received", 1), ("state", 1), ("marker_reason", 0), ("refused", False),
])
def test_the_rules_status_judge_holds_wire_types(field, value):
    """A field of the wrong JSON type never satisfies an expectation (true
    is no 1, 3.5 no 3, "false" no False), and a field that must be there
    and is not is named."""
    rules = {"state": "in_force", "revision_accepted": 3, "revision_in_force": 3, "stated_version": 1,
             "received": True}
    assert P.rules_state_problem(rules, state="in_force", accepted=3, in_force=3, received=True) is None
    bad = dict(rules, **{field: value})
    problem = P.rules_state_problem(bad, state="in_force", accepted=3, in_force=3, received=True,
                                    marker=None, refused=None)
    assert problem and field in problem and "malformed" in problem
    with pytest.raises(ValueError) if field == "revision_in_force" else _nothing():
        P.in_force_of(bad)


@pytest.mark.parametrize("field", ["state", "revision_accepted", "revision_in_force", "stated_version", "received"])
def test_the_rules_status_judge_needs_every_field(field):
    rules = {"state": "none", "revision_accepted": 0, "revision_in_force": 0, "stated_version": 1, "received": False}
    assert P.rules_state_problem(rules) is None
    del rules[field]
    assert f"{field} is missing" in P.rules_state_problem(rules)


class _nothing:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_the_api_refusal_judges():
    body = {"error": {"code": "NETWORK_MODE_NOT_ALLOWED", "message": "x"}}
    assert P.api_refusal_problem(403, body, 403, "NETWORK_MODE_NOT_ALLOWED") is None
    assert P.api_refusal_problem(201, {"name": "x"}, 403, "NETWORK_MODE_NOT_ALLOWED")
    assert P.api_refusal_problem(403, body, 403, "NETWORK_RULES_NOT_ALLOWED")
    assert P.api_refusal_problem(409, body, 403, "NETWORK_MODE_NOT_ALLOWED")
    assert P.api_refusal_problem(0, None, 503, "NETWORK_SETTINGS_UNKNOWN")
    for ok in (0, 401):
        assert P.refused_before_admission_problem(ok) is None
    for bad in (200, 201, 403, 503):
        assert P.refused_before_admission_problem(bad)


def _ssl_error(cls, reason):
    import ssl

    e = cls(1, f"[SSL: {reason}] alert")
    e.reason = reason
    return e


def test_only_a_certificate_alert_is_a_refusal_before_admission():
    """Status 0 is the server's TLS alert refusing the certificate; a
    reset, a refused connection, a close with no alert or an unrelated
    TLS error proves nothing (V7 fails it as inconclusive)."""
    import ssl

    for reason in sorted(P.CERT_REFUSAL_ALERTS):
        assert P.cert_refusal(_ssl_error(ssl.SSLError, reason)), reason
    # Negative controls.
    assert not P.cert_refusal(_ssl_error(ssl.SSLError, "WRONG_VERSION_NUMBER"))
    assert not P.cert_refusal(_ssl_error(ssl.SSLEOFError, "SSLV3_ALERT_BAD_CERTIFICATE"))
    assert not P.cert_refusal(_ssl_error(ssl.SSLZeroReturnError, "TLSV13_ALERT_CERTIFICATE_REQUIRED"))
    for e in (ConnectionResetError(104, "reset"), ConnectionRefusedError(111, "refused"), OSError(2, "no file"),
              TimeoutError()):
        assert not P.cert_refusal(e), e


def test_the_enrolment_path_stays_under_the_private_root():
    assert P.enrolment_path("/srv/pr/state", "/srv/pr") == "/srv/pr/state/directory/enrolment.json"
    for state, root in (("/etc/shed", "/srv/pr"), ("state", "/srv/pr"), ("/srv/pr/state", "pr"),
                        ("/srv/pr/../other/state", "/srv/pr"), ("/tmp/state", "/tmp")):
        with pytest.raises(ValueError):
            P.enrolment_path(state, root)


def _linked_config(admin_keys=("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdmin localadmin",)) -> str:
    return yaml.safe_dump({
        "server": {"name": "third"},
        "auth": {"mode": "mtls", "directory": {"url": ISSUER, "refresh": "1m", "trust": "2m"},
                 "users": {"localadmin": {"admin": True, "keys": [{"key": k} for k in admin_keys]}},
                 "ssh": {"authorized_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther other"]}},
        "network": {"gate": {"audit": False}},
    }, sort_keys=False)


def test_the_config_without_the_account_service():
    out = yaml.safe_load(P.without_directory(_linked_config()))
    assert "directory" not in out["auth"] and "users" not in out["auth"]
    assert out["auth"]["ssh"]["authorized_keys"] == ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther other",
                                                     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdmin localadmin"]
    assert out["auth"]["mode"] == "mtls" and out["server"] == {"name": "third"}
    # Negative controls: no account service to remove, or no admin key.
    with pytest.raises(ValueError):
        P.without_directory(P.without_directory(_linked_config()))
    with pytest.raises(ValueError):
        P.without_directory(_linked_config(admin_keys=()))


def test_the_config_with_the_gate_audit():
    out = yaml.safe_load(P.with_gate_audit(_linked_config()))
    assert out["network"]["gate"]["audit"] is True and out["auth"]["directory"]["url"] == ISSUER
    assert yaml.safe_load(P.with_gate_audit(yaml.safe_dump({"server": {}})))["network"]["gate"]["audit"] is True
    with pytest.raises(ValueError):
        P.with_gate_audit(P.with_gate_audit(_linked_config()))


def test_the_gate_is_only_frozen_or_thawed_pinned():
    rec = {"pid": 4242, "start": 777, "binary": "/usr/libexec/shed-gate", "server": "third", "listen": "172.30.0.1"}
    for sig in P.GATE_SIGNALS:
        cmd = P.gate_signal_command(rec, "172.30.0.1", sig)
        assert cmd == SID.signal_command(4242, 777, sig, "/usr/libexec/shed-gate",
                                         ["--server", "third", "--listen", "172.30.0.1"])
    for bad in ("SIGKILL", "SIGTERM", "STOP"):
        with pytest.raises(ValueError):
            P.gate_signal_command(rec, "172.30.0.1", bad)


def test_the_mac_ancestry_feeds_the_monitor_check():
    exes = {500: "/x/shed-server", 400: "/bin/zsh", 300: "/usr/bin/sudo", 1: "/sbin/launchd"}
    chain = P.mac_ancestry(500, {500: 400, 400: 300, 300: 1}, exes.get)
    assert [a.pid for a in chain] == [500, 400, 300]
    # Negative control: a sudo ancestor is refused; without it nothing is.
    assert SID.monitor_problems(chain, 500)
    clean = P.mac_ancestry(500, {500: 400, 400: 1}, exes.get)
    assert SID.monitor_problems(clean, 500) == []
    # A loop or a missing parent ends the listing.
    assert [a.pid for a in P.mac_ancestry(7, {7: 8, 8: 7}, lambda p: "/bin/x")] == [7, 8]
    assert [a.pid for a in P.mac_ancestry(7, {}, lambda p: "/bin/x")] == [7]


def test_the_in_force_hold_judge():
    assert P.in_force_held_problem([("held", 5), ("held", 5), ("handled", 5), ("handled", 6)], 5, 6) is None
    # Negative controls: advanced while held, never handled, never held,
    # another value, ended short, held after handled.
    assert "before the failed push" in P.in_force_held_problem([("held", 6), ("handled", 6)], 5, 6)
    assert "never seen handled" in P.in_force_held_problem([("held", 5)], 5, 6)
    assert "while the push was held" in P.in_force_held_problem([("handled", 6)], 5, 6)
    assert "neither" in P.in_force_held_problem([("held", 5), ("handled", 7)], 5, 6)
    assert "ended at 5" in P.in_force_held_problem([("held", 5), ("handled", 5)], 5, 6)
    assert "after a handled" in P.in_force_held_problem([("held", 5), ("handled", 6), ("held", 5), ("handled", 6)], 5, 6)


@pytest.mark.parametrize("before,after,phase", [
    (False, False, "held"), (True, True, "handled"), (False, True, None),
])
def test_a_status_read_is_bracketed(before, after, phase):
    """A read is held only when the event had not happened by the look
    after it, handled only when it had by the look before; a read that
    spans it is dropped (a helper ending during the read is no early
    advance)."""
    assert P.bracket(before, after) == phase


SUPERVISOR_LOG = """\
2026/12/11 10:00:00 Gate: started (pid 400, user shed-gate, build v0) on 172.30.0.1
2026/12/11 10:00:05 directory: refreshed
2026/12/11 10:00:15 ERROR: gate: the gate did not acknowledge the state within 10s; gated sheds are closed until the gate holds the server's state again
2026/12/11 10:00:17 Gate: stopped (pid 400): the gate did not acknowledge the state within 10s
2026/12/11 10:00:18 Gate: started (pid 512, user shed-gate, build v0) on 172.30.0.1
2026/12/11 10:00:18 Gate: running again (pid 512) and holding the state of 2 gated shed(s)
"""


def test_the_gate_replacement_is_read_from_the_server_log():
    """V11 [fc]: the frozen gate's failure and replacement, from the
    supervisor's own lines (the old gate's own start line is not a
    replacement)."""
    r = P.gate_replacement(SUPERVISOR_LOG, 400)
    assert r.replaced and r.new_pid == 512 and P.replacement_problem(r) is None
    # The log up to the closure: not replaced yet.
    upto = SUPERVISOR_LOG[:SUPERVISOR_LOG.index("2026/12/11 10:00:17")]
    r = P.gate_replacement(upto, 400)
    assert not r.replaced and "stopped" in P.replacement_problem(r)
    # Negative controls: no closure, the new gate never holding the state,
    # a new gate before the closure, nothing at all.
    no_close = "\n".join(l for l in SUPERVISOR_LOG.splitlines() if "are closed" not in l)
    assert "closed" in P.replacement_problem(P.gate_replacement(no_close, 400))
    no_again = "\n".join(l for l in SUPERVISOR_LOG.splitlines() if "running again" not in l)
    assert "holding the state" in P.replacement_problem(P.gate_replacement(no_again, 400))
    lines = SUPERVISOR_LOG.splitlines()
    early = "\n".join([lines[0], lines[4], lines[2], lines[3], lines[5]])
    assert "before the gated sheds were closed" in P.replacement_problem(P.gate_replacement(early, 400))
    assert not P.gate_replacement("", 400).replaced
    # The stop comes before the new gate: closed before stopped.
    late_stop = "\n".join([lines[0], lines[3], lines[2], lines[4], lines[5]])
    assert "stopped before the gated sheds were closed" in P.replacement_problem(P.gate_replacement(late_stop, 400))


def _log_upto(stamp: str) -> str:
    """SUPERVISOR_LOG up to (not including) the line at stamp."""
    return SUPERVISOR_LOG[:SUPERVISOR_LOG.index(stamp)]


def test_v11_the_boundary_is_the_frozen_gates_stop():
    """V11 [fc]: the supervisor reports the revision in force once it has
    stopped the frozen gate (its gated sheds then have no network), before a
    new gate starts. A read that ended before the stop line is held; one
    that began after it is handled, even with no new gate yet."""
    before_stop = _log_upto("2026/12/11 10:00:17")
    stopped_only = _log_upto("2026/12/11 10:00:18")  # the stop, no new gate yet
    assert "Gate: stopped (pid 400)" in stopped_only and "pid 512" not in stopped_only

    assert P.stop_phase(before_stop, before_stop, 400)[0] == "held"
    assert P.stop_phase(before_stop, stopped_only, 400)[0] is None  # spans the stop: dropped
    phase, r = P.stop_phase(stopped_only, stopped_only, 400)
    assert phase == "handled" and not r.replaced
    assert P.stop_phase(SUPERVISOR_LOG, SUPERVISOR_LOG, 400)[0] == "handled"
    # Another gate's stop is not the boundary.
    assert P.stop_phase(stopped_only.replace("stopped (pid 400)", "stopped (pid 399)"),
                        stopped_only.replace("stopped (pid 400)", "stopped (pid 399)"), 400)[0] == "held"

    def judge(reads):
        samples = []
        for pre, got, post in reads:
            phase, _ = P.stop_phase(pre, post, 400)
            if phase:
                samples.append((phase, got))
        return P.in_force_held_problem(samples, 7, 8)

    # A correct server: 7 until the stop; 8 once the gate is stopped and
    # before the new gate starts (round 2's boundary failed this one).
    assert judge([(before_stop, 7, before_stop), (before_stop, 8, stopped_only),
                  (stopped_only, 8, stopped_only), (SUPERVISOR_LOG, 8, SUPERVISOR_LOG)]) is None
    # Negative control: a server that advanced before the stop (at the push,
    # or at the timeout before the kill) fails.
    problem = judge([(before_stop, 7, before_stop), (before_stop, 8, before_stop),
                     (stopped_only, 8, stopped_only), (SUPERVISOR_LOG, 8, SUPERVISOR_LOG)])
    assert problem and "was 8 before the failed push was handled" in problem


def test_the_revocation_deadline_is_bounded_by_the_move_to_in_force():
    # In force between 100 and 101; within 5 s.
    assert P.revoke_deadline_problem(104.5, 100, 101, 5) is None
    assert P.revoke_deadline_problem(99.0, 100, 101, 5) is None
    # Negative controls: past the latest, inconclusive between, reversed.
    assert "more than 5" in P.revoke_deadline_problem(106.5, 100, 101, 5)
    assert "inconclusive" in P.revoke_deadline_problem(105.5, 100, 101, 5)
    assert "reversed" in P.revoke_deadline_problem(100, 101, 100, 5)


def test_the_original_download_must_end_in_the_window():
    # The shed's clock is the host's + 10 s, read to within 0.1 s.
    assert P.download_exit_problem("56 112.0", 10, 0.1, 100, 101, 102, 5) is None
    # Negative controls: not ended, malformed, finished, before the
    # removal, after the window, inconclusive.
    assert "has not ended" in P.download_exit_problem("", 10, 0.1, 100, 101, 102, 5)
    assert "malformed" in P.download_exit_problem("x 1", 10, 0.1, 100, 101, 102, 5)
    assert "finished its transfer" in P.download_exit_problem("0 112.0", 10, 0.1, 100, 101, 102, 5)
    assert "before the host was removed" in P.download_exit_problem("56 109.0", 10, 0.1, 100, 101, 102, 5)
    assert "more than 5" in P.download_exit_problem("56 120.0", 10, 0.1, 100, 101, 102, 5)
    assert "inconclusive" in P.download_exit_problem("56 116.5", 10, 0.1, 100, 101, 102, 5)


def _deny(ts: str, host: str = "u.example.test", proto: str = "tls", reason: str = "not_in_rules") -> dict:
    return {"ts": ts, "host": host, "verdict": "deny", "protocol": proto, "reason": reason}


def test_a_refused_run_needs_the_gates_deny_inside_it():
    """V7: each refused loop run needs the gate's deny of the host for the
    reason inside it (widened by the clock's uncertainty)."""
    base = 1_800_000_000.0
    from datetime import datetime, timezone

    def ts(t):
        return datetime.fromtimestamp(t, timezone.utc).isoformat().replace("+00:00", "Z")

    rows = [(base, base + 2, "r1"), (base + 10, base + 12, "r2")]
    lines = [_deny(ts(base + 1)), _deny(ts(base + 11))]
    assert P.unattributed_rows(rows, lines, "u.example.test", "tls", "not_in_rules", 0.1) == []
    # Negative controls: another host, protocol, reason or verdict, or no
    # line inside the run, leaves it unattributed.
    for bad in (_deny(ts(base + 11), host="w.example.test"), _deny(ts(base + 11), proto="dns"),
                _deny(ts(base + 11), reason="no_policy"), dict(_deny(ts(base + 11)), verdict="allow"),
                _deny(ts(base + 20))):
        got = P.unattributed_rows(rows, [lines[0], bad], "u.example.test", "tls", "not_in_rules", 0.1)
        assert got == ["r2"], bad


def test_the_vmm_command_lists_a_sheds_firecracker_only(tmp_path):
    """V10 [fc]: the VMMs of a shed, by argv; the name is an argument, so
    the command cannot match itself."""
    cmd = P.vmm_command("itest-pr-main-abc123")
    assert cmd.startswith("sudo -n python3 -c ") and cmd.endswith(" itest-pr-main-abc123")
    assert "--api-sock" not in cmd
    for bad in ("", "../x", "a b", "A", "x" * 64):
        with pytest.raises(ValueError):
            P.vmm_command(bad)
    assert P.parse_vmms("VMM 12\nVMM 40\nnoise\nVMM x\n") == [12, 40]
    assert P.parse_vmms("") == []


def test_the_vmm_source_matches_by_argv(tmp_path, monkeypatch):
    """The VMM source run over a fake /proc: a firecracker with the shed's
    socket is listed; another shed's, another binary and a lookalike
    socket name are not."""
    procs = {
        "10": ["/usr/bin/firecracker", "--api-sock", "/srv/s/itest-a.sock"],
        "11": ["/usr/bin/firecracker", "--api-sock", "/srv/s/itest-b.sock"],
        "12": ["/usr/bin/python3", "--api-sock", "/srv/s/itest-a.sock"],
        "13": ["/usr/bin/firecracker", "--api-sock", "/srv/s/itest-a.sock.bak"],
    }
    root = tmp_path / "proc"
    for pid, argv in procs.items():
        (root / pid).mkdir(parents=True)
        (root / pid / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    src = P.VMM_SOURCE.replace('"/proc"', repr(str(root))).replace('"/proc/%s/cmdline"', repr(str(root) + "/%s/cmdline"))
    r = subprocess.run([sys.executable, "-c", src, "itest-a"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert P.parse_vmms(r.stdout) == [10]


def test_the_controls_gate_the_cases():
    import test_published_rules as T

    assert P.controls_needed(T.ORDER, "test_v12_settings_unknown_marker") == ("K1",)
    assert P.controls_needed(T.ORDER, "test_v1_published_set_allows_its_host_only") == ("K1", "K2")
    assert P.controls_needed(T.ORDER, "test_k1_nothing_published_refuses_the_host") == ()
    with pytest.raises(ValueError):
        P.controls_needed(T.ORDER, "test_nope")
    ok = {"K1": P.PASSED, "K2": P.PASSED}
    assert P.control_problem(ok, ("K1", "K2")) is None
    # Negative controls: a failed, an unfinished and a missing control.
    assert "K2 failed: x" in P.control_problem({"K1": P.PASSED, "K2": "failed: x"}, ("K1", "K2"))
    assert "K1 did not finish" in P.control_problem({"K1": "did not finish"}, ("K1",))
    assert "K2 did not run" in P.control_problem({"K1": P.PASSED}, ("K1", "K2"))
    assert P.control_problem({"K1": P.PASSED}, ("K1",)) is None


def test_the_users_upgrade_marker_is_kept_only_when_done():
    assert P.upgrade_marker_path("/srv/pr/state", "/srv/pr") == "/srv/pr/state/users-upgrade.json"
    with pytest.raises(ValueError):
        P.upgrade_marker_path("/var/lib/shed", "/srv/pr")
    assert P.done_marker_problem('{\n  "version": 1,\n  "completed_at": "2026-12-01T00:00:00Z"\n}\n') is None
    # Negative controls: none, pending, unreadable, nothing completed.
    assert "no users-upgrade marker" in P.done_marker_problem("")
    assert "pending" in P.done_marker_problem(
        '{"version": 1, "pending": {"user": "localadmin", "admin": true, "started_at": "2026-12-01T00:00:00Z"}}')
    assert "not JSON" in P.done_marker_problem("{")
    assert "no completed step" in P.done_marker_problem('{"version": 1}')


def test_process_states():
    assert P.proc_state("12 (shed-gate) T 1 12 12 0 -1") == "T"
    assert P.proc_state("12 (a) b) S 1") == "S"
    assert P.proc_state("garbage") is None
    assert P.ps_stopped("T ") and P.ps_stopped(" Ts")
    assert not P.ps_stopped("S") and not P.ps_stopped("")


def test_the_suites_fixture_bodies_are_reused_unchanged():
    """The published-rules cases run the bypass suites' own fixture bodies
    (fixtures/suiterun.py): each is a fixture there, with the parameters
    suiterun passes."""
    import test_network_gated as A
    import test_network_gated_vz as B
    from fixtures import suiterun as SR

    for M in (A, B):
        for name, want in SR.FIXTURES.items():
            got = SR.params(getattr(M, name))
            extra = ("open_shed",) if (M is B and name == "tripwire") else ()
            assert got == want + extra, (M.__name__, name, got)
    with pytest.raises(TypeError):
        SR.body(len)


def test_the_gate_refusal_probes_need_a_deny_line():
    import test_published_rules as T

    p = T.refused_by_gate("x", "unlisted", "UNL4")
    assert p.expect == G.FAILS and p.deny == T.NOT_IN_RULES and p.control and p.gate == "{unlisted}"
    assert p.resolve({"unlisted": "u.example.test", "UNL4": "127.0.0.1"}) == [
        "https://u.example.test/", "--resolve", "u.example.test:443:127.0.0.1", "-k"]
    assert T.reaches("x", "unlisted", "UNL4").expect == G.WORKS


def test_the_outage_file(tmp_path):
    s = _settings(tmp_path)
    svc = P.Service(P.Host(None), s)
    svc.prepare()
    outage = Path(s.file(P.OUTAGE_FILE))
    svc.set_outage(True)
    assert outage.exists() and stat.S_IMODE(outage.stat().st_mode) == 0o600
    svc.set_outage(False)
    assert not outage.exists()
    svc.set_outage(False)  # removing what is not there is no error
    # The name is the reference service's own (refserver: "outage").
    src = (REPO / "internal" / "directory" / "refserver" / "inputs.go").read_text()
    assert f'"{P.OUTAGE_FILE}"' in src


def test_the_published_module_orders_its_cases():
    """The cases run in the order the module's world needs: the fresh link
    (smoke), K1 before anything is published, V12 on a server that has
    received nothing, the rest after; every case of §5.3 is there."""
    import ast

    tree = ast.parse((Path(__file__).parent / "test_published_rules.py").read_text())
    names = [n.name for n in tree.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    assert names[:4] == ["test_pubrules_smoke", "test_k1_nothing_published_refuses_the_host",
                         "test_v12_settings_unknown_marker", "test_k2_removed_org_set_gives_nothing"], names
    import test_published_rules as T

    assert tuple(names) == T.ORDER, "the module's ORDER is not the order its cases are written in"
    for case in ["k1", "k2"] + [f"v{i}" for i in range(1, 15)]:
        assert any(n.startswith(f"test_{case}_") for n in names), f"no {case} case"


class _Client:
    def __init__(self, exc=None, answer=(200, {"ok": True})):
        self.exc, self.answer = exc, answer

    def request(self, method, path, body=None, timeout=60):
        if self.exc is not None:
            raise self.exc
        return self.answer


class _Who:
    user = "alice"

    def __init__(self, client=None, build_error=None):
        self.client, self.build_error = client, build_error

    def api(self):
        if self.build_error is not None:
            raise self.build_error
        return self.client


def _world():
    import test_published_rules as T

    return T.World(backend="fc", L=None, run=None)


def test_the_world_api_counts_only_a_certificate_alert():
    """World.api: status 0 only for the server's certificate alert; a
    reset, a refused connection, a close with no alert or a client that
    cannot be built fail the case as inconclusive (V7's refusals before
    admission cannot pass on a dead port)."""
    import ssl

    w = _world()
    assert w.api(_Who(_Client()), "GET", "/api/sheds") == (200, {"ok": True})
    alert = _ssl_error(ssl.SSLError, "SSLV3_ALERT_BAD_CERTIFICATE")
    assert w.api(_Who(_Client(alert)), "POST", "/api/sheds") == (0, None)
    for exc in (ConnectionResetError(104, "reset"), ConnectionRefusedError(111, "refused"),
                _ssl_error(ssl.SSLEOFError, "UNEXPECTED_EOF_WHILE_READING"), OSError(5, "io")):
        with pytest.raises(pytest.fail.Exception, match="inconclusive"):
            w.api(_Who(_Client(exc)), "POST", "/api/sheds")
    with pytest.raises(pytest.fail.Exception, match="could not be built"):
        w.api(_Who(build_error=OSError(2, "no such file: client.crt")), "POST", "/api/sheds")


def test_the_world_tracks_a_shed_until_its_delete_is_seen(monkeypatch):
    """World.delete keeps a shed tracked until the server no longer lists
    it, and delete_all tries every shed whatever the others did."""
    w = _world()
    listed = {"a", "b", "c"}

    class Server:
        owners: dict = {}

        def delete(self, name, ignore_missing=False):
            if name == "a":
                raise RuntimeError("the server refused")
            if name != "c":  # c's delete "succeeds" but it stays listed
                listed.discard(name)

    w.run = SimpleNamespace(server=Server())
    monkeypatch.setattr(type(w), "record", lambda self, name: {"name": name} if name in listed else None)
    w.sheds = ["a", "b", "c"]
    failed = w.delete_all()
    assert w.sheds == ["a", "c"], w.sheds
    assert len(failed) == 2 and failed[0].startswith("a: RuntimeError") and failed[1].startswith("c: ")
    assert "still listed" in failed[1]


def test_the_world_fails_a_probe_the_suite_would_skip(monkeypatch):
    import test_network_gated as TNG

    w = _world()

    def skipping(*a, **k):
        pytest.skip("pr-x: this host has no UNL4")

    monkeypatch.setattr(TNG, "check", skipping)
    probe = G.Probe("pr-x", "published", "http", ("https://{unlisted}/",), G.FAILS, "x")
    # pytest.raises cannot hold a skip (it would skip this test): each
    # outcome is caught by hand.
    try:
        w.check("shed", probe)
    except pytest.fail.Exception as e:
        assert "does not skip" in str(e)
    except pytest.skip.Exception as e:
        pytest.fail(f"the world let the suite's skip through: {e}")
    else:
        pytest.fail("the world passed a probe the suite skipped")


# --- V6's users-upgrade marker across the copy's run ---------------------------------

_MARKER = '{"version":1,"completed_at":"2026-12-11T10:00:00Z"}\n'
_ROOT = "/srv/pr"
_STATE = "/srv/pr/state"
_MARKER_PATH = _STATE + "/users-upgrade.json"
_OWN = "/srv/pr/server.yaml"


def _marker_world(copy_running: bool = True, put_back_fails: str = "", way_back: str = ""):
    """A World whose server and files are a record: a start of the copy
    (no user list) removes the marker, as the server does; every start of
    the server's own config records the marker it found. way_back:
    "raises" (the start of the server's own config fails, the copy still
    running) or "stays" (the way back returns, the copy still running)."""
    import dataclasses
    import test_published_rules as T

    files = {_MARKER_PATH: _MARKER}
    starts: list[tuple[str, str]] = []  # (config, the marker at that start)
    running = {"config": _OWN}

    def start(config):
        if config == _OWN and way_back == "raises":
            raise RuntimeError("the start of the server's own config failed")
        if config == _OWN and way_back == "stays":
            return
        starts.append((config, files.get(_MARKER_PATH, "")))
        running["config"] = config
        if config != _OWN:
            files.pop(_MARKER_PATH, None)

    fake_m = SimpleNamespace(
        restart_server=lambda run, config=None, while_stopped=None: (while_stopped and while_stopped(), start(config)),
        restore_server=lambda run, *a: start(_OWN),
        verified=lambda run: SimpleNamespace(config=running["config"], pid=11),
    )

    @dataclasses.dataclass
    class Exp:
        directory_url: object = "https://accounts.example.test"

    class W(T.World):
        M = property(lambda self: fake_m)

        def read_root_file(self, path):
            return files.get(path, "")

        def write_root_file(self, path, text):
            if put_back_fails and path == _MARKER_PATH:
                if put_back_fails == "raises":
                    raise OSError("write refused")
                return  # "silent": reported written, nothing there
            files[path] = text

        def remove_root_file(self, path):
            files.pop(path, None)

        def state_dir(self):
            return _STATE

        def wait_clis(self, timeout=120, people_=True):
            pass

        def edited_running(self, edited):
            return copy_running

    run = SimpleNamespace(target=SimpleNamespace(private_root=_ROOT),
                          identity=SimpleNamespace(config=_OWN, pid=10, state_dir=_STATE), expect=Exp())
    return W(backend="fc", L=None, run=run), files, starts


@pytest.mark.parametrize("copy_running", [True, False], ids=["restart", "restore"])
def test_v6_the_marker_is_back_before_any_start_when_interrupted(copy_running):
    """V6: an interrupt inside the case (the copy running, its start having
    removed the marker) puts the marker back before the server's own config
    starts again, by either way back (a restart, or the restore when the
    copy is not running)."""
    w, files, starts = _marker_world(copy_running=copy_running)
    with pytest.raises(KeyboardInterrupt):
        with w.server_on("auth: {}\n", "v6", linked=False, keep_marker=True):
            assert _MARKER_PATH not in files, "the copy's start removes the marker"
            raise KeyboardInterrupt
    own = [m for c, m in starts if c == _OWN]
    assert own == [_MARKER], f"the server's own config started with the marker {own!r}"
    assert files[_MARKER_PATH] == _MARKER
    assert not [p for p in files if p.endswith(".json") and "pubrules-users-upgrade" in p], "the kept copy stays"


@pytest.mark.parametrize("how,exc", [("raises", OSError), ("silent", AssertionError)])
def test_v6_a_failed_put_back_starts_nothing(how, exc):
    """Negative control: when the marker cannot be put back (the write
    raises, or reports success with nothing there), the server's own config
    is never started (it stays on the copy) and the kept copy of the marker
    stays for a hand repair."""
    w, files, starts = _marker_world(put_back_fails=how)
    with pytest.raises(exc):
        with w.server_on("auth: {}\n", "v6", linked=False, keep_marker=True):
            pass
    assert [c for c, _ in starts if c == _OWN] == [], starts
    assert [p for p in files if "pubrules-users-upgrade" in p], "the kept copy of the marker was removed"


# --- relink against a leftover outage --------------------------------------------------


def test_clearing_the_service_ends_an_outage(tmp_path):
    s = _settings(tmp_path)
    svc = P.Service(P.Host(None), s)
    svc.prepare()
    assert svc.outage() is False
    svc.set_outage(True)
    assert svc.outage() is True and Path(s.file(P.OUTAGE_FILE)).exists()
    svc.write_member(b'{"version":1}')
    svc.clear()
    assert svc.outage() is False
    assert not Path(s.file(P.MEMBER_FILE)).exists() and not Path(s.file(P.RULES_FILE)).exists()
    svc.clear()  # nothing left: still clean


def _relink_world(tmp_path, svc, events):
    import test_published_rules as T

    class W(T.World):
        def state_dir(self):
            return "/srv/pr/state"

        def remove_root_file(self, path):
            events.append(("remove", path, svc.outage()))

        def restart(self, config=None, while_stopped=None, people_=True):
            events.append(("stopped",))
            try:
                while_stopped()
            finally:
                events.append(("started",))

        def refresh(self, ok=True):
            pass

        def status(self):
            return {}

        def wait_rules(self, **kw):
            pass

    L = SimpleNamespace(service=svc, server=None, client_id="cid-old", settings=svc.settings)
    return W(backend="fc", L=L, run=SimpleNamespace(target=SimpleNamespace(private_root="/srv/pr")))


def test_relink_clears_a_leftover_outage_before_removing_the_enrolment(tmp_path, monkeypatch):
    """A run killed in V7 or V12 leaves the service's outage file: relink
    clears it before it removes the enrolment, so enrolment can succeed."""
    import test_published_rules as T

    s = _settings(tmp_path)
    svc = P.Service(P.Host(None), s)
    svc.prepare()
    svc.set_outage(True)
    events: list = []

    def enrol(server, service, replacing=None):
        events.append(("enrol", service.outage(), replacing))
        return "cid-new"

    monkeypatch.setattr(P, "enrol", enrol)
    monkeypatch.setattr(P, "linked_problems", lambda *a: [])
    w = _relink_world(tmp_path, svc, events)
    T.relink(w)
    assert events == [("stopped",), ("remove", "/srv/pr/state/directory/enrolment.json", False),
                      ("enrol", False, "cid-old"), ("started",)], events
    assert w.L.client_id == "cid-new"


def test_relink_keeps_the_enrolment_when_the_outage_stays(tmp_path, monkeypatch):
    """Negative control: an outage that cannot be cleared fails the relink
    before the enrolment is removed."""
    import test_published_rules as T

    s = _settings(tmp_path)
    svc = P.Service(P.Host(None), s)
    svc.prepare()
    svc.set_outage(True)
    monkeypatch.setattr(svc, "set_outage", lambda on: None)
    events: list = []
    monkeypatch.setattr(P, "enrol", lambda *a, **k: events.append(("enrol",)) or "cid-new")
    w = _relink_world(tmp_path, svc, events)
    with pytest.raises(pytest.fail.Exception, match="could not be cleared"):
        T.relink(w)
    assert events == [("stopped",), ("started",)], events


# --- V12: the trust left for its restart phase, and its verdict after K2 ---------------


def test_v12_needs_the_trust_left_to_cover_its_restart_phase():
    """The trust left is the server's own trust length less the runner's
    elapsed time (no clock skew enters): 300 s of trust, 40 s gone."""
    d = {"last_good_pull": "2026-12-11T10:00:00.123456789Z", "trusted_until": "2026-12-11T10:05:00.123456789Z"}
    assert P.trust_left(d, 40) == pytest.approx(260)
    assert P.trust_budget_problem(d, 40, 200) is None
    # Negative controls: too little left; no trust window in the status.
    problem = P.trust_budget_problem(d, 40, 261)
    assert problem and "260 s of the list's trust left" in problem and "--trust" in problem
    assert "no trust window" in P.trust_budget_problem({"trusted_until": d["trusted_until"]}, 0, 1)
    # A server whose clock runs an hour ahead of the runner's: the same.
    ahead = {"last_good_pull": "2026-12-11T11:00:00Z", "trusted_until": "2026-12-11T11:05:00Z"}
    assert P.trust_left(ahead, 40) == pytest.approx(260)


def test_v12_counts_only_once_k2_passed():
    """V12's verdict case, after K2: it fails (the case, not its setup) when
    K2 failed, did not finish or did not run, or V12 did not run to its
    end; it passes only with both."""
    import test_published_rules as T

    assert T.ORDER.index(T.V12_VERDICT) == T.ORDER.index("test_k2_removed_org_set_gives_nothing") + 1
    w = _world()
    w.controls, w.v12_passed = {"K1": P.PASSED, "K2": P.PASSED}, True
    T.test_v12_counts_once_k2_passed(w)
    for controls, passed, want in (({"K1": P.PASSED, "K2": "failed: x"}, True, "K2 failed"),
                                   ({"K1": P.PASSED, "K2": "did not finish"}, True, "K2 did not finish"),
                                   ({"K1": P.PASSED}, True, "K2 did not run"),
                                   ({"K1": P.PASSED, "K2": P.PASSED}, False, "V12 did not run to its end")):
        w.controls, w.v12_passed = controls, passed
        with pytest.raises(pytest.fail.Exception, match=want):
            T.test_v12_counts_once_k2_passed(w)
    # The controls gate passes it through, so a failed K2 fails it (not an
    # error at its setup); V1 after K2 is still gated.
    def asked(name):
        raise AssertionError("the controls gate looked up the world")

    T.counted.__wrapped__(SimpleNamespace(node=SimpleNamespace(originalname=T.V12_VERDICT), getfixturevalue=asked))
    w.controls = {"K1": P.PASSED, "K2": "failed: x"}
    with pytest.raises(pytest.fail.Exception, match="K2 failed"):
        T.counted.__wrapped__(SimpleNamespace(node=SimpleNamespace(originalname="test_v1_published_set_allows_its_host_only"),
                                              getfixturevalue=lambda name: w))


# --- S12's suite fixes: the whole-branch review's five findings -----------------------


def test_placement_resolves_the_control_directory_itself(tmp_path):
    """The control directory is resolved as well as its parent: a link
    named `control` that leads into a server directory or out of the
    scratch root is refused, though its parent passes; an ordinary one (or
    one not made yet) passes."""
    resolve = P.Host(None).resolver()
    state = tmp_path / "srv" / "state"
    state.mkdir(parents=True)
    svc = tmp_path / "svc" / "pubrules"
    svc.mkdir(parents=True)
    s = P.settings_from_env(_env(SHED_PUBRULES_CONTROL=str(svc / "control")))
    # Not made yet, then an ordinary directory: placed with its parent.
    assert P.placement_problems(s, [str(state)], resolve=resolve) == []
    (svc / "control").mkdir()
    assert P.placement_problems(s, [str(state)], resolve=resolve) == []
    # A link into the server's state directory.
    (svc / "control").rmdir()
    (svc / "control").symlink_to(state)
    got = P.placement_problems(s, [str(state)], resolve=resolve)
    assert got == [f"the control directory {s.control} resolves to {state}, not {svc}/control: a link carries it "
                   f"out of the service's directory",
                   f"the control directory {s.control} ({state}) overlaps the server's directory {state}"], got
    # A link out of the scratch root (the Mac), into nothing of the server's.
    scratch = tmp_path / "scratch"
    inside = scratch / "pubrules"
    inside.mkdir(parents=True)
    away = tmp_path / "away"
    away.mkdir()
    (inside / "control").symlink_to(away)
    m = P.settings_from_env(_env(SHED_PUBRULES_CONTROL=str(inside / "control")))
    got = P.placement_problems(m, [str(state)], private_root=str(scratch), resolve=resolve)
    assert len(got) == 2 and "a link carries it out" in got[0], got
    assert got[1] == f"the control directory {m.control} ({away}) is not under the scratch root {scratch}", got
    # A link to another directory inside the service's own: still refused
    # (what the service is started with must be the directory placed).
    (inside / "control").unlink()
    (inside / "other").mkdir()
    (inside / "control").symlink_to(inside / "other")
    got = P.placement_problems(m, [str(state)], private_root=str(scratch), resolve=resolve)
    assert got == [f"the control directory {m.control} resolves to {inside}/other, not {inside}/control: a link "
                   f"carries it out of the service's directory"], got


def test_the_download_end_is_judged_as_an_interval():
    """V2: the end, t +- unc, passes only on its latest possible moment and
    fails only on its earliest; an interval across the deadline or the
    removal is inconclusive."""
    # The review's example: in force between 100 and 102, the end 106 +- 2
    # (the shed's clock is the host's, offset 0), within 5: the end may be
    # 108, more than 5 s after 102 and after 100 both.
    got = P.download_exit_problem("56 106.0", 0, 2, 90, 100, 102, 5)
    assert got and "inconclusive" in got, got
    # Across the deadline of the earliest move (105): inconclusive, though
    # the earliest possible end (104.7) is inside it.
    got = P.download_exit_problem("56 105.2", 0, 0.5, 90, 100, 100, 5)
    assert got and "inconclusive" in got, got
    # Wholly inside: passes. Wholly past the latest move's deadline: fails.
    assert P.download_exit_problem("56 104.4", 0, 0.5, 90, 100, 100, 5) is None
    got = P.download_exit_problem("56 105.6", 0, 0.5, 90, 100, 100, 5)
    assert got and "more than 5 s" in got and "inconclusive" not in got, got
    # Across the removal: inconclusive; wholly before it: fails.
    got = P.download_exit_problem("56 90.2", 0, 0.5, 90, 100, 100, float("inf"))
    assert got and "inconclusive" in got and "across the host's removal" in got, got
    got = P.download_exit_problem("56 89.4", 0, 0.5, 90, 100, 100, float("inf"))
    assert got and "before the host was removed" in got, got
    # With no window ([fc] and [vz] since the ruling), an end wholly after
    # the removal passes however late.
    assert P.download_exit_problem("56 500.0", 0, 0.5, 90, 100, 100, float("inf")) is None
    assert "reversed" in P.download_exit_problem("56 104.0", 0, 0.5, 90, 101, 100, 5)
    assert "not a duration" in P.download_exit_problem("56 104.0", 0, -1, 90, 100, 100, 5)


GOOD_LISTENER = {"pid": 77, "exe": "/opt/bin/shed-directory-ref",
                 "argv": ["/opt/bin/shed-directory-ref", "--control", "", "--listen", "127.0.0.1:47400"]}


def _cli_world(tmp_path, monkeypatch, *, placement_error=None, listeners=(), live_pid=None):
    """main()'s start and people against a fake server: what was called,
    in order, and the service's directory (made only by a write)."""
    s = _settings(tmp_path)
    env = _env(SHED_PUBRULES_CONTROL=s.control)
    calls: list = []
    ours = {**GOOD_LISTENER, "argv": [GOOD_LISTENER["exe"], "--control", s.control, "--listen", s.listen]}
    have = [ours if x == "ours" else x for x in listeners]

    def verify_server(backend, settings, env_=None, linked=True):
        calls.append(("verify_server", backend, linked))
        if placement_error:
            raise ValueError(placement_error)
        return P.Server(backend=backend, target=None, expect=None, identity=None, host=P.Host(None), entry="e")

    monkeypatch.setattr(P, "verify_server", verify_server)
    monkeypatch.setattr(P.Service, "listeners", lambda self, mac: calls.append(("listeners",)) or list(have))
    monkeypatch.setattr(P.Service, "start", lambda self, binary, timeout=20: calls.append(("start",)) or ISSUER)
    monkeypatch.setattr(P, "itest_people", lambda keys_dir=None: [{"name": "itest-alice", "keys": []}])
    if live_pid is not None:
        Path(s.root).mkdir(parents=True)
        Path(s.pidfile).write_text(f"{live_pid}\n")
    return s, env, calls


@pytest.mark.parametrize("cmd", ["start", "people"])
def test_start_and_people_write_nothing_before_placement(tmp_path, monkeypatch, capsys, cmd):
    s, env, calls = _cli_world(tmp_path, monkeypatch, placement_error="the service's directory overlaps x")
    args = [cmd, "--backend", "fc"] + (["--binary", "/opt/bin/shed-directory-ref"] if cmd == "start" else [])
    assert P.main(args, env) == 1
    assert "overlaps x" in capsys.readouterr().err
    assert calls == [("verify_server", "fc", False)], calls
    assert not Path(s.root).exists(), "a directory was made before the placement was checked"


@pytest.mark.parametrize("listeners,live,words", [
    (["ours"], False, "already runs (pid 77)"),
    ([{"pid": 9, "exe": "/usr/bin/nc", "argv": ["/usr/bin/nc"]}], False, "already held by [9]"),
    ([], True, "names a live process"),
])
def test_start_writes_nothing_while_something_runs(tmp_path, monkeypatch, capsys, listeners, live, words):
    other = subprocess.Popen(["sleep", "30"]) if live else None
    try:
        s, env, calls = _cli_world(tmp_path, monkeypatch, listeners=listeners,
                                   live_pid=other.pid if other else None)
        assert P.main(["start", "--backend", "fc", "--binary", "/opt/bin/shed-directory-ref"], env) == 1
        assert words in capsys.readouterr().err
    finally:
        if other:
            other.kill()
            other.wait()
    assert ("start",) not in calls and not Path(s.control).exists(), calls
    assert not Path(s.file(P.USERS_FILE)).exists()


def test_start_on_a_free_port_writes_the_people_then_starts(tmp_path, monkeypatch):
    s, env, calls = _cli_world(tmp_path, monkeypatch)
    assert P.main(["start", "--backend", "fc", "--binary", "/opt/bin/shed-directory-ref"], env) == 0
    assert calls == [("verify_server", "fc", False), ("listeners",), ("start",)], calls
    assert json.loads(Path(s.file(P.USERS_FILE)).read_text())


def test_people_writes_only_into_the_verified_service(tmp_path, monkeypatch, capsys):
    s, env, calls = _cli_world(tmp_path, monkeypatch, listeners=[])
    Path(s.control).mkdir(parents=True)
    assert P.main(["people", "--backend", "fc"], env) == 1
    assert "cannot be verified, so nothing is written" in capsys.readouterr().err
    assert not Path(s.file(P.USERS_FILE)).exists()
    s, env, calls = _cli_world(tmp_path / "b", monkeypatch, listeners=["ours"])
    Path(s.control).mkdir(parents=True)
    assert P.main(["people", "--backend", "fc"], env) == 0
    assert calls == [("verify_server", "fc", False), ("listeners",)], calls
    assert json.loads(Path(s.file(P.USERS_FILE)).read_text())


def _edited(files):
    return [p for p in files if p.endswith(".yaml") and "pubrules-v6" in p]


def test_the_edited_config_goes_once_the_server_is_back():
    w, files, starts = _marker_world()
    with w.server_on("auth: {}\n", "v6", linked=False):
        assert len(_edited(files)) == 1
    assert _edited(files) == [] and starts[-1][0] == _OWN


@pytest.mark.parametrize("way_back,exc", [("raises", RuntimeError), ("stays", pytest.fail.Exception)])
def test_the_edited_config_is_kept_until_the_way_back_is_verified(way_back, exc):
    """Negative control: a way back that fails before the server's own
    config runs (it raises, or the server verified is still the copy) keeps
    the edited config, which a server still on it needs to be verified and
    stopped."""
    w, files, starts = _marker_world(way_back=way_back)
    with pytest.raises(exc):
        with w.server_on("auth: {}\n", "v6", linked=False):
            pass
    assert len(_edited(files)) == 1, files
    assert w.run.expect.directory_url == "https://accounts.example.test"


def _access(path: str, status: int = 200, name: str = "q-1") -> str:
    return (f'2026/12/11 10:00:00 [host/{name}] "POST https://127.0.0.1:18443{path} HTTP/1.1" from '
            f"127.0.0.1:5555 - {status} 161B in 8.6ms\n")


def _in_start(name: str) -> str:
    return f"2026/12/11 10:00:01 start: shed {name} is running\n"


def test_v10_needs_the_publication_inside_the_servers_start():
    """The refresh's request line (the revision accepted) must come before
    the line written inside StartShed; the start's own request line,
    written only after StartShed returned, proves nothing."""
    refresh = _access("/api/users/refresh")
    start_req = _access("/api/sheds/pr-v10/start")
    assert P.start_overlap_problem("noise\n" + refresh + _in_start("pr-other") + _in_start("pr-v10") + start_req,
                                   "pr-v10") is None
    # The review's case: StartShed returned (its in-start line written)
    # before the refresh, though its request line landed after the
    # refresh's: no overlap.
    got = P.start_overlap_problem(_in_start("pr-v10") + refresh + start_req, "pr-v10")
    assert got and "inconclusive" in got and "before a refresh" in got, got
    # No in-start line after the publication (done before it, or a build
    # that writes none): inconclusive, whatever the request lines show.
    got = P.start_overlap_problem(refresh + _in_start("pr-other") + start_req, "pr-v10")
    assert got and "inconclusive" in got and "wrote no in-start line" in got, got
    # A refresh that failed accepted nothing.
    got = P.start_overlap_problem(_access("/api/users/refresh", 503) + _in_start("pr-v10"), "pr-v10")
    assert got and "before a refresh" in got, got
    # A name that only starts with the shed's is not the shed.
    got = P.start_overlap_problem(refresh + _in_start("pr-v10x"), "pr-v10")
    assert got and "wrote no in-start line" in got, got


def test_v10_reads_the_overlap_from_the_servers_log():
    """The case waits for the start's request line and fails on what the
    judge says, rather than on the CLI's return."""
    src = (Path(__file__).parent / "test_published_rules.py").read_text()
    body = src[src.index("def test_v10_start_racing_a_revision"):src.index("def _gate_thaw")]
    assert "P.start_overlap_problem(w.log_since(published), name)" in body
    assert "logged no end" not in body, "the case still waits on the start's request line"
    assert "published = w.log_offset()" in body.split("w.publish(")[0]
    assert 'result["end"] <= refreshed' not in body


def test_v2_vz_reads_the_cut_in_the_sheds_socket_table():
    flows = G.parse_flows("ESTAB 3145728 0 10.0.2.15:45007 192.0.2.7:443\n"
                          "CLOSE-WAIT 0 0 10.0.2.15:45008 192.0.2.7:443\n"
                          "ESTAB 0 0 10.0.2.15:22 10.0.2.2:50000\n"
                          "ESTAB 0 0 10.0.2.15:46001 192.0.2.8:443\n")
    got = P.established_in(flows, G.DROP_LOCAL_PORTS)
    assert [(f.local_port, f.state) for f in got] == [(45007, "ESTAB")], got
    assert P.established_in(flows[1:], G.DROP_LOCAL_PORTS) == []
    src = (Path(__file__).parent / "test_published_rules.py").read_text()
    body = src[src.index("def test_v2_removed_host_closes_open_connection"):src.index("def _wait_shed_file")]
    # Both backends name the port range and judge the end with no window.
    ports = [l for l in body.splitlines() if l.strip().startswith("ports = ")]
    assert len(ports) == 1 and "if w.fc" not in ports[0], ports
    assert re.findall(r"P\.download_exit_problem\([^)]*\)\)?", body) == [
        'P.download_exit_problem(ended, offset, unc, after, lo, hi, float("inf"))'], body
    assert "_guest_download(w, name)" in body
