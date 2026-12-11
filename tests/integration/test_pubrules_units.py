"""Server-free unit tests of plan 047 S11's live fixtures
(`fixtures/pubrules.py`; the directory link in `fixtures/serverid.py`,
`fixtures/serverid_mac.py`, `fixtures/gated.py` and `fixtures/vzgated.py`).
Runs in `make test-integration-units` (CI)."""

from __future__ import annotations

import json
import os
import re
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
    assert "2 skipped" in r.stdout, r.stdout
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
