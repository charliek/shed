"""Server-free unit tests of plan 045 C5's live-suite fixtures
(`fixtures/guestsearch.py`, `fixtures/gatecred.py`) and the measurement
scripts' new pure parts. Runs in `make test-integration-units` (CI)."""

from __future__ import annotations

import base64
import json
import os
import secrets
import stat
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

import pytest
import yaml

from fixtures import gatecred as GC
from fixtures import gated as G
from fixtures import guestsearch as GS

from fixtures import identity as ident
from fixtures import measure as M
from fixtures import pinstage as PS

SCRIPTS = Path(__file__).parent / "scripts"


def sentinel() -> str:
    return "itestsntl" + secrets.token_hex(12)


# --- the guest search: forms ----------------------------------------------------


def test_forms_cover_every_encoding_at_every_alignment():
    v = sentinel()
    got = dict(GS.forms(v))
    assert got["raw"] == v
    for prefix in (b"", b"x", b"xy", b"xyz", b"{\"token\":\""):
        blob = prefix + v.encode() + b"\"}\n"
        std = base64.b64encode(blob).decode()
        url = base64.urlsafe_b64encode(blob).decode()
        k = len(prefix) % 3
        assert got[f"b64std{k}"] in std, prefix
        url_form = got.get(f"b64url{k}", got[f"b64std{k}"])
        assert url_form in url, prefix
    assert urllib.parse.unquote(got["pctall"]) == v and got["pctall"].startswith("%")
    assert got["pctlow"] == got["pctall"].lower()
    assert bytes.fromhex(got["hex"]).decode() == v and got["hexup"] == got["hex"].upper()
    needles = [n for _, n in GS.forms(v)]
    assert len(needles) == len(set(needles)) and all(len(n) >= GS.MIN_FORM for n in needles)


def test_forms_of_a_value_with_reserved_characters():
    v = "Abc+def/ghi=jkl~mno.pqr-stu"
    got = dict(GS.forms(v))
    assert got["pct"] == urllib.parse.quote(v, safe="") != v
    for k in range(3):
        blob = b"\0" * k + v.encode()
        assert got[f"b64std{k}"] in base64.b64encode(blob).decode()
        assert got.get(f"b64url{k}", got[f"b64std{k}"]) in base64.urlsafe_b64encode(blob).decode()


def test_needles_label_every_form_and_the_placeholders_raw_only():
    v, ph = sentinel(), "shedgate_" + "a" * 32
    ns = GS.needles([("github", v)], raw_only=[("placeholder-github", ph)])
    labels = [l for l, _ in ns]
    assert "github/raw" in labels and "placeholder-github/raw" in labels
    assert [n for l, n in ns if l.startswith("placeholder-")] == [ph]
    with pytest.raises(ValueError):
        GS.needles([("bad name", v)])


# --- the guest search: no needle, no file name and no script in an argument -------------


def test_exec_argv_carries_no_needle_and_no_script():
    v = sentinel()
    ns = GS.needles([("github", v)])
    argv = GS.exec_argv()
    joined = "\0".join(argv)
    assert all(n not in joined for _, n in ns)
    assert argv[:4] == ["sudo", "-n", "perl", "-e"] and argv[4] == GS.LOADER
    for tool in ("find", "grep", "xargs", "/"):
        assert tool not in GS.LOADER, "the program, its paths and its needles travel on stdin, not in argv"
    p = GS.payload(ns)
    first, rest = p.split("\n", 1)
    assert bytes.fromhex(first).decode() == GS.SEARCH_SCRIPT
    assert "NEEDLES %d\n" % len(ns) in rest and v in rest
    # The program runs no other program: no file name or needle is handed
    # to a tool (grep, find, xargs, a shell).
    for call in ("system(", "exec(", "qx", "`", "open(my $p, \"-|\"", "|-"):
        assert call not in GS.SEARCH_SCRIPT, call


@pytest.mark.parametrize("needle", ["short", "with\ttab-xxxxxxxx", "with\nnewline-xxxxxx"])
def test_payload_refuses_a_needle_it_could_not_carry(needle):
    with pytest.raises(ValueError):
        GS.payload([("x/raw", needle)])


def test_payload_refuses_a_bad_label_or_setting():
    with pytest.raises(ValueError):
        GS.payload([("no-slash", "x" * 20)])
    with pytest.raises(ValueError):
        GS.payload([("a/raw", "x" * 20)], roots=("relative",))
    with pytest.raises(ValueError):
        GS.payload([])
    with pytest.raises(ValueError):
        GS.payload([("a/raw", "x" * 20)], proc="proc")


# --- the guest search: run here ---------------------------------------------------

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux") or not Path("/proc/self/environ").exists(),
                                reason="the search reads /proc (Linux, as the guest is)")


def _run_search(ns, root: Path, checks=(), pids=(), chunk=None):
    # pids: this user cannot read other processes' environments here (the
    # guest's search runs as root over every process).
    p = GS.payload(ns, roots=(str(root),), prune=(), checks=checks, pids=pids or (os.getpid(),), chunk=chunk)
    r = subprocess.run(GS.local_argv(), input=p, capture_output=True, text=True, timeout=120)
    return r


def _mixed_pct(value: str) -> str:
    """Every byte percent-encoded, the hex digits' case alternating."""
    out = []
    for i, b in enumerate(value.encode()):
        h = f"{b:02x}"
        out.append("%" + (h.upper() if i % 2 else h[0] + h[1].upper()))
    return "".join(out)


@linux_only
def test_search_finds_every_form_in_files_names_and_processes_and_prints_none(tmp_path):
    v, other = sentinel(), sentinel()
    ph = "shedgate_" + "b" * 32
    ns = GS.needles([("github", v), ("model", other)], raw_only=[("placeholder-github", ph)])
    forms = dict(GS.forms(v))
    tree = tmp_path / "tree"
    (tree / "a" / "b").mkdir(parents=True)
    (tree / "raw.txt").write_text(f"token={v}\n")
    (tree / "a" / "std.json").write_text('{"x":"' + base64.b64encode(b"ab" + v.encode() + b"cd").decode() + '"}')
    (tree / "a" / "url.txt").write_text(base64.urlsafe_b64encode(b"q" + v.encode()).decode())
    (tree / "a" / "b" / "pct.txt").write_text("u=" + forms["pctall"])
    (tree / "a" / "b" / "hex.bin").write_bytes(b"\x00\x01" + v.encode().hex().upper().encode() + b"\xff")
    (tree / "clean.txt").write_text("nothing here\n")
    (tree / f"name-{v}.txt").write_text(f"the name holds it, and so does the content: {v}\n")
    (tree / "hosts.yml").write_text(f"github.example.test:\n    oauth_token: {ph}\n")
    big = tree / "big.bin"
    with open(big, "wb") as f:  # past delivery.py's 16 MiB cap: the guest search has none
        f.write(b"\0" * (17 << 20))
        f.write(v.encode())
    env = {"PATH": os.environ.get("PATH", ""), "GC_SECRET": v}
    holder = subprocess.Popen(["sleep", "60"], env=env)
    argv_holder = subprocess.Popen(["bash", "-c", "sleep 60; :", "gc", forms["hex"]])  # "; :" keeps bash from exec-ing sleep
    try:
        time.sleep(0.2)
        r = _run_search(ns, tree, checks=(str(tree / "hosts.yml"), str(tree / "absent-*.conf")),
                        pids=(holder.pid, argv_holder.pid))
    finally:
        holder.kill()
        argv_holder.kill()
        holder.wait()
        argv_holder.wait()
    # The printing rule: no needle in any form, nothing on stderr.
    for _, n in ns:
        assert n not in r.stdout and n not in r.stderr, "the search printed a needle"
    res = GS.parse(r.stdout, ns, r.stderr)
    assert res.done and not res.problems and res.leaked == 0 and res.errors == 0, (res.problems, res.unread, r.stderr[-500:])
    files = {h.where: h for h in res.hits if h.kind == "file"}
    for name in ("raw.txt", "a/std.json", "a/url.txt", "a/b/pct.txt", "a/b/hex.bin", "big.bin"):
        assert str(tree / name) in files, f"{name} not found: {sorted(files)}"
        assert "github" in files[str(tree / name)].names()
    assert str(tree / "clean.txt") not in files
    assert "[holds-a-needle]" in files, "a path holding the value is printed redacted"
    assert any(h.kind == "name" and "github" in h.names() for h in res.hits)
    procs = [h for h in res.hits if h.kind == "proc"]
    assert any(h.where.startswith(f"pid={holder.pid} what=environ ") for h in procs), procs
    assert any(h.where.startswith(f"pid={argv_holder.pid} what=cmdline ") for h in procs), procs
    assert res.found_in_check(str(tree / "hosts.yml"), "placeholder-github")
    assert not res.found_in_check(str(tree / "hosts.yml"), "github")
    assert res.absent == [str(tree / "absent-*.conf")]
    assert not res.found("model")
    assert res.files >= 9 and res.procs == 2
    summary = res.summary(["github", "model"])
    assert v not in summary and "github:" in summary


@linux_only
def test_search_judges_the_percent_and_json_views(tmp_path):
    """Plan 045 P-H: percent-decoded once (mixed case), JSON \\uXXXX
    (surrogate pairs) and \\/ decoded once; each found though no needle is
    in that form."""
    v = "itest/" + secrets.token_hex(10) + "~x"
    wide = "itest-" + secrets.token_hex(6) + "\U0001F600" + "-wide"   # needs a surrogate pair in JSON
    ns = GS.needles([("github", v)]) + [("wide/raw", wide)]
    (tmp_path / "mixed-pct.txt").write_text("u=" + _mixed_pct(v) + "&x=%zz%4")
    (tmp_path / "json-u.json").write_text('{"v":"' + GS.json_escaped(v) + '"}')
    (tmp_path / "json-slash.json").write_text('{"v":"' + v.replace("/", "\\/") + '"}')
    (tmp_path / "surrogate.json").write_text('{"w":"' + wide.encode("utf-16-be").decode("utf-16-be")
                                             .encode("ascii", "backslashreplace").decode()
                                             .replace("\\U0001f600", "\\ud83d\\ude00") + '"}')
    # Encoded twice: decoded once, it is the every-byte percent form.
    (tmp_path / "double-pct.txt").write_text("u=" + "".join(f"%25{b:02X}" for b in v.encode()))
    for name in ("mixed-pct.txt", "json-u.json", "json-slash.json", "surrogate.json", "double-pct.txt"):
        assert v not in (tmp_path / name).read_text(encoding="utf-8", errors="replace")
    r = _run_search(ns, tmp_path)
    res = GS.parse(r.stdout, ns, r.stderr)
    assert res.done and not res.problems and res.errors == 0 and res.leaked == 0, (res.problems, r.stderr[-400:])
    files = {h.where: h.names() for h in res.hits if h.kind == "file"}
    for name in ("mixed-pct.txt", "json-u.json", "json-slash.json", "double-pct.txt"):
        assert "github" in files.get(str(tmp_path / name), set()), (name, files)
    assert "wide" in files.get(str(tmp_path / "surrogate.json"), set()), files
    hit = next(h for h in res.hits if h.where == str(tmp_path / "double-pct.txt"))
    # Found only once decoded: labelled with the view, not as literal bytes.
    assert hit.labels == ("github/pctall@pct",), hit.labels


@linux_only
def test_search_finds_a_needle_across_a_chunk_boundary(tmp_path):
    """Each file is read once in chunks: a needle (in any view) that
    straddles a chunk's end is found."""
    v = sentinel()
    ns = GS.needles([("github", v)])
    chunk = 1024
    for i, text in enumerate((v, _mixed_pct(v), GS.json_escaped(v))):
        for pad in (chunk - 5, 2 * chunk - len(text) // 2, 3 * chunk + 1):
            (tmp_path / f"f{i}-{pad}.bin").write_bytes(b"\x00" * pad + text.encode() + b"\x00" * 7)
    r = _run_search(ns, tmp_path, chunk=chunk)
    res = GS.parse(r.stdout, ns, r.stderr)
    assert res.done and not res.problems and res.errors == 0
    files = {h.where for h in res.hits if h.kind == "file" and "github" in h.names()}
    assert files == {str(p) for p in tmp_path.iterdir()}, sorted(set(map(str, tmp_path.iterdir())) - files)


@linux_only
def test_search_of_a_clean_tree_finds_nothing(tmp_path):
    (tmp_path / "f.txt").write_text("nothing\n")
    ns = GS.needles([("github", sentinel())])
    r = _run_search(ns, tmp_path)
    res = GS.parse(r.stdout, ns, r.stderr)
    assert res.done and not res.hits and res.files == 1 and res.errors == 0


@linux_only
@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-0 file")
def test_search_counts_an_unreadable_file_or_directory_as_an_error(tmp_path):
    """A file or directory the search cannot read is an error (the result
    proves nothing); its name and the reason never print a needle."""
    v = sentinel()
    (tmp_path / "ok.txt").write_text("nothing\n")
    locked = tmp_path / "locked.txt"
    locked.write_text(v)
    locked.chmod(0)
    shut = tmp_path / "shut"
    shut.mkdir()
    (shut / "inside.txt").write_text(v)
    shut.chmod(0)
    try:
        ns = GS.needles([("github", v)])
        r = _run_search(ns, tmp_path)
    finally:
        locked.chmod(0o600)
        shut.chmod(0o700)
    res = GS.parse(r.stdout, ns, r.stderr)
    assert res.done and res.errors == 2 and not res.hits and res.leaked == 0
    assert sorted(u.split(" ", 2)[0] for u in res.unread) == ["open", "opendir"]


def _faulted_tree(tmp_path: Path, v: str) -> Path:
    """A tree whose planted entries hold v (found by the walk) beside a
    directory and file that a fault is injected into."""
    tree = tmp_path / "tree"
    (tree / "zz").mkdir(parents=True)
    (tree / "a-plant.txt").write_text(f"planted={v}\n")
    (tree / "zz" / "f.txt").write_text("nothing\n")
    return tree


@linux_only
@pytest.mark.parametrize("op,err,where", [
    ("readdir", 5, "zz"),         # a directory's listing cut short (EIO)
    ("opendir", 13, "zz"),
    ("lstat", 5, "zz/f.txt"),
    ("lstat", 2, "zz/f.txt"),     # ENOENT, but the path is still there: not a disappearance
    ("open", 5, "zz/f.txt"),
    ("open", 2, "zz/f.txt"),
    ("read", 5, "zz/f.txt"),
])
def test_search_rejects_a_walk_failure_beside_the_planted_entries(tmp_path, op, err, where):
    """Plan 045 C5 round 3: a failure injected into the walk (after the
    planted entries were laid down, which it still finds) is an error, and
    the search is no result."""
    v = sentinel()
    tree = _faulted_tree(tmp_path, v)
    ns = GS.needles([("github", v)])
    p = GS.payload(ns, roots=(str(tree),), prune=(), checks=(), pids=(os.getpid(),),
                   faults=[(op, err, str(tree / where))])
    r = subprocess.run(GS.local_argv(), input=p, capture_output=True, text=True, timeout=120)
    res = GS.parse(r.stdout, ns, r.stderr)
    assert res.done and res.leaked == 0, (res.problems, r.stderr[-400:])
    assert str(tree / "a-plant.txt") in {h.where for h in res.hits if h.kind == "file"}, "the planted entry was found"
    assert res.errors == 1 and res.unread[0].startswith(f"{op} errno={err} "), res.unread
    assert GS.rejection(res, r.returncode), "a search with an error is no result"


@linux_only
def test_search_rejects_a_proc_failure_beside_the_planted_process(tmp_path):
    """The process scan: the listing of /proc cut short, a pid's lstat
    failing (EIO, or ENOENT for a pid still there), or its environment
    unread with ESRCH while it lives and is no kernel thread, is an error
    though the planted process is still found."""
    v = sentinel()
    holder = subprocess.Popen(["sleep", "60"], env={"PATH": os.environ.get("PATH", ""), "GC_SECRET": v})
    try:
        time.sleep(0.2)
        me = os.getpid()
        ns = GS.needles([("github", v)])
        for fault, what in ((("readdir", 5, "/proc"), "readdir"), (("lstat", 5, f"/proc/{me}"), "lstat"),
                            (("lstat", 2, f"/proc/{me}"), "lstat"), (("open", 3, f"/proc/{me}/environ"), "environ"),
                            (("read", 3, f"/proc/{me}/cmdline"), "cmdline")):
            p = GS.payload(ns, roots=(str(tmp_path),), prune=(), checks=(), pids=(holder.pid, me), faults=[fault])
            r = subprocess.run(GS.local_argv(), input=p, capture_output=True, text=True, timeout=120)
            res = GS.parse(r.stdout, ns, r.stderr)
            assert res.done, (fault, res.problems)
            procs = [h.where for h in res.hits if h.kind == "proc"]
            assert any(w.startswith(f"pid={holder.pid} what=environ ") for w in procs), (fault, procs)
            assert res.errors == 1 and res.unread[0].startswith(f"{what} errno={fault[1]} "), (fault, res.unread)
            assert GS.rejection(res, r.returncode), fault
    finally:
        holder.kill()
        holder.wait()


def _kthread_pid() -> Optional[int]:
    """A kernel thread's pid here (PF_KTHREAD in its stat flags), if any."""
    for pid in (2, 3):
        try:
            st = Path(f"/proc/{pid}/stat").read_text()
        except OSError:
            continue
        f = st.rsplit(")", 1)[1].split()
        if len(f) > 6 and f[6].isdigit() and int(f[6]) & 0x00200000:
            return pid
    return None


@linux_only
def test_search_exempts_only_esrch_from_a_kernel_thread():
    """ESRCH reading a kernel thread's environment is no error (it has no
    user memory: the VZ guest's kernel answers so); any other errno from
    it is."""
    k = _kthread_pid()
    if k is None:
        pytest.skip("no kernel thread at pid 2 or 3 here")
    ns = GS.needles([("github", sentinel())])
    for err, want in ((3, 0), (5, 1), (13, 1)):
        faults = [("open", err, f"/proc/{k}/environ"), ("open", err, f"/proc/{k}/cmdline")]
        p = GS.payload(ns, roots=("/nonexistent-gc-root",), prune=(), checks=(), pids=(k,), faults=faults)
        r = subprocess.run(GS.local_argv(), input=p, capture_output=True, text=True, timeout=60)
        res = GS.parse(r.stdout, ns, r.stderr)
        assert res.done and res.errors == want * 2, (err, res.unread)


@linux_only
def test_search_labels_decoded_matches_apart_from_literal_bytes(tmp_path):
    """A value present only percent-encoded or JSON-escaped is labelled
    with its view (`name/raw@pct`), never as literal `name/raw`; the
    negative control's enabled leg needs the literal label."""
    v = "itest/" + secrets.token_hex(10)
    ns = GS.needles([("github", v)])
    (tmp_path / "lit.yml").write_text(f"t: {v}\n")
    (tmp_path / "pct.yml").write_text("t: " + urllib.parse.quote(v, safe="") + "\n")
    (tmp_path / "json.yml").write_text('{"t":"' + GS.json_escaped(v) + '"}\n')
    checks = tuple(str(tmp_path / n) for n in ("lit.yml", "pct.yml", "json.yml"))
    r = _run_search(ns, tmp_path, checks=checks)
    res = GS.parse(r.stdout, ns, r.stderr)
    assert res.done and res.errors == 0, res.unread
    assert res.literal_in_check(checks[0], "github/raw")
    assert not res.literal_in_check(checks[1], "github/raw") and "github/raw@pct" in res.checks[checks[1]]
    assert "github/pct" in res.checks[checks[1]], "the encoded form itself is literal there"
    assert not res.literal_in_check(checks[2], "github/raw") and "github/raw@json" in res.checks[checks[2]]
    assert all(res.found_in_check(c, "github") for c in checks)


@linux_only
def test_search_refuses_a_named_file_the_walk_did_not_read(tmp_path):
    """The named files come from the walk's one read: a named file outside
    the walk means the walk went wrong, and the result is refused."""
    v = sentinel()
    inside, outside = tmp_path / "in", tmp_path / "out"
    inside.mkdir()
    outside.mkdir()
    (inside / "a.conf").write_text("x\n")
    (outside / "b.conf").write_text("y\n")
    ns = GS.needles([("github", v)])
    r = _run_search(ns, inside, checks=(str(inside / "*.conf"), str(outside / "b.conf")))
    res = GS.parse(r.stdout, ns, r.stderr)
    assert res.done and res.checks == {str(inside / "a.conf"): ()}
    assert any("did not read the named file" in p for p in res.problems), res.problems


@linux_only
def test_plant_is_found_by_the_walk_and_the_process_scan(tmp_path, monkeypatch):
    """The live search's positive controls, run here: the plant script's
    marker is found in its two files (as is, and JSON-escaped) and in its
    process's environment only; a result without them is refused."""
    marker = "shedgate_" + "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(32))
    script = GS.PLANT_SCRIPT.replace("/var/tmp/gcplant.", str(tmp_path) + "/gcplant.")
    r = subprocess.run(["bash", "-c", script], input=GS.plant_input(marker), capture_output=True, text=True,
                       timeout=30)
    assert r.returncode == 0, r.stderr
    line = r.stdout.strip().split()
    d, pid = line[1], int(line[2])
    try:
        time.sleep(0.2)
        assert marker not in Path(f"/proc/{pid}/cmdline").read_text(errors="replace")
        ns = GS.needles([], raw_only=[(GS.PLANT_LABEL, marker)])
        res = GS.parse(_run_search(ns, Path(d), pids=(pid,)).stdout, ns)
        assert res.done and not res.problems and res.errors == 0
        assert GS.plant_problems(res, d, pid) == []
        empty = GS.parse("SEARCH-DONE files=1 procs=1 errors=0\n", ns)
        assert len(GS.plant_problems(empty, d, pid)) == 3
    finally:
        subprocess.run(["kill", str(pid)], check=False)
    assert GS.parse_plant(f"noise\nPLANT /var/tmp/gcplant.Ab12 {pid}\n") == ("/var/tmp/gcplant.Ab12", pid)
    assert GS.parse_plant("PLANT /etc 12\n") is None
    assert "rm -rf -- /var/tmp/gcplant.Ab12" in GS.cleanup_plant_command("/var/tmp/gcplant.Ab12", 7)
    for bad in ("/var/tmp/gcplant.x/../..", "/etc", "/var/tmp/gcplant.a b"):
        with pytest.raises(ValueError):
            GS.cleanup_plant_command(bad, 7)


def test_parse_drops_a_line_that_holds_a_needle_and_needs_done():
    v = sentinel()
    ns = GS.needles([("github", v)])
    out = f"SEARCH-BEGIN labels=1 needles=1\nFILEHIT github/raw /x/{v}\nFILEHIT github/raw /y\n"
    res = GS.parse(out, ns)
    assert res.leaked == 1 and not res.done and res.problems
    assert [h.where for h in res.hits] == ["/y"]
    res = GS.parse(out + "SEARCH-DONE files=3 procs=4 errors=0\n", ns)
    assert res.done and (res.files, res.procs) == (3, 4)


# --- gatecred: settings ---------------------------------------------------------------


def _fc_env(**kw) -> dict:
    env = {
        "SHED_GATECRED_FC_SERVER": "third-dev", "SHED_GATECRED_FC_HOST": "fc-host.example.test",
        "SHED_GATECRED_FC_LOG_PATH": "/srv/gc-third/server.log",
        "SHED_GATECRED_FC_SERVER_CONFIG": "/srv/gc-third/server.yaml",
        "SHED_GATECRED_FC_PRIVATE_ROOT": "/srv/gc-third", "SHED_GATECRED_FC_SERVER_PIDFILE": "/srv/gc-third/server.pid",
        "SHED_GATECRED_FC_TABLE": "shed_third_dev", "SHED_GATECRED_FC_GATEWAY": "198.51.100.1",
        "SHED_GATECRED_FC_BRIDGE": "shed-br-third", "SHED_GATECRED_FC_SSH_PORT": "12222",
        "SHED_GATECRED_FC_HTTPS_PORT": "18443", "SHED_GATECRED_FC_IMAGE": "base",
        "SHED_GATECRED_FC_UPSTREAM": "192.0.2.10:47443", "SHED_GATECRED_FC_UPSTREAM_DIR": "/home/u/gc-upstream",
    }
    for k, v in kw.items():
        if v is None:
            env.pop(k, None)
        else:
            env[k] = v
    return env


def _vz_env(root: str, **kw) -> dict:
    env = {
        "SHED_GATECRED_VZ_SERVER": "scratch", "SHED_GATECRED_VZ_PRIVATE_ROOT": root,
        "SHED_GATECRED_VZ_PIDFILE": f"{root}/server.pid", "SHED_GATECRED_VZ_BINARY": f"{root}/bin/shed-server",
        "SHED_GATECRED_VZ_CONFIG": f"{root}/server.yaml", "SHED_GATECRED_VZ_STATE_DIR": f"{root}/state",
        "SHED_GATECRED_VZ_SOCKET_DIR": f"{root}/run", "SHED_GATECRED_VZ_HTTPS_PORT": "18491",
        "SHED_GATECRED_VZ_SSH_PORT": "12291", "SHED_GATECRED_VZ_LOG_PATH": f"{root}/server.log",
        "SHED_GATECRED_VZ_IMAGE": "base",
        "SHED_GATECRED_VZ_UPSTREAM": "192.0.2.20:47443", "SHED_GATECRED_VZ_UPSTREAM_DIR": f"{root}/upstream",
    }
    env.update(kw)
    return env


def test_settings_missing_and_configured():
    assert GC.configured({}) == []
    assert "SHED_GATECRED_FC_UPSTREAM" in GC.missing_settings("fc", {})
    assert "SHED_GATECRED_FC_LAUNCHER" not in GC.required("fc")
    assert GC.configured(_fc_env()) == ["fc"]
    assert GC.missing_settings("fc", _fc_env(SHED_GATECRED_FC_TABLE=None)) == ["SHED_GATECRED_FC_TABLE"]


def test_mapped_env_carries_only_this_suites_variables():
    env = _fc_env(SHED_GATED_SERVER="someone-elses", SHED_GATED_NEGATIVE_CONTROL="fence")
    m = GC.mapped_env("fc", env)
    assert m["SHED_GATED_SERVER"] == "third-dev" and m["SHED_GATED_RULES"] == GC.RULE_SET
    assert "SHED_GATED_NEGATIVE_CONTROL" not in m and m["SHED_NETPOL_TABLE"] == "shed_third_dev"


def test_fc_target_and_its_refusals():
    t = GC.target_from_env("fc", _fc_env(SHED_GATECRED_FC_LAUNCHER="/srv/gc-third/launch.sh"))
    assert t.backend == "fc" and t.fc.rules == (GC.RULE_SET,) and t.fc.launcher == "/srv/gc-third/launch.sh"
    assert t.upstream.target == "192.0.2.10:47443" and t.image == "base"
    assert t.upstream.token_file == "/home/u/gc-upstream/token"
    for kw, why in (
        (dict(SHED_GATECRED_FC_TABLE=G.DEV_TABLE), "dev server"),
        (dict(SHED_GATECRED_FC_BRIDGE=G.SHARED_BRIDGE), "shared default bridge"),
        (dict(SHED_GATECRED_FC_GATEWAY=G.SHARED_GATEWAY), "shared default bridge"),
        (dict(SHED_GATECRED_FC_PRIVATE_ROOT="/var/lib", SHED_GATECRED_FC_SERVER_PIDFILE="/var/lib/x.pid"), "shared"),
        (dict(SHED_GATECRED_FC_UPSTREAM="127.0.0.1:47443"), "non-loopback"),
        (dict(SHED_GATECRED_FC_UPSTREAM="192.0.2.10:443"), "high port"),
        (dict(SHED_GATECRED_FC_UPSTREAM="upstream.example.test:47443"), "IPv4"),
        (dict(SHED_GATECRED_FC_UPSTREAM_DIR="/srv/gc-third/upstream"), "private root"),
        (dict(SHED_GATECRED_FC_UPSTREAM_DIR="relative"), "absolute"),
        (dict(SHED_GATECRED_NEGATIVE_CONTROL="fence"), "known"),
    ):
        with pytest.raises(ValueError, match=why):
            GC.target_from_env("fc", _fc_env(**kw))


def test_vz_target_and_its_refusals():
    home = "/Users/itest"
    root = "/Users/itest/scratch/gatecred"
    t = GC.target_from_env("vz", _vz_env(root), account_home=home)
    assert t.vz.rules == (GC.RULE_SET,) and t.upstream.dir == f"{root}/upstream"
    for kw, why in (
        (dict(SHED_GATECRED_VZ_UPSTREAM_DIR="/Users/itest/elsewhere"), "scratch root"),
        (dict(SHED_GATECRED_VZ_UPSTREAM_DIR=f"{root}/state/up"), "overlaps"),
    ):
        with pytest.raises(ValueError, match=why):
            GC.target_from_env("vz", _vz_env(root, **kw), account_home=home)
    with pytest.raises(ValueError):
        GC.target_from_env("vz", _vz_env(home), account_home=home)


def test_swept_dirs_problem():
    assert GC.swept_dirs_problem("/home/u/up", ["/srv/x/state", "/srv/x/firecracker"]) is None
    assert GC.swept_dirs_problem("/srv/x/state/up", ["/srv/x/state"])
    assert GC.swept_dirs_problem("/srv", ["/srv/x/state"])


# --- gatecred: the reference source's flags ----------------------------------------------------


def test_gate_flags():
    argv = GC.gate_flags("/w/token", "/w/model-key")
    assert argv[argv.index("--gate-github-token-file") + 1] == "/w/token"
    assert argv[argv.index("--gate-model-key-file") + 1] == "/w/model-key"
    assert argv[argv.index("--gate-github-login") + 1] == GC.LOGIN
    assert argv[argv.index("--gate-model-variable") + 1] == "ANTHROPIC_API_KEY"
    hm = dict(p.split("=") for p in argv[argv.index("--gate-host-map") + 1].split(","))
    assert hm["github.com"] == "github.example.test" and hm["api.anthropic.com"] == "api.anthropic.example.test"
    assert set(hm) == {"github.com", "gist.github.com", "api.github.com", "codeload.github.com",
                       "uploads.github.com", "api.anthropic.com"}
    assert all(v.endswith(".example.test") for v in hm.values())
    assert "--versions" not in argv
    v2 = GC.gate_flags("/w/token", "/w/model-key", versions="none")
    assert v2[-2:] == ["--versions", "none"]
    with pytest.raises(ValueError):
        GC.gate_flags("token", "/w/model-key")


# --- gatecred: the server config -----------------------------------------------------------------

PEM = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n"
UP = GC.Upstream("192.0.2.10", 47443, "/home/u/gc-upstream")


def _config(**net) -> str:
    block = GC.network_block(PEM, UP)
    block.update(net)
    return yaml.safe_dump({"state_dir": "/srv/x/state", "network": block})


def test_network_block_and_config_problems():
    block = GC.network_block(PEM, UP)
    assert block["gate"]["test"]["hosts"]["github.example.test"] == "192.0.2.10:47443"
    assert "audit" not in block["gate"] and "no_substitution" not in block["gate"]["test"]
    assert {e["host"] for e in block["rule_sets"][GC.RULE_SET]["allow"]} == set(GC.TEST_HOSTS)
    # The shorthand case's host (G13) is sent to the fake and allowed too,
    # and its source map leaves only it unmapped.
    assert block["gate"]["test"]["hosts"][GC.CLONE_HOST] == "192.0.2.10:47443"
    assert set(GC.HOST_MAP) - set(GC.CLONE_HOST_MAP) == {GC.CLONE_HOST}
    no_clone = yaml.safe_load(_config())
    del no_clone["network"]["gate"]["test"]["hosts"][GC.CLONE_HOST]
    assert any("does not map ['github.com']" in p for p in GC.config_problems(yaml.safe_dump(no_clone), PEM, UP))
    assert GC.config_problems(_config(), PEM, UP) == []
    text = GC.network_yaml(PEM, UP)
    assert GC.config_problems(text, PEM, UP) == []
    # roots naming a file: the caller reads it.
    by_file = yaml.safe_load(_config())
    by_file["network"]["gate"]["test"]["roots"] = "/home/u/gc-upstream/ca.pem"
    assert GC.config_problems(yaml.safe_dump(by_file), PEM, UP, roots_file_text=PEM) == []
    assert GC.config_problems(yaml.safe_dump(by_file), PEM, UP)  # unread file: not proven
    other = PEM.replace("fake", "other")
    assert any("CA" in p for p in GC.config_problems(_config(), other, UP))
    assert any("does not map" in p for p in GC.config_problems(_config(), PEM, GC.Upstream("192.0.2.11", 47443, "/x")))
    audit_mode = yaml.safe_load(_config())
    audit_mode["network"]["gate"]["audit"] = True
    assert any("audit" in p for p in GC.config_problems(yaml.safe_dump(audit_mode), PEM, UP))
    audit_off = yaml.safe_load(_config())
    audit_off["network"]["gate"]["audit"] = False
    assert GC.config_problems(yaml.safe_dump(audit_off), PEM, UP) == []
    assert GC.config_problems("network: {}\n", PEM, UP)
    assert GC.config_problems(": : :", PEM, UP)


def test_with_no_substitution_changes_only_that():
    base = _config()
    edited = GC.with_no_substitution(base)
    a, b = yaml.safe_load(base), yaml.safe_load(edited)
    assert b["network"]["gate"]["test"].pop("no_substitution") is True
    assert a == b
    assert any("no_substitution" in p for p in GC.config_problems(edited, PEM, UP))
    with pytest.raises(ValueError):
        GC.with_no_substitution("network: {}\n")


def test_server_config_command(tmp_path, capsys):
    ca = tmp_path / "ca.pem"
    ca.write_text(PEM)
    assert GC.main(["server-config", "--ca", str(ca), "--upstream", "192.0.2.10:47443"]) == 0
    out = capsys.readouterr().out
    assert GC.config_problems(out, PEM, GC.Upstream("192.0.2.10", 47443, "/x")) == []
    assert GC.main(["server-config", "--ca", str(ca), "--upstream", "127.0.0.1:47443"]) == 1


# --- gatecred: the guest scripts and their output --------------------------------------------------


def test_guest_argv_carries_no_value_and_checks_the_tag():
    argv = GC.flow_argv("gc-1a2b")
    assert argv[:2] == ["bash", "-c"] and argv[-1] == "gc-1a2b"
    s = argv[2]
    assert "https://github.example.test/shed-ref/fake.git" in s and "https://api.github.example.test/user" in s
    assert "https://api.anthropic.example.test/v1/messages" in s and "__" not in s
    assert "shedgate_" in s  # only the shape check: no value is in the script
    with pytest.raises(ValueError):
        GC.flow_argv("bad tag; rm -rf /")
    assert GC.api_argv("gc-1")[-1] == "gc-1"
    # insecure (P13: the host passed through) is curl -k by an environment
    # variable, the script unchanged.
    plain, insecure = GC.api_argv("gc-1"), GC.api_argv("gc-1", insecure=True)
    assert insecure[:2] == ["env", "GC_CURL_INSECURE=1"] and insecure[2:] == plain
    assert '[ "${GC_CURL_INSECURE-}" = 1 ] && k=-k' in plain[2] and "curl -sS $k " in plain[2]


def test_parse_flow_and_its_guards():
    ph = "shedgate_" + "c" * 32
    v = sentinel()
    out = "\n".join([
        f"PLACEHOLDER github {ph}", "PLACEHOLDER anthropic-api-key not-a-placeholder",
        "STEP clone ok", "STEP commit ok", "STEP push ok", "STEP api 200", "STEP model 200",
        "STEP model_deltas 3", "STEP model_stop 1", f"DETAIL push remote said {v}", "FLOW-DONE",
    ])
    f = GC.parse_flow(out, redact_values=[v])
    assert f.ok() == [] and f.done
    assert f.placeholders == {"github": ph, "anthropic-api-key": "not-a-placeholder"}
    assert all(v not in d for d in f.details)
    bad = GC.parse_flow("PLACEHOLDER github notashape\nSTEP api 401\n")
    assert bad.placeholders["github"] == "not-a-placeholder"
    assert "api=401" in bad.ok(full=False) and "the flow did not finish" in bad.ok(full=False)
    assert "clone=(missing)" in bad.ok()


def test_gate_states_and_problem():
    show = {"gate_credentials": [{"name": "github", "hosts": ["github.example.test"], "state": "held"},
                                 {"name": "anthropic-api-key", "hosts": [], "state": "missing", "reason": "source_offline"}]}
    got = GC.gate_states(show)
    assert got == {"github": ("held", ""), "anthropic-api-key": ("missing", "source_offline")}
    assert GC.states_problem(got, "held") == "want held, got anthropic-api-key=missing(source_offline)"
    assert GC.states_problem(got, "held", names=["github"]) is None
    assert GC.states_problem({}, "held")
    assert GC.gate_states({}) == {}


def test_notice_codes_reasons_and_received():
    out = ("created x\n"
           "Credential github is a placeholder only in this open shed: its value is held only by a gated shed.\n"
           "Credential anthropic-api-key is a placeholder only in this isolated shed: its value is held only by a "
           "gated shed.\n"
           "note: other is held only by a gated shed (mode open)\n")
    assert GC.notice_lines(out, ["github", "anthropic-api-key", "other"], "open") == {
        "github": True, "anthropic-api-key": False, "other": False}
    assert GC.notice_lines(out, ["anthropic-api-key"], "isolated") == {"anthropic-api-key": True}
    rec = {"last": {"problems": [{"provider": "github", "code": "missing_input", "message": "m"},
                                 {"provider": "api-keys", "code": "missing_input"}]}}
    assert GC.problem_codes(rec) == ["missing_input", "missing_input"] and GC.problem_codes({}) == []
    evs = [{"event": "request", "shed": "a", "reason": "create"}, {"event": "answer"},
           {"event": "request", "shed": "b", "reason": "start"}, {"event": "request", "shed": "a", "reason": "refresh"}]
    assert GC.request_reasons(evs, "a") == ["create", "refresh"]
    v = sentinel()
    entries = GC.parse_jsonl("\n".join([
        '{"kind":"basic","outcome":"ok","value":"%s"}' % v, "not json",
        '{"kind":"token","outcome":"placeholder","value":"shedgate_x"}',
    ]))
    assert len(entries) == 2
    assert GC.received_ok(entries, v, ["basic"]) == []
    assert GC.received_ok(entries, v, ["basic", "token"]) == ["token"]
    assert GC.outcomes_since(entries, 1) == ["placeholder"]


def test_control_verdict_is_judged_by_the_transition():
    assert GC.control_verdict(0, 3)[0] == GC.LEAK_SHOWN
    assert GC.control_verdict(0, 3)[1]["leak_shown"] is True
    for base, ctl, probs in ((1, 3, ()), (0, 0, ()), (None, 3, ()), (0, None, ()), (0, 3, ("search did not finish",))):
        first, body = GC.control_verdict(base, ctl, probs)
        assert first == GC.INVALID and body["leak_shown"] is False


# --- the measurement scripts' new parts -----------------------------------------------------------------


def test_alternation_order():
    assert M.alternation(["main", "branch"], 3) == ["main", "branch"] * 3
    with pytest.raises(ValueError):
        M.alternation(["a"], 0)


def test_criterion_8_is_within_ten_percent_either_way():
    ok, why = M.criterion8({"main": [1900.0, 1902.0, 1905.0], "branch": [1990.0, 2000.0, 2010.0]}, "branch", "main")
    assert ok and "+5.2%" in why
    ok, why = M.criterion8({"main": [1000.0], "branch": [1200.0]}, "branch", "main")
    assert not ok and "NOT within" in why
    ok, _ = M.criterion8({"main": [1000.0], "branch": [850.0]}, "branch", "main")
    assert not ok
    ok, why = M.criterion8({"main": []}, "branch", "main")
    assert not ok and "no samples" in why


def test_criterion_9_on_agent_total_and_wall():
    """The plan's written threshold (agent_p50 +1.5 s) and, by the review's
    ruling, total and wall: all must hold."""
    assert M.CRITERION9_METRICS == ("agent_ms", "total_ms", "wall_ms")
    without = {"agent_ms": [1900.0], "total_ms": [2300.0, 2400.0], "wall_ms": [3000.0], "delivery_ms": [100.0]}
    ok, why = M.criterion9(without, {"agent_ms": [2000.0], "total_ms": [3000.0, 3100.0], "wall_ms": [4400.0]},
                           metrics=M.CRITERION9_METRICS)
    assert ok and all(k in why for k in M.CRITERION9_METRICS) and "delivery" not in why
    ok, why = M.criterion9(without, {"agent_ms": [2000.0], "total_ms": [4000.0], "wall_ms": [3000.0]},
                           metrics=M.CRITERION9_METRICS)
    assert not ok and "total_ms: with 4000 vs without 2350 ms (+1650 ms; budget +1500: OVER)" in why
    ok, why = M.criterion9(without, {"agent_ms": [3500.0], "total_ms": [2400.0], "wall_ms": [3000.0]},
                           metrics=M.CRITERION9_METRICS)
    assert not ok and "agent_ms: with 3500 vs without 1900 ms (+1600 ms; budget +1500: OVER)" in why
    ok, why = M.criterion9({"agent_ms": [1.0], "total_ms": [1.0], "wall_ms": [1.0]},
                           {"total_ms": [1.0], "wall_ms": [1.0]}, metrics=M.CRITERION9_METRICS)
    assert not ok and "agent_ms: no samples" in why
    ok, why = M.criterion9({"total_ms": []}, {"total_ms": [1.0]})
    assert not ok and "no samples" in why


class _Alice:
    def __init__(self, answers):
        self.answers, self.calls = list(answers), 0

    def cli(self, *args, timeout=0):
        self.calls += 1
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return subprocess.CompletedProcess(args, 0, stdout=a, stderr="")


def test_creds_legs_checks_each_samples_credential_state(monkeypatch):
    held = '{"gate_credentials":[{"name":"github","state":"held"},{"name":"anthropic-api-key","state":"held"}]}'
    missing = '{"gate_credentials":[{"name":"github","state":"missing","reason":"not_pushed"}]}'
    monkeypatch.setattr(M.time, "sleep", lambda _: None)
    legs = M.CredsLegs(None, "fc", "base", "gatecred", None, "/w")

    class U:
        alice = _Alice([missing, held])

    legs.users = U()
    legs.check_state("x", True)
    assert U.alice.calls == 2
    U.alice = _Alice(["{}"])
    legs.check_state("x", False)
    U.alice = _Alice([held])
    with pytest.raises(RuntimeError, match="on a create without them"):
        legs.check_state("x", False, timeout=0)
    U.alice = _Alice([missing])
    with pytest.raises(RuntimeError, match="want held"):
        legs.check_state("x", True, timeout=0)


def test_table_rows_and_samples():
    assert M.render_table(["build", "agent_p50"], [["main", 1902.0], ["branch", None]]) == (
        "| build | agent_p50 |\n|---|---|\n| main | 1902.0 |\n| branch | - |")
    rows = [{"name": "a", "total_ms": 1, "wall_ms": 2, "delivery_ms": None, "agent_ms": 3},
            {"name": "b", "total_ms": None, "wall_ms": 4, "delivery_ms": 5, "agent_ms": 6}]
    # The delivery phase is required too (criterion 9 refuses a sample
    # without it).
    assert M.missing_samples(rows) == ["a: no delivery_ms", "b: no total_ms"]
    assert M.leg_samples(rows)["delivery_ms"] == [5]
    assert "| with | 0 |" in M.creds_table({"without": rows, "with": []})

    class T:
        agent_ms, rootfs_ms, total_ms, phases = 1900, 3, 2400, {"delivery": 120}

    assert M.row_of("x", T(), 2500, "gated") == {"name": "x", "mode": "gated", "wall_ms": 2500, "agent_ms": 1900,
                                                 "rootfs_ms": 3, "total_ms": 2400, "delivery_ms": 120.0}
    assert M.row_of("x", None, None, None)["delivery_ms"] is None


ROOT = "/srv/gc-third"
INSTALL = "/srv/gc-third/bin"
BUILDS = {"branch": "/srv/builds/branch", "main": "/srv/builds/main"}
EXE = "/srv/gc-third/bin/shed-server"


def _digest(path: str) -> str:
    import hashlib

    return hashlib.sha256(path.encode()).hexdigest()


def _real(**over) -> dict:
    real = {p: p for p in M.install_paths(INSTALL, BUILDS, EXE, ROOT)}
    real.update(over)
    return real


def test_install_problem_binds_the_install_dir_to_the_scratch_server():
    """Plan 045 §9: never over the dev or the installed server's binaries.
    Each refusal, from the paths' real paths on the host."""
    assert M.install_problem(INSTALL, BUILDS, EXE, ROOT, _real()) is None
    for kw, why in (
        # The install directory is not under the private root.
        (dict(install_dir="/usr/bin", exe="/usr/bin/shed-server"), "not under the private root"),
        (dict(install_dir="/home/u/shed-dev/bin", exe="/home/u/shed-dev/bin/shed-server"), "not under the private root"),
        # Under it by name, a link out of it (to the installed server's).
        (dict(real={INSTALL: "/usr/bin"}), "resolves to /usr/bin, not under the private root"),
        # The verified server runs from elsewhere: not the scratch server's.
        (dict(exe="/usr/bin/shed-server"), "not a binary in the install directory"),
        (dict(exe="/srv/gc-third/other/shed-server"), "not a binary in the install directory"),
        # A destination file is a link out.
        (dict(real={f"{INSTALL}/shed-gate": "/usr/bin/shed-gate"}), "a link out of the install directory"),
        (dict(real={f"{INSTALL}/shed-server": ""}), "resolves to nothing"),
        # A build is the install directory, or resolves into it.
        (dict(builds={"branch": INSTALL, "main": BUILDS["main"]}), "is the install directory"),
        (dict(real={BUILDS["main"]: INSTALL}), "is the install directory"),
        (dict(real={f"{BUILDS['main']}/shed-server": f"{INSTALL}/shed-server"}), "resolves into the install directory"),
        (dict(real={BUILDS["main"]: ""}), "has no real path"),
        # No real path for the root.
        (dict(real={ROOT: ""}), "has no real path on the host"),
    ):
        install_dir = kw.get("install_dir", INSTALL)
        exe = kw.get("exe", EXE)
        builds = kw.get("builds", BUILDS)
        real = {p: p for p in M.install_paths(install_dir, builds, exe, ROOT)}
        real.update(kw.get("real", {}))
        got = M.install_problem(install_dir, builds, exe, ROOT, real)
        assert got and why in got, (kw, got)
    with pytest.raises(ValueError):
        M.install_problem("relative", BUILDS, EXE, ROOT, _real())


def _host_tree(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    """A build directory with both binaries and an install directory."""
    build, inst = tmp_path / "builds" / "main", tmp_path / "root" / "bin"
    build.mkdir(parents=True)
    inst.mkdir(parents=True)
    want = {}
    for f in M.BUILD_FILES:
        (build / f).write_bytes(f"#!{f}\n".encode())
        want[f] = M.file_sha256(str(build / f))
        (inst / f).write_bytes(b"old\n")
    return build, inst, want


def test_install_command_runs_pinstage_and_hashes_both_sides(tmp_path):
    """C5 round 3 (B1): the install runs on the host as pinstage's program,
    through a descriptor pinned on the install directory; it prints each
    source and each installed file's digest, and the files are the builds."""
    build, inst, want = _host_tree(tmp_path)
    real = os.path.realpath(inst)
    cmd = M.install_command(str(build), str(inst), real, want)
    assert cmd.startswith("python3 -I -c ") and cmd.endswith(" " + " ".join(f"{f}={want[f]}" for f in M.BUILD_FILES))
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    sums = M.parse_sha256(r.stdout)
    assert M.installed_problems(sums, str(build), str(inst), want) == [], sums
    for f in M.BUILD_FILES:
        assert (inst / f).read_bytes() == (build / f).read_bytes()
        assert (inst / f).stat().st_mode & 0o777 == 0o755
    assert not [p for p in os.listdir(inst) if p.endswith(".tmp")], "a staged file was left"
    for bad in (("relative", "/x", "/x"), ("/x", "/x", "/x"), ("/a/../b", "/x", "/x"), ("/a;rm", "/x", "/x"),
                ("/a", "/x", "/x y")):
        with pytest.raises(ValueError):
            M.install_command(*bad, want=want)
    with pytest.raises(ValueError, match="no digest"):
        M.install_command(str(build), str(inst), real, {"shed-server": want["shed-server"]})
    d = "a" * 64
    assert M.parse_sha256(f"{d}  /tmp/x/shed-server\nnot a line\n{'b' * 64} */y\n") == {"/tmp/x/shed-server": d, "/y": "b" * 64}


def test_install_refuses_a_changed_build_or_a_linked_directory(tmp_path):
    """Nothing is renamed when a build is not the one measured, when the
    install directory's path holds a link, or when the path is not the
    directory pinned."""
    build, inst, want = _host_tree(tmp_path)
    real = os.path.realpath(inst)
    changed = dict(want, **{"shed-gate": "0" * 64})
    r = subprocess.run(["bash", "-c", M.install_command(str(build), str(inst), real, changed)],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 3 and "REFUSED" in r.stdout and "not the build measured" in r.stdout, r.stdout
    assert all((inst / f).read_bytes() == b"old\n" for f in M.BUILD_FILES), "a file was renamed before the refusal"
    assert not [p for p in os.listdir(inst) if p.endswith(".tmp")]
    # A link in the install path.
    link = tmp_path / "root" / "linked"
    link.symlink_to(inst)
    with pytest.raises(PS.Refused, match="component"):
        PS.install(str(link), str(link), str(build), want)
    # A path that is not the pinned directory (another directory at it).
    other = tmp_path / "root" / "other"
    other.mkdir()
    with pytest.raises(PS.Refused, match="is not the directory"):
        PS.install(str(other), real, str(build), want)
    assert all((inst / f).read_bytes() == b"old\n" for f in M.BUILD_FILES)
    with pytest.raises(PS.Refused, match="build directory is the install directory"):
        PS.install(str(inst), real, str(inst), want)


def test_build_digests_and_installed_problems():
    sums = {f"{d}/{f}": _digest(f"{d}/{f}") for d in BUILDS.values() for f in M.BUILD_FILES}
    got = M.build_digests(sums, BUILDS)
    assert got["main"]["shed-gate"] == _digest(f"{BUILDS['main']}/shed-gate")
    with pytest.raises(ValueError, match="cannot read"):
        M.build_digests({k: v for k, v in sums.items() if not k.endswith("main/shed-gate")}, BUILDS)
    same = dict(sums, **{f"{BUILDS['main']}/shed-server": sums[f"{BUILDS['branch']}/shed-server"]})
    with pytest.raises(ValueError, match="same binary"):
        M.build_digests(same, BUILDS)
    want = got["main"]
    after = {f"{BUILDS['main']}/{f}": want[f] for f in M.BUILD_FILES}
    after.update({f"{INSTALL}/{f}": want[f] for f in M.BUILD_FILES})
    assert M.installed_problems(after, BUILDS["main"], INSTALL, want) == []
    bad = dict(after, **{f"{INSTALL}/shed-gate": "f" * 64})
    assert M.installed_problems(bad, BUILDS["main"], INSTALL, want) == [
        f"{INSTALL}/shed-gate is not the build's shed-gate after the copy ({'f' * 64})"]
    changed = dict(after, **{f"{BUILDS['main']}/shed-server": "e" * 64})
    assert "no longer the binary measured" in M.installed_problems(changed, BUILDS["main"], INSTALL, want)[0]


class _FakeHost:
    """Answers FcSwitcher's host commands from a table of real paths and
    digests; a signal or an install command fails the test."""

    def __init__(self, real, sums):
        self.real, self.sums, self.commands = real, sums, []

    def __call__(self, cmd, timeout=None):
        import re as _re

        self.commands.append(cmd)
        assert "SIGTERM" not in cmd and " -I -c " not in cmd, "stopped or installed before refusing"
        out = []
        for b64, quoted in _re.findall(r'REAL (\S+) \$\(sudo -n readlink -m -- (\S+) \|', cmd):
            p = base64.b64decode(b64).decode()
            out.append(f"REAL {b64} {base64.b64encode(self.real.get(p, p).encode()).decode()}")
        if cmd.startswith("echo \"LAUNCHER"):
            out.append("LAUNCHER 0 755 file " + base64.b64encode(b"/srv/gc-third/launch.sh").decode())
            out.append("SSHUID 1000")
        if cmd.startswith("sha256sum ") or "sha256sum /proc/" in cmd:
            for p in cmd.split()[1:]:
                if p in self.sums:
                    out.append(f"{self.sums[p]}  {p}")
            if "/proc/" in cmd:
                out.append(f"{self.sums[EXE]}  /proc/1/exe")
        return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(out) + "\n", stderr="")


def _switcher(monkeypatch, real_over=None, exe=EXE):
    from fixtures import serverid as SID

    sums = {f"{d}/{f}": _digest(f"{d}/{f}") for d in BUILDS.values() for f in M.BUILD_FILES}
    sums[EXE] = sums[f"{BUILDS['main']}/shed-server"]
    host = _FakeHost(dict(real_over or {}), sums)
    ident = SID.Identity(pid=4242, start=1, exe=exe, config=f"{ROOT}/server.yaml", config_flag="--config", name="third")
    monkeypatch.setattr(SID, "fetch", lambda *a, **k: ident)

    class S:
        ssh_run = staticmethod(host)
        name = "third"

    expect = SID.Expect(config=f"{ROOT}/server.yaml", https_port=18443, ssh_port=12222, ssh_host="fc-host.example.test",
                        private_root=ROOT)
    return host, (lambda: M.FcSwitcher(S(), None, expect, f"{ROOT}/launch.sh", INSTALL, BUILDS, log=lambda m: None))


def test_fc_switcher_refuses_before_stopping_anything(monkeypatch):
    host, make = _switcher(monkeypatch)
    sw = make()
    assert sw.current == "main" and sw.real_install == INSTALL
    assert set(sw.sources) == {"branch", "main"} and sw.sources["branch"]["shed-gate"] == _digest(f"{BUILDS['branch']}/shed-gate")
    for over, exe, why in (
        ({INSTALL: "/usr/bin"}, EXE, "not under the private root"),
        ({f"{INSTALL}/shed-gate": "/usr/bin/shed-gate"}, EXE, "a link out"),
        ({f"{INSTALL}/shed-server": "/usr/bin/shed-server"}, EXE, "not a binary in the install directory"),
        ({}, "/home/u/shed-dev/bin/shed-server", "not a binary in the install directory"),
    ):
        host, make = _switcher(monkeypatch, over, exe)
        with pytest.raises(ValueError, match=why):
            make()
    # A switch re-checks on the host first: a link swapped in since is refused.
    host, make = _switcher(monkeypatch)
    sw = make()
    host.real[f"{INSTALL}/shed-gate"] = "/usr/bin/shed-gate"
    with pytest.raises(ValueError, match="a link out"):
        sw.switch("branch")
    # A build changed since the start is refused before the stop.
    host, make = _switcher(monkeypatch)
    sw = make()
    host.sums[f"{BUILDS['branch']}/shed-gate"] = "0" * 64
    with pytest.raises(ValueError, match="changed since the start"):
        sw.switch("branch")
    assert not any("SIGTERM" in c for c in host.commands)


def test_vz_builds_problem(tmp_path):
    root = tmp_path / "scratch"
    (root / "bin").mkdir(parents=True)
    a, b = root / "bin" / "a", root / "bin" / "b"
    a.write_bytes(b"one")
    b.write_bytes(b"two")
    builds = {"branch": str(a), "main": str(b)}
    digests = {lab: M.file_sha256(p) for lab, p in builds.items()}
    assert M.vz_builds_problem(builds, str(root), digests) is None
    assert "same binary" in M.vz_builds_problem(builds, str(root), {"branch": "x", "main": "x"})
    outside = tmp_path / "elsewhere"
    outside.write_bytes(b"three")
    assert "not under the scratch root" in M.vz_builds_problem({"branch": str(outside), "main": str(b)}, str(root), digests)
    link = root / "bin" / "link"
    link.symlink_to(outside)
    assert "not under the scratch root" in M.vz_builds_problem({"branch": str(link), "main": str(b)}, str(root), digests)
    assert "cannot be read" in M.vz_builds_problem(builds, str(root), {"branch": None, "main": "y"})
    assert M.file_sha256(str(tmp_path / "missing")) is None


@pytest.mark.parametrize("script", ["measure_open_sheds.py", "measure_vz_sheds.py"])
def test_measure_scripts_take_the_plan_045_flags(script):
    r = subprocess.run([sys.executable, str(SCRIPTS / script), "--help"], capture_output=True, text=True, timeout=60,
                       cwd=str(SCRIPTS.parent))
    assert r.returncode == 0, r.stderr
    for flag in ("--runs", "--gate-credentials", "--gated-rules"):
        assert flag in r.stdout
    assert ("--branch-dir" in r.stdout) == (script == "measure_open_sheds.py")
    assert ("--branch-binary" in r.stdout) == (script == "measure_vz_sheds.py")


# --- gatecred: the source's answers, the steps -------------------------------------------------


def test_answers_since_counts_only_answers_for_the_shed_in_the_window():
    ev = [
        {"event": "request", "id": "r1", "shed": "a", "reason": "create"},
        {"event": "answer", "id": "r1", "stream": "s"},
        {"event": "request", "id": "r2", "shed": "b", "reason": "start"},
        {"event": "request", "id": "r3", "shed": "a", "reason": "refresh"},
    ]
    start = len(ev)
    assert GC.answers_since(ev, "a", 0) == [ev[1]]
    assert GC.answers_since(ev, "a", start) == []
    ev += [{"event": "answer", "id": "r2", "stream": "s"}, {"event": "answer", "id": "r3", "stream": "s"}]
    # Another shed's answer is not counted; a request made before the
    # window and answered in it is.
    assert GC.answers_since(ev, "a", start) == [ev[-1]]
    assert GC.answers_since(ev, "b", start) == [ev[-2]]


def test_held_names_and_delivery_steps():
    got = {"github": ("held", ""), "anthropic-api-key": ("missing", "not_pushed")}
    assert GC.held_names(got) == ["github"]
    assert GC.held_names({}) == []
    rec = {"steps": {"stage1": {"state": "done"}, "clone": {"state": "failed", "reason": "clone_failed"},
                     "stage2": {"state": "owed"}, "install": {"state": "skipped", "reason": "no_hook"}}}
    assert GC.delivery_steps(rec) == {"stage1": "done", "clone": "failed", "stage2": "owed", "install": "skipped"}
    assert GC.delivery_steps({}) == {}


# --- gatecred: the fake upstream's running identity ---------------------------------------------


def _fake(**over):
    up = GC.Upstream("192.0.2.10", 47443, "/srv/gc/upstream")
    argv = ["/srv/gc/bin/shed-fake-upstream", "serve", "--dir", up.dir, "--listen", up.target,
            f"--token-file={up.token_file}", "-model-key-file", up.model_key_file]
    p = {"pid": 4242, "exe": "/srv/gc/bin/shed-fake-upstream", "argv": argv}
    p.update(over)
    return up, p


def test_go_flags():
    assert GC.go_flags(["--a", "1", "-b=2", "--c=x=y"]) == {"a": "1", "b": "2", "c": "x=y"}
    assert GC.go_flags([]) == {}
    assert GC.go_flags(["--a"]) is None
    assert GC.go_flags(["stray"]) is None
    assert GC.go_flags(["--a", "1", "--"]) is None


def test_fake_identity_problem():
    up, p = _fake()
    assert GC.fake_identity_problem([p], up) is None
    assert "2 processes" in GC.fake_identity_problem([p, dict(p, pid=4243)], up)
    assert "0 processes" in GC.fake_identity_problem([], up)
    assert "not shed-fake-upstream" in GC.fake_identity_problem([dict(p, exe="/usr/bin/python3")], up)
    _, ca = _fake(argv=["/srv/gc/bin/shed-fake-upstream", "ca", "--dir", up.dir])
    assert "serve" in GC.fake_identity_problem([ca], up)
    def swapped(old: str, new: str) -> list[str]:
        return [new if a == old else a for a in p["argv"]]

    for flag, old, new in (("--dir", up.dir, "/srv/other"), ("--listen", up.target, "192.0.2.11:47443"),
                           ("--token-file", f"--token-file={up.token_file}", "--token-file=/tmp/token"),
                           ("--model-key-file", up.model_key_file, "/tmp/model-key")):
        problem = GC.fake_identity_problem([dict(p, argv=swapped(old, new))], up)
        assert problem and flag in problem, (flag, problem)
    # A relative path, a missing flag, a stray argument.
    rel = [a if a != up.model_key_file else "upstream/model-key" for a in p["argv"]]
    assert "absolute" in GC.fake_identity_problem([dict(p, argv=rel)], up)
    assert "without --dir" in GC.fake_identity_problem([dict(p, argv=p["argv"][:2] + p["argv"][4:])], up)
    assert "flags only" in GC.fake_identity_problem([dict(p, argv=p["argv"] + ["extra"])], up)
    # --git-hosts must serve the shorthand's host when given.
    assert GC.fake_identity_problem([dict(p, argv=p["argv"] + ["--git-hosts", "github.example.test,github.com"])],
                                    up) is None
    assert GC.CLONE_HOST in GC.fake_identity_problem(
        [dict(p, argv=p["argv"] + ["--git-hosts", "github.example.test"])], up)


def test_parse_fake_listeners():
    assert GC.parse_fake_listeners('{"listeners": [{"pid": 1, "exe": "/x", "argv": ["x"]}]}\n') == \
        ([{"pid": 1, "exe": "/x", "argv": ["x"]}], None)
    assert GC.parse_fake_listeners('{"error": "ss exited 1"}') == (None, "ss exited 1")
    assert GC.parse_fake_listeners("junk") == (None, "no answer")


@pytest.mark.skipif(sys.platform != "linux" or not os.path.exists("/usr/bin/ss") and not os.path.exists("/bin/ss"),
                    reason="the listeners reader runs on the Firecracker host (Linux, ss)")
def test_fake_listeners_source_reads_this_process(tmp_path):
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    try:
        port = s.getsockname()[1]
        r = subprocess.run([sys.executable, "-c", GC.FAKE_LISTENERS_SOURCE, str(port)], capture_output=True,
                           text=True, timeout=30)
        got, why = GC.parse_fake_listeners(r.stdout)
        assert why is None, (why, r.stderr)
        assert [p["pid"] for p in got] == [os.getpid()]
        assert got[0]["exe"] == os.path.realpath(f"/proc/{os.getpid()}/exe")
        assert got[0]["argv"][0] == sys.argv[0] or got[0]["argv"]
    finally:
        s.close()
    # The command form quotes the source and passes only the port.
    cmd = GC.fake_listeners_command(47443)
    assert cmd.startswith("sudo -n python3 -c ") and cmd.endswith(" 47443")


# --- gatecred: the server's own environment, the implicit user --------------------------------


def test_server_env_text_and_with_env_file():
    tok, sen = "a" * 33, "B1" * 10
    text = GC.server_env_text(tok, sen)
    lines = text.splitlines()
    assert f"GITHUB_TOKEN={tok}" in lines and f"{GC.ENV_SENTINEL_VAR}={sen}" in lines
    assert f"GIT_TRACE2_EVENT={GC.ENV_TRACE}" in lines
    assert f"GIT_TRACE2_ENV_VARS={GC.ENV_SENTINEL_VAR},GITHUB_TOKEN" in lines
    for bad in ("short", "has space in it here", "x" * 15, "quote'" + "x" * 20):
        with pytest.raises(ValueError):
            GC.server_env_text(bad, sen)
    cfg = yaml.safe_dump({"state_dir": "/srv/x", "env_file": "/old.env", "network": {"gate": {"audit": True}}})
    out = yaml.safe_load(GC.with_env_file(cfg, "/srv/gc/root/gatecred-env-1.env"))
    assert out["env_file"] == "/srv/gc/root/gatecred-env-1.env" and out["network"] == {"gate": {"audit": True}}
    with pytest.raises(ValueError):
        GC.with_env_file(cfg, "relative.env")


def test_seeded_hook_matches_the_fake():
    # The fake's seed writes its hook's environment to HOOK_ENV.
    src = (Path(__file__).resolve().parents[2] / "internal" / "gate" / "fakeupstream" / "git.go").read_text()
    assert f'SeedHookEnvFile   = "{os.path.basename(GC.HOOK_ENV)}"' in src
    assert GC.HOOK_ENV.startswith("/home/shed/") and GC.ENV_TRACE.startswith("/home/shed/")


def test_without_users():
    cfg = {"auth": {"mode": "mtls", "ssh": {"max_auth_tries": 3},
                    "users": {"dev": {"admin": True, "github": "devlogin",
                                      "keys": [{"key": "ssh-ed25519 AAAAdev", "label": "laptop"}]},
                              "itest-alice": {"keys": [{"key": "ssh-ed25519 AAAAalice", "label": "a"}]}}},
           "network": {"gate": {"audit": True}}}
    out = yaml.safe_load(GC.without_users(yaml.safe_dump(cfg)))
    assert "users" not in out["auth"]
    assert out["auth"]["ssh"] == {"max_auth_tries": 3, "authorized_keys": ["ssh-ed25519 AAAAdev"],
                                  "github_users": ["devlogin"]}
    assert out["network"] == cfg["network"]
    # No dev, but auth.ssh keeps a key source: it stays the implicit user's.
    kept = yaml.safe_load(GC.without_users(yaml.safe_dump(
        {"auth": {"ssh": {"authorized_keys": ["ssh-ed25519 AAAAown"]}, "users": {"itest-alice": {}}}})))
    assert kept["auth"] == {"ssh": {"authorized_keys": ["ssh-ed25519 AAAAown"]}}
    for bad in ({"auth": {"mode": "mtls"}},
                {"auth": {"users": {"itest-alice": {}}}},
                {"auth": {"users": {"dev": {"admin": True}}}},
                {"auth": {"users": {"dev": {"keys": [{"key": "k"}]}}, "directory": {"url": "https://x.example.test"}}}):
        with pytest.raises(ValueError):
            GC.without_users(yaml.safe_dump(bad))


def test_gate_user_problem():
    gw = "198.51.100.1"
    ours = G.GateProcess(pid=10, user="gc-gate", server="scratch", listen=gw)
    theirs = G.GateProcess(pid=11, user="shed-gate", server="dev", listen="198.51.100.65")
    assert GC.gate_user_problem("gc-gate", 990, [ours, theirs], gw) is None
    assert GC.gate_user_problem("gc-gate", 990, [], gw) is None
    # ps may print a long name as its uid.
    assert GC.gate_user_problem("gc-gate", 990, [G.GateProcess(pid=10, user="990", server="s", listen=gw)], gw) is None
    assert "shared" in GC.gate_user_problem("shed-gate", 997, [ours], gw)
    assert "unset" in GC.gate_user_problem("", 997, [ours], gw)
    assert "does not exist" in GC.gate_user_problem("gc-gate", None, [ours], gw)
    assert "is root" in GC.gate_user_problem("gc-gate", 0, [ours], gw)
    other = G.GateProcess(pid=12, user="gc-gate", server="dev", listen="198.51.100.65")
    assert "another server's gate" in GC.gate_user_problem("gc-gate", 990, [ours, other], gw)
    wrong = G.GateProcess(pid=10, user="shed-gate", server="scratch", listen=gw)
    assert "runs as shed-gate" in GC.gate_user_problem("gc-gate", 990, [wrong], gw)
    with pytest.raises(ValueError):
        GC.network_block(PEM, UP, gate_user="shed-gate")
    assert GC.network_block(PEM, UP, gate_user="gc-gate")["gate"]["user"] == "gc-gate"


def test_log_credentials():
    assert GC.log_credentials({"credential": "github,anthropic-api-key"}) == ["github", "anthropic-api-key"]
    assert GC.log_credentials({"credential": "github-x"}) == ["github-x"]
    assert GC.GITHUB not in GC.log_credentials({"credential": "github-x"})
    assert GC.log_credentials({}) == []
    assert GC.log_credentials({"credential": 3}) == []
    assert GC.log_credentials("not a line") == []


# --- C5 round 3 -------------------------------------------------------------------------------


def test_pinstage_write_replaces_through_the_pinned_directory(tmp_path):
    """The fake's value files (B4): written 0600 through an exclusive temp
    file renamed in the pinned directory; a link at the name is replaced,
    never followed; a directory path with a link is refused."""
    d = tmp_path / "fake"
    d.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("keep\n")
    (d / "token").symlink_to(outside)
    PS.write(str(d), "token", b"v1\n")
    assert (d / "token").read_bytes() == b"v1\n" and not (d / "token").is_symlink()
    assert (d / "token").stat().st_mode & 0o777 == 0o600
    assert outside.read_text() == "keep\n", "the write followed a link"
    PS.write(str(d), "token", b"v2\n")
    assert (d / "token").read_bytes() == b"v2\n"
    linked = tmp_path / "linked"
    linked.symlink_to(d)
    # The link's real path is pinned and the name checked to be that very
    # directory, so a link to the same directory is accepted...
    PS.write(str(linked), "token", b"v3\n")
    assert (d / "token").read_bytes() == b"v3\n"
    # ...but a name that is not plain is refused.
    for bad in ("", ".", "..", "a/b"):
        with pytest.raises(PS.Refused):
            PS.write(str(d), bad, b"x")
    with pytest.raises(PS.Refused, match="not an absolute"):
        PS.open_dir("relative/dir")
    with pytest.raises(PS.Refused, match="component"):
        PS.open_dir(str(linked))
    # The program form, as the [fc] host runs it.
    r = subprocess.run(["bash", "-c", PS.remote_command("write", str(d), "model-key", python=sys.executable)],
                       input=b"m1\n", capture_output=True, timeout=60)
    assert r.returncode == 0 and b"WROTE" in r.stdout, r.stdout + r.stderr
    assert (d / "model-key").read_bytes() == b"m1\n"
    assert not [p for p in os.listdir(d) if p.endswith(".tmp")]


def test_report_is_created_exclusively_in_a_verified_directory(tmp_path):
    """--json (B1): an existing file or link is refused, as is a directory
    others may write to; the new file is created there."""
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    with M.open_report(str(out / "r.json")) as fh:
        fh.write("{}")
    assert (out / "r.json").read_text() == "{}" and (out / "r.json").stat().st_mode & 0o777 == 0o600
    with pytest.raises(PS.Refused, match="exists"):
        M.open_report(str(out / "r.json"))
    (out / "l.json").symlink_to(tmp_path / "elsewhere.json")
    with pytest.raises(PS.Refused):
        M.open_report(str(out / "l.json"))
    assert not (tmp_path / "elsewhere.json").exists()
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    with pytest.raises(PS.Refused, match="others may write"):
        M.open_report(str(shared / "r.json"))
    assert M.open_report(None) is None


def test_criterion9_refuses_a_missing_delivery_phase():
    """B7: a sample without the delivery phase is no result, however good
    the timings; with every sample, the timings judge."""
    row = {"name": "a", "total_ms": 2000, "wall_ms": 3000, "delivery_ms": 50, "agent_ms": 1900}
    ok, _, problems = M.judge_criterion9({"without": [row] * 3, "with": [row] * 3})
    assert ok and problems == []
    no_delivery = dict(row, delivery_ms=None)
    ok, _, problems = M.judge_criterion9({"without": [row] * 3, "with": [row, no_delivery, row]})
    assert not ok and any("with: a: no delivery_ms" in p for p in problems), problems
    ok, _, problems = M.judge_criterion9({"without": [row] * 3, "with": []})
    assert not ok and "with: no creates" in problems
    slow = dict(row, agent_ms=row["agent_ms"] + 5000)
    ok, _, problems = M.judge_criterion9({"without": [row] * 3, "with": [slow] * 3})
    assert not ok and any(p.startswith("criterion 9:") for p in problems)


def test_criterion8_needs_three_alternating_rounds():
    def run(build, n=3):
        return {"build": build, "creates": [{"name": f"{build}-{i}"} for i in range(n)]}

    six = [run(b) for b in ("main", "branch") * 3]
    assert M.rounds_problem(six) is None
    assert "not 3" in M.rounds_problem(six[:4])
    assert "in a row" in M.rounds_problem([run("main"), run("main"), run("branch")] + six)
    assert "not 3" in M.rounds_problem(six[:5] + [run("branch", 0)])


def test_open_create_problems_reads_requests_and_the_ca():
    """B7: an open create that sent a source request (sent, not the 'not
    sent' line) or made a CA, here or in the guest, is a problem; a check
    that did not run is one too."""
    name = "measure-open-1"
    quiet = (f'delivery: request for shed "{name}" for user "dev" not sent: its source, machine m ("x"), is not connected\n'
             f'delivery: request r-1 (files) for shed "other" sent to machine m ("x"), deadline 1s\n')
    assert M.open_create_problems(name, quiet, False, False) == []
    sent = quiet + f'delivery: request r-2 (files) for shed "{name}" for user "dev" sent to machine m ("x"), deadline 1s\n'
    assert any("sent 1 source request" in p for p in M.open_create_problems(name, sent, False, False))
    gate = quiet + f"shed {name}: the start request for its gate credentials was answered, but ...\n"
    assert any("source request" in p for p in M.open_create_problems(name, gate, False, False))
    assert any("made a gate CA" in p for p in M.open_create_problems(name, quiet, True, False))
    assert any("holds the gate CA" in p for p in M.open_create_problems(name, quiet, False, True))
    assert len(M.open_create_problems(name, quiet, None, None)) == 2


def test_identity_uses_the_system_ssh_and_checks_what_the_server_saw(tmp_path, monkeypatch):
    """C1: the system ssh by absolute path (never the first on PATH); the
    certificate of a first contact must name the identity's key and user."""
    fake = tmp_path / "bin" / "ssh"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ.get('PATH', '')}")
    if os.path.exists(ident.SYSTEM_SSH):
        assert ident._real_ssh() == "/usr/bin/ssh"
    monkeypatch.setattr(ident, "SYSTEM_SSH", str(tmp_path / "missing" / "ssh"))
    with pytest.raises(RuntimeError, match="is missing"):
        ident._real_ssh()
    blob = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + b"k" * 36).decode()
    import hashlib

    fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")
    assert ident.key_fingerprint(f"ssh-ed25519 {blob} itest-alice") == fp and len(fp) == 50
    with pytest.raises(ValueError):
        ident.key_fingerprint("ssh-ed25519")
    subject = f"subject=UID=itest-alice,CN={fp},OU=cli,O=shed-cli"
    assert ident.parse_rfc2253(subject)["UID"] == "itest-alice"
    assert ident.parse_rfc2253("CN=a\\,b,UID=u") == {"CN": "a,b", "UID": "u"}
    assert ident.cert_identity_problem(subject, fp, "itest-alice") is None
    assert "not this identity's" in ident.cert_identity_problem(subject.replace(fp, "SHA256:" + "x" * 43), fp,
                                                                 "itest-alice")
    assert "not 'itest-alice'" in ident.cert_identity_problem(subject.replace("itest-alice", "dev"), fp, "itest-alice")


@pytest.mark.skipif(subprocess.run(["which", "openssl"], capture_output=True).returncode != 0,
                    reason="openssl is not installed")
def test_identity_verify_cert_reads_a_real_certificate(tmp_path):
    """verify_cert on a certificate shaped as the server issues them
    (servertls.clientSubject: CN the key's fingerprint, userId the user)."""
    key = tmp_path / "keys" / "itest-alice" / "id_ed25519"
    key.parent.mkdir(parents=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, timeout=30)
    fp = ident.key_fingerprint(key.with_name("id_ed25519.pub").read_text())
    want = subprocess.run(["ssh-keygen", "-lf", str(key) + ".pub"], capture_output=True, text=True).stdout.split()[1]
    assert fp == want, "the fingerprint is OpenSSH's"

    def cert(user: str, cn: str) -> Path:
        out = tmp_path / f"{user}.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", str(tmp_path / "k.pem"), "-out", str(out), "-days", "1",
                        "-subj", "/CN=" + cn.replace("+", "\\+").replace("/", "\\/") + f"/UID={user}/OU=cli"],
                       check=True, capture_output=True, timeout=30)
        return out

    who = ident.Identity(user="itest-alice", key=key, home=tmp_path / "home", entry="box-dev", host="localhost",
                         ssh_port=12222, shim=tmp_path / "home" / "bin" / "ssh")
    who.verify_cert(cert("itest-alice", fp))
    with pytest.raises(AssertionError, match="did not see this identity"):
        who.verify_cert(cert("dev", fp))
    with pytest.raises(AssertionError, match="not this identity's"):
        who.verify_cert(cert("itest-alice", "SHA256:" + "A" * 43))


def test_server_mounts_and_the_guest_mount_table():
    """P6 extended: the config's mounts, the guest's mount points, the
    stored selection, and the mount a gated shed names."""
    cfg = yaml.safe_dump({"mounts": {"gh": {"source": "~/.config/gh", "target": "~/.config/gh"},
                                     "data": {"source": "/srv/data", "target": "/home/shed/data", "readonly": True},
                                     "bad": "x"}})
    m = GC.server_mounts(cfg)
    assert m == {"gh": ("~/.config/gh", "/home/shed/.config/gh"), "data": ("/srv/data", "/home/shed/data")}
    assert GC.server_mounts("listen: x\n") == {}
    info = ("22 1 0:20 / / rw - ext4 /dev/vda rw\n"
            "40 22 0:30 / /home/shed/data ro - virtiofs data ro\n"
            "41 22 0:31 / /home/shed/my\\040dir rw - virtiofs d rw\n")
    assert GC.mount_points(info) == {"/", "/home/shed/data", "/home/shed/my dir"}
    assert GC.mounts_problem({"mode": "selected", "names": []}) is None
    assert GC.mounts_problem({"mode": "selected"}) is None
    assert "not" in GC.mounts_problem({"mode": "all"})
    assert "no stored mount selection" in GC.mounts_problem(None)
    assert GC.mounts_problem({"mode": "selected", "names": ["data"]}, ["data"]) is None
    assert "not" in GC.mounts_problem({"mode": "selected", "names": ["gh", "data"]}, ["data"])
    # gh's target holds a delivery path: data is named first.
    assert GC.pick_mount(m) == "data"
    assert GC.pick_mount({"gh": m["gh"]}) == "gh"
    assert GC.pick_mount({}) is None
    # Only a mount whose source exists on the host, when that is known.
    assert GC.pick_mount(m, {"gh": True, "data": False}) == "gh"
    assert GC.pick_mount(m, {"gh": True, "data": True}) == "data"
    assert GC.pick_mount(m, {"gh": False, "data": None}) is None
    assert GC.pick_mount(m, {}) is None
    assert GC.unknown_mount_sources({"gh": True, "data": None, "x": None}) == ["data", "x"]
    assert GC.unknown_mount_sources({"gh": True, "data": False}) == []


def test_vz_switcher_raises_when_the_server_never_answers():
    """Branch review (neon #10): a switch whose server never answers
    `shed list` within the timeout raises, instead of measuring against a
    server that is not up."""
    sw = object.__new__(M.VzSwitcher)
    sw.server_name = "scratch"
    clock = [0.0]

    def sleep(s: float) -> None:
        clock[0] += s

    with pytest.raises(RuntimeError, match="did not answer"):
        sw.wait_ready("new", timeout=5, sleep=sleep, now=lambda: clock[0], probe=lambda: False)
    answers = iter([False, False, True])
    sw.wait_ready("new", timeout=5, sleep=sleep, now=lambda: clock[0], probe=lambda: next(answers))


# --- plan 048 §5.3: the account service as the source (the hosted cases) ------------------------------

from fixtures import directory as DFX  # noqa: E402


class FakeSsh:
    """The run's ssh to the server's host, faked: every command recorded
    with its standard input, then run here with bash (so the commands the
    control builds are exercised as they would be on the host)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Optional[str]]] = []

    def __call__(self, command: str, *, input: Optional[str] = None, timeout: float = 60):
        self.calls.append((command, input))
        return subprocess.run(["bash", "-c", command], input=input, capture_output=True, text=True, timeout=timeout)

    def commands(self) -> str:
        return "\n".join(c for c, _ in self.calls)


def _service_dir(tmp_path: Path) -> tuple[Path, Path]:
    """A control directory (0700) and a log beside it, as fixtures.pubrules
    makes them."""
    root = tmp_path / "svc"
    control = root / "control"
    control.mkdir(parents=True)
    control.chmod(0o700)
    log = root / "service.err"
    log.write_text("")
    return control, log


def test_hosted_answer_is_an_entry_the_service_takes():
    v = GC.new_values()
    entry = GC.hosted_answer(v)
    assert DFX.delivery_problems(entry) == [] and DFX.may_be_accepted(entry)
    gate = {c["name"]: c for c in entry["gate"]}
    assert set(gate) == set(GC.CREDENTIALS)
    assert gate[GC.GITHUB]["value"] == v[GC.GITHUB] and gate[GC.MODEL]["value"] == v[GC.MODEL]
    # Every rule's host is one the gatecred rule set allows and the fake serves.
    hosts = {r["host"] for c in entry["gate"] for r in c["rules"]}
    assert hosts <= set(GC.TEST_HOSTS) and GC.MODEL_HOST in hosts and GC.API_HOST in hosts
    basic = [r for r in gate[GC.GITHUB]["rules"] if r["scheme"] == "basic"]
    assert {r["host"] for r in basic} == {GC.GIT_HOST, "gist.github.example.test"}
    assert all(r["username"] == GC.LOGIN for r in basic)
    assert gate[GC.MODEL]["rules"] == [{"host": GC.MODEL_HOST, "header": "x-api-key", "scheme": "raw"}]
    items = {i["name"]: i for i in entry["items"]}
    assert set(items) == {"github", "git-config", "api-keys.anthropic_api_key"}
    hosts_yml = base64.b64decode(items["github"]["content"]).decode()
    assert items["github"]["path"] == ".config/gh/hosts.yml" and v[GC.GITHUB] in hosts_yml
    assert hosts_yml.startswith(f"{GC.GIT_HOST}:\n") and f"user: {GC.LOGIN}" in hosts_yml
    assert GC.GIT_HOST in base64.b64decode(items["git-config"]["content"]).decode()
    assert items["api-keys.anthropic_api_key"]["variable"] == GC.MODEL_VAR
    assert items["api-keys.anthropic_api_key"]["value"] == v[GC.MODEL]
    assert all(i["fingerprint"].startswith("ref-") and len(i["fingerprint"]) == 28 for i in entry["items"])
    # A name left out leaves its items and its gate credential out; none is gate: [].
    only = GC.hosted_answer(v, (GC.MODEL,))
    assert [c["name"] for c in only["gate"]] == [GC.MODEL] and len(only["items"]) == 1
    assert v[GC.GITHUB] not in json.dumps(only)
    none = GC.hosted_answer(v, ())
    assert none == {"items": [], "problems": [], "gate": []} and DFX.delivery_problems(none) == []
    changed = GC.hosted_answer(v, rules={GC.CHANGED_CREDENTIAL: GC.changed_github_rules()})
    assert DFX.delivery_problems(changed) == []
    gh = next(c for c in changed["gate"] if c["name"] == GC.CHANGED_CREDENTIAL)
    new = [r for r in gh["rules"] if r["host"] == GC.CHANGED_HOST]
    assert new == [{"host": GC.CHANGED_HOST, "header": "Authorization", "scheme": "basic", "username": GC.LOGIN}]
    assert GC.CHANGED_HOST in GC.TEST_HOSTS and GC.CHANGED_HOST not in hosts
    assert gh["rules"][:-1] == gate[GC.GITHUB]["rules"]
    with pytest.raises(ValueError):
        GC.hosted_answer(v, ("nope",))


def test_parse_duration_and_the_refresh_interval():
    assert GC.parse_duration("1m") == 60 and GC.parse_duration("1m30s") == 90 and GC.parse_duration("2h") == 7200
    # Every spelling of one minute the server takes (sol #9: `ms` read as
    # `m` and a stray `s` refused the first two).
    for one_minute in ("60000ms", "1m0ms", "1m0s", "60s", "60000000us", "60000000\u00b5s", "60000000000ns"):
        assert GC.parse_duration(one_minute) == pytest.approx(60), one_minute
        assert GC.refresh_interval(f"delivery: {{refresh_interval: {one_minute}}}\n") == pytest.approx(60)
    assert GC.parse_duration("90s") == 90 and GC.parse_duration("2m") == 120 and GC.parse_duration("1h") == 3600
    assert GC.parse_duration("0") == 0
    # The optional sign Go takes (CodeRabbit 17): a negative one parses,
    # and the range checks refuse it.
    assert GC.parse_duration("+1m") == 60 and GC.parse_duration("-1m") == -60 and GC.parse_duration("+0") == 0
    assert GC.refresh_interval("delivery: {refresh_interval: +1m}\n") == 60
    for bad in ("", "m", "1x", "1 m", "60", "+", "-", "+-1m", "--1m", "+ 1m"):
        assert GC.parse_duration(bad) is None, bad
    assert GC.refresh_interval("state_dir: /x\n") == GC.REFRESH_DEFAULT_S
    assert GC.refresh_interval("delivery: {refresh_interval: 0s}\n") == GC.REFRESH_DEFAULT_S
    assert GC.refresh_interval("delivery: {refresh_interval: 1m}\n") == 60
    assert GC.refresh_interval("delivery: {timeout: 30s}\n") == GC.REFRESH_DEFAULT_S
    for bad in ("30s", "61m", "soon", "-1m", "-10m"):
        with pytest.raises(ValueError):
            GC.refresh_interval(f"delivery: {{refresh_interval: {bad}}}\n")


def test_server_config_refresh(tmp_path, capsys):
    ca = tmp_path / "ca.pem"
    ca.write_text(PEM)
    assert GC.main(["server-config", "--ca", str(ca), "--upstream", "192.0.2.10:47443", "--refresh", "1m"]) == 0
    out = capsys.readouterr().out
    doc = yaml.safe_load(out)
    assert doc["delivery"] == {"refresh_interval": "1m"} and GC.refresh_interval(out) == 60
    assert GC.config_problems(out, PEM, GC.Upstream("192.0.2.10", 47443, "/x")) == []
    assert GC.main(["server-config", "--ca", str(ca), "--upstream", "192.0.2.10:47443"]) == 0
    assert "delivery" not in yaml.safe_load(capsys.readouterr().out)
    for bad in ("30s", "2h", "x", "-1m"):
        assert GC.main(["server-config", "--ca", str(ca), "--upstream", "192.0.2.10:47443", f"--refresh={bad}"]) == 1
    assert GC.main(["server-config", "--ca", str(ca), "--upstream", "192.0.2.10:47443", "--refresh", "+1m"]) == 0
    assert GC.refresh_interval(capsys.readouterr().out) == 60


def test_hosted_config_problems():
    good = yaml.safe_dump({"auth": {"directory": {"url": "http://127.0.0.1:47000"}},
                           "delivery": {"refresh_interval": "1m"}})
    assert GC.hosted_config_problems(good) == []
    assert any("auth.directory" in p for p in GC.hosted_config_problems("auth: {users: {}}\n"))
    assert any("auth.directory" in p for p in GC.hosted_config_problems("state_dir: /x\n"))
    assert any("refresh_interval" in p for p in GC.hosted_config_problems(
        yaml.safe_dump({"auth": {"directory": {"url": "http://127.0.0.1:1"}}, "delivery": {"refresh_interval": "5s"}})))


def test_mapped_env_command(capsys, monkeypatch):
    for k in list(os.environ):
        if k.startswith("SHED_GATECRED_"):
            monkeypatch.delenv(k)
    assert GC.main(["mapped-env", "--backend", "fc"]) == 1
    for k, v in _fc_env().items():
        monkeypatch.setenv(k, v)
    capsys.readouterr()
    assert GC.main(["mapped-env", "--backend", "fc"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "export SHED_GATED_SERVER=third-dev" in lines and f"export SHED_GATED_RULES={GC.RULE_SET}" in lines
    assert all(ln.startswith("export SHED_GATED_") or ln.startswith("export SHED_NETPOL_") for ln in lines)


def test_requested_controls_and_hosted_problems():
    assert GC.requested_controls({}) == frozenset()
    assert GC.requested_controls({"SHED_GATECRED_NEGATIVE_CONTROL": " hosted-substitution ,substitution"}) == {
        "hosted-substitution", "substitution"}
    t = GC.target_from_env("fc", _fc_env(SHED_GATECRED_NEGATIVE_CONTROL="hosted-substitution"))
    assert t.controls == {"hosted-substitution"}
    assert GC.hosted_problems("fc", _fc_env(SHED_ITEST_SOURCE="directory", SHED_ITEST_DIRECTORY_CONTROL="/c",
                                            SHED_ITEST_DIRECTORY_LOG="/l")) == []
    got = GC.hosted_problems("fc", _fc_env())
    assert len(got) == 1 and all(v in got[0] for v in ("SHED_ITEST_SOURCE=directory", "SHED_ITEST_DIRECTORY_CONTROL",
                                                        "SHED_ITEST_DIRECTORY_LOG"))
    got = GC.hosted_problems("vz", {"SHED_ITEST_SOURCE": "directory", "SHED_ITEST_DIRECTORY_LOG": "/l"})
    assert len(got) == 2 and "SHED_GATECRED_VZ_SERVER" in got[0] and got[1].endswith("SHED_ITEST_DIRECTORY_CONTROL")


def test_directory_source_only_names_what_is_missing():
    why = ident.skip_reason_unless_directory_source("x", {})
    assert why.startswith("needs the directory source (x): set SHED_ITEST_SOURCE=directory, "
                          "SHED_ITEST_DIRECTORY_CONTROL, SHED_ITEST_DIRECTORY_LOG")
    why = ident.skip_reason_unless_directory_source("x", {"SHED_ITEST_SOURCE": "directory",
                                                          "SHED_ITEST_DIRECTORY_LOG": "/l"})
    assert why.endswith("set SHED_ITEST_DIRECTORY_CONTROL (tests/integration/README.md)")
    assert ident.skip_reason_unless_directory_source("x", {"SHED_ITEST_SOURCE": "config",
                                                           "SHED_ITEST_DIRECTORY_CONTROL": "/c",
                                                           "SHED_ITEST_DIRECTORY_LOG": "/l"}).endswith(
        "set SHED_ITEST_SOURCE=directory (tests/integration/README.md)")
    assert ident.skip_reason_unless_directory_source("x", {"SHED_ITEST_SOURCE": "directory",
                                                           "SHED_ITEST_DIRECTORY_CONTROL": "/c",
                                                           "SHED_ITEST_DIRECTORY_LOG": "/l"}) is None


class _Marker:
    def __init__(self, name: str, *args) -> None:
        self.name, self.args = name, args


class _Item:
    def __init__(self, *markers: _Marker) -> None:
        self.markers = {m.name: m for m in markers}

    def get_closest_marker(self, name: str):
        return self.markers.get(name)


def test_the_marker_skips_before_any_fixture_naming_the_variables(monkeypatch):
    import conftest

    pyproject = (Path(__file__).parent / "pyproject.toml").read_text()
    assert '"directory_source_only(reason):' in pyproject and "--strict-markers" in pyproject
    for k in ("SHED_ITEST_SOURCE", "SHED_ITEST_DIRECTORY_CONTROL", "SHED_ITEST_DIRECTORY_LOG"):
        monkeypatch.delenv(k, raising=False)
    item = _Item(_Marker("directory_source_only", "the service"))
    with pytest.raises(pytest.skip.Exception) as e:
        conftest.pytest_runtest_setup(item)
    assert "needs the directory source (the service)" in str(e.value) and "SHED_ITEST_DIRECTORY_LOG" in str(e.value)
    monkeypatch.setenv("SHED_ITEST_SOURCE", "directory")
    monkeypatch.setenv("SHED_ITEST_DIRECTORY_CONTROL", "/c")
    monkeypatch.setenv("SHED_ITEST_DIRECTORY_LOG", "/l")
    conftest.pytest_runtest_setup(item)  # runs: no skip
    conftest.pytest_runtest_setup(_Item())  # unmarked: no skip either way


def test_private_dir_problem():
    assert GC.private_dir_problem("drwx------ 2 u u 4096 Dec 12 10:00 /c", "/c") is None
    assert GC.private_dir_problem("drwx------. 2 u u 4096 Dec 12 10:00 /c", "/c") is None
    assert GC.private_dir_problem("drwx------@ 2 u staff 64 Dec 12 10:00 /c", "/c") is None
    for line, why in (("drwxr-x--- 2 u u 4096 x /c", "0700"), ("drwx---r-x 2 u u 1 x /c", "0700"),
                      ("drwx------+ 2 u u 1 x /c", "access list"), ("lrwxrwxrwx 1 u u 9 x /c -> /s", "link"),
                      ("-rw------- 1 u u 9 x /c", "not a directory"), ("", "could not be listed")):
        assert why in GC.private_dir_problem(line, "/c"), line


def test_hosted_control_placement(tmp_path):
    control, log = _service_dir(tmp_path)
    swept = [str(tmp_path / "state"), str(tmp_path / "firecracker")]
    ctl = GC.HostedControl(FakeSsh(), str(control), str(log))
    assert ctl.placement_problem(swept) is None
    control.chmod(0o750)
    assert "0700" in ctl.placement_problem(swept)
    control.chmod(0o700)
    assert "overlaps" in ctl.placement_problem(swept + [str(tmp_path / "svc")])
    assert "overlaps" in ctl.placement_problem([str(control / "deeper")])
    # A link to the control directory, and a path through a linked parent
    # that resolves into a swept directory.
    link = tmp_path / "link"
    link.symlink_to(control)
    assert "symbolic link" in GC.HostedControl(FakeSsh(), str(link), str(log)).placement_problem(swept)
    state = tmp_path / "state"
    (state / "inner" / "control").mkdir(parents=True)
    (state / "inner" / "control").chmod(0o700)
    (tmp_path / "parent").symlink_to(state / "inner")
    via = GC.HostedControl(FakeSsh(), str(tmp_path / "parent" / "control"), str(log))
    assert "overlaps the swept directory" in via.placement_problem(swept)
    assert "is not a readable file" in GC.HostedControl(FakeSsh(), str(control), str(tmp_path / "nolog")
                                                         ).placement_problem(swept)
    assert "cannot be read" in GC.HostedControl(FakeSsh(), str(tmp_path / "missing"), str(log)).placement_problem(swept)
    for bad in ("relative/control", "/c\n/d"):
        with pytest.raises(ValueError):
            GC.HostedControl(FakeSsh(), bad, str(log))


def test_hosted_control_writes_whole_and_keeps_every_other_entry(tmp_path):
    control, log = _service_dir(tmp_path)
    ssh = FakeSsh()
    ctl = GC.HostedControl(ssh, str(control), str(log))
    v = GC.new_values()
    assert ctl.deliveries() == {}
    ctl.put("bob", DFX.NO_SOURCE)
    ctl.put(ident.ALICE, GC.hosted_answer(v))
    path = control / "deliveries.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    doc = json.loads(path.read_text())
    assert doc["bob"] == DFX.NO_SOURCE and doc[ident.ALICE]["gate"][0]["value"] == v[GC.GITHUB]
    assert ctl.deliveries() == doc
    # Every write went through a temporary file renamed over the file:
    # none is left, and no value was ever in a command (only on stdin).
    assert sorted(p.name for p in control.iterdir()) == ["deliveries.json"]
    for name in GC.CREDENTIALS:
        assert v[name] not in ssh.commands()
    assert any(v[GC.GITHUB] in (i or "") for _, i in ssh.calls)
    writes = [c for c, _ in ssh.calls if "WROTE" in c]
    assert writes and all("set -C" in c and "mv -f" in c and ".deliveries.json." in c for c in writes)
    ctl.drop(ident.ALICE)
    assert json.loads(path.read_text()) == {"bob": DFX.NO_SOURCE}
    ctl.drop(ident.ALICE)  # nothing to drop: nothing written
    ctl.drop("bob")
    assert not path.exists()
    ctl.outage(True)
    assert (control / "outage").read_bytes() == b"" and stat.S_IMODE((control / "outage").stat().st_mode) == 0o600
    ctl.outage(False)
    assert not (control / "outage").exists()
    ctl.deny(["srv_" + "0" * 32])
    assert (control / "no-deliveries").read_text() == "srv_" + "0" * 32 + "\n"
    ctl.deny([])
    assert not (control / "no-deliveries").exists()
    # An entry the reference service would refuse is never written.
    with pytest.raises(ValueError):
        ctl.put(ident.ALICE, {"mode": "nope"})
    assert not path.exists()


def test_hosted_control_write_is_atomic(tmp_path):
    """A reader of deliveries.json while it is written again and again
    never reads half of it: each write is a new file renamed over it."""
    import threading

    control, log = _service_dir(tmp_path)
    ctl = GC.HostedControl(FakeSsh(), str(control), str(log))
    v = GC.new_values()
    ctl.put(ident.ALICE, GC.hosted_answer(v))
    big = DFX.delivery_answer([{"name": f"k{i}", "pad": "x" * 4096} for i in range(256)])
    path = control / "deliveries.json"
    torn: list[int] = []
    stop = threading.Event()

    def read() -> None:
        while not stop.is_set():
            try:
                data = path.read_bytes()
            except FileNotFoundError:
                torn.append(-1)
                continue
            try:
                json.loads(data)
            except ValueError:
                torn.append(len(data))

    t = threading.Thread(target=read)
    t.start()
    try:
        for n in range(20):
            ctl.put("bob", big if n % 2 else DFX.NO_SOURCE)
    finally:
        stop.set()
        t.join()
    assert torn == [], f"the reader saw {len(torn)} partial or missing files"


def test_hosted_control_matches_requests_by_shed_id_only(tmp_path):
    control, log = _service_dir(tmp_path)
    log.write_text("\n".join([
        "2026/12/12 10:00:00 delivery call",
        "2026/12/12 10:00:00 delivery request reason=create shed=abc123",
        "2026/12/12 10:00:01 delivery request reason=create shed=abc1234",
        "2026/12/12 10:00:02 delivery request reason=refresh shed=abc123",
        "2026/12/12 10:00:03 delivery request reason=start shed=xabc123",
        "2026/12/12 10:00:04 deliveries refused: shed=abc123",
        "2026/12/12 10:00:05 delivery request reason=refresh shed=abc123 extra",
    ]) + "\n")
    ctl = GC.HostedControl(FakeSsh(), str(control), str(log))
    assert ctl.requests("abc123") == ["create", "refresh"]
    assert ctl.requests("abc1234") == ["create"]
    assert ctl.requests("abc12") == []
    assert DFX.request_reasons(log.read_text(), "xabc123") == ["start"]
    for bad in ("ABC", "a.b", "", "a b"):
        with pytest.raises(ValueError):
            ctl.requests(bad)
    with pytest.raises(AssertionError, match="cannot|reading"):
        GC.HostedControl(FakeSsh(), str(control), str(tmp_path / "gone.err")).requests("abc123")


def test_the_hosted_control_is_invalid_not_skipped_without_its_variables(monkeypatch, tmp_path):
    """A16: requested with nothing set up (no backend, no directory
    source), the hosted negative control fails NEGATIVE CONTROL: INVALID,
    writes its verdict, and never skips; not requested, it skips."""
    import test_gate_credentials as TGC

    verdict = tmp_path / "verdict.json"
    monkeypatch.setenv("SHED_GATECRED_CONTROL_VERDICT", str(verdict))
    a = TGC.Attempt("fc", error="; ".join(GC.hosted_problems("fc", {})), configured=False)
    monkeypatch.setattr(TGC, "HOSTED_CONTROL_REQUESTED", True)
    with pytest.raises(pytest.fail.Exception) as e:
        TGC.test_zzz_negative_control_hosted_substitution(a)
    first = str(e.value).splitlines()[0]
    assert first == GC.INVALID
    rec = json.loads(verdict.read_text())
    assert rec["control"] == "hosted-substitution" and rec["leak_shown"] is False
    assert "SHED_ITEST_DIRECTORY_CONTROL" in rec["problems"][0] and "not set up here" in rec["problems"][0]
    monkeypatch.setattr(TGC, "HOSTED_CONTROL_REQUESTED", False)
    with pytest.raises(pytest.skip.Exception):
        TGC.test_zzz_negative_control_hosted_substitution(a)
    # The module runs when only the hosted control is asked for.
    assert GC.requested_controls({"SHED_GATECRED_NEGATIVE_CONTROL": "hosted-substitution"})
    assert GC.control_verdict(0, 2, control="hosted-substitution") == (
        GC.LEAK_SHOWN, {"control": "hosted-substitution", "leak_shown": True, "baseline_hits": 0,
                        "control_hits": 2, "problems": []})



# --- sol's review of H8 part A ---------------------------------------------------------------


def test_host_counts_take_the_needles_on_stdin_only(tmp_path):
    """sol #1: the sweeps' counts on the server's host carry no needle in
    the command (ssh, sudo, bash or grep arguments) and write no file."""
    v = GC.new_values()
    needles = [v[GC.GITHUB], v[GC.MODEL], "ab\"c'd$e"]
    a, b, gone = tmp_path / "a.log", tmp_path / "b.log", tmp_path / "gone.log"
    a.write_text(f"x\n{v[GC.GITHUB]} here\nno\n{v[GC.MODEL]}\n")
    b.write_text("nothing\n")
    files = [str(a), str(b), str(gone)]
    cmd = GC.count_command(files, sudo=False)
    assert not any(n in cmd for n in needles) and "mktemp" not in cmd
    assert GC.count_command(files).startswith("sudo -n bash -c ")
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    env = {**os.environ, "TMPDIR": str(tmpdir)}
    r = subprocess.run(["bash", "-c", cmd], input=GC.count_input(needles), capture_output=True, text=True,
                       timeout=30, env=env)
    assert r.returncode == 0, r.stderr
    assert GC.parse_counts(r.stdout, files) == {str(a): 2, str(b): 0, str(gone): None}
    assert list(tmpdir.iterdir()) == []  # no file held the needles
    assert GC.parse_counts("COUNT 1 x\n", ["x"]) is None
    r = subprocess.run(["bash", "-c", cmd], input="", capture_output=True, text=True, timeout=30)
    assert r.returncode == 6 and GC.parse_counts(r.stdout, files) is None
    for bad in ([], [""], ["a\nb"]):
        with pytest.raises(ValueError):
            GC.count_input(bad)


def test_the_state_dir_sweep_sends_its_needles_on_stdin(monkeypatch):
    """sol #1: scan_state_dirs over ssh: the needles are the command's
    standard input, never in the command."""
    from fixtures import delivery as dl

    v = GC.new_values()
    seen = {}

    def fake_ssh(host, command, timeout=120, input=None):
        seen.update(host=host, command=command, input=input)
        return subprocess.CompletedProcess([], 0, f"/s/x\n{dl.SCAN_DONE}\n", "")

    monkeypatch.setattr(dl, "_ssh", fake_ssh)
    got = dl.scan_state_dirs(dl.ServerFiles("/s/audit", ("/s",), "fc-host.example.test"), list(v.values()))
    assert got == ["/s/x"]
    assert not any(x in seen["command"] for x in v.values())
    assert seen["input"] == dl.scan_input(list(v.values()))


def _service_config(url: str = "http://127.0.0.1:47011") -> str:
    return yaml.safe_dump({"auth": {"directory": {"url": url}}, "delivery": {"refresh_interval": "1m"}})


def _listener(pid: int = 4242, control: str = "/srv/svc/control", listen: str = "127.0.0.1:47011",
              exe: str = "/opt/x/shed-directory-ref") -> dict:
    return {"pid": pid, "exe": exe, "argv": [exe, "--control", control, "--listen", listen]}


def test_the_named_service_must_be_the_servers():
    """sol #2: the control directory and log named are the service at the
    server's auth.directory.url (by its process, control directory and pid
    file), or nothing is written."""
    ok = (_service_config(), "/srv/svc/control", "/srv/svc/service.err", [_listener()], 4242)
    assert GC.hosted_service_problem(*ok) is None
    cases = [
        ((_service_config("http://127.0.0.1:47012"),) + ok[1:], "not '127.0.0.1:47012'"),  # another port
        (("auth: {users: {}}\n",) + ok[1:], "auth.directory.url"),
        ((_service_config("https://accounts.example.test"),) + ok[1:], "auth.directory.url"),
        ((ok[0], "/srv/other/control", "/srv/other/service.err", [_listener()], 4242), "serves the control"),
        ((ok[0], "/srv/svc/ctl", "/srv/svc/service.err", [_listener()], 4242), "<dir>/control"),
        ((ok[0], ok[1], "/srv/other/service.err", [_listener()], 4242), "standard error"),
        ((ok[0], ok[1], ok[2], [_listener(listen="127.0.0.1:47099")], 4242), "listens on"),
        ((ok[0], ok[1], ok[2], [_listener(exe="/usr/bin/python3")], 4242), "not shed-directory-ref"),
        ((ok[0], ok[1], ok[2], [_listener(), _listener(pid=7)], 4242), "2 processes"),
        ((ok[0], ok[1], ok[2], [], 4242), "0 processes"),
        ((ok[0], ok[1], ok[2], None, 4242), "could not be read"),
        ((ok[0], ok[1], ok[2], [_listener()], 999), "pid file"),
        ((ok[0], ok[1], ok[2], [_listener()], None), "pid file"),
    ]
    for args, want in cases:
        got = GC.hosted_service_problem(*args)
        assert got is not None and want in got, (args, got)
    # Refused from the config alone, before the host is asked anything.
    assert "auth.directory.url" in GC.verify_hosted_service("auth: {users: {}}\n", ok[1], ok[2], "fc-host.example.test")


def test_a_write_cut_short_leaves_no_temporary_file(tmp_path):
    """sol #3: a failed rename (an `mv` that fails) removes the temporary
    file that held the values, and prints no WROTE."""
    from fixtures import pubrules as PR

    control, log = _service_dir(tmp_path)
    shim = tmp_path / "bin"
    shim.mkdir()
    (shim / "mv").write_text("#!/bin/sh\necho 'mv: cannot move' >&2\nexit 1\n")
    (shim / "mv").chmod(0o755)
    env = {**os.environ, "PATH": f"{shim}:{os.environ['PATH']}"}
    v = GC.new_values()
    r = subprocess.run(["bash", "-c", PR.write_command(str(control / "deliveries.json"))],
                       input=json.dumps(GC.hosted_answer(v)), capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode != 0 and "WROTE" not in r.stdout
    assert sorted(p.name for p in control.iterdir()) == []


def test_a_write_leaves_a_file_it_did_not_make(tmp_path, monkeypatch):
    """CodeRabbit 18: a temporary file already there (not this write's)
    fails the write, and is left as it was: the cleanup is armed only once
    the write made its own."""
    from fixtures import pubrules as PR

    control, log = _service_dir(tmp_path)
    monkeypatch.setattr(PR.secrets, "token_hex", lambda n: "0123456789ab")
    theirs = control / ".deliveries.json.0123456789ab.tmp"
    theirs.write_text("not this write's")
    r = subprocess.run(["bash", "-c", PR.write_command(str(control / "deliveries.json"))],
                       input="{}", capture_output=True, text=True, timeout=30)
    assert r.returncode != 0 and "WROTE" not in r.stdout
    assert theirs.read_text() == "not this write's"
    assert sorted(p.name for p in control.iterdir()) == [theirs.name]


def test_the_teardown_removes_leftover_temporary_files(tmp_path):
    """sol #3: a temporary file a write left (as a killed write would)
    is removed by the teardown's sweep of the control directory; the
    files themselves and anything else are kept."""
    control, log = _service_dir(tmp_path)
    ctl = GC.HostedControl(FakeSsh(), str(control), str(log))
    ctl.put(ident.ALICE, DFX.NO_SOURCE)
    left = [control / ".deliveries.json.0123456789ab.tmp", control / ".outage.0a0b0c0d0e0f.tmp"]
    for f in left:
        f.write_text("held a value")
    (control / "users.json").write_text("{}")
    assert sorted(ctl.remove_leftovers()) == sorted(f.name for f in left)
    assert sorted(p.name for p in control.iterdir()) == ["deliveries.json", "users.json"]
    assert ctl.remove_leftovers() == []


def test_the_changed_binding_request_and_what_the_fake_received():
    """sol #4: the request on the new rule goes to the changed host with
    the rule's user and github's placeholder (never a value), and only
    what the fake received after the mark counts."""
    argv = GC.changed_argv("t1")
    script = argv[2]
    assert f'-u "{GC.LOGIN}:$tok"' in script and f"https://{GC.CHANGED_HOST}/" in script
    assert "STEP changed" in script and "FLOW-DONE" in script and "__" not in script
    with pytest.raises(ValueError):
        GC.changed_argv("Bad Tag")
    entries = [{"host": GC.CHANGED_HOST, "kind": "basic", "outcome": "ok", "value": "old"},
               {"host": GC.GIT_HOST, "kind": "basic", "outcome": "ok", "value": "new"},
               {"host": "GitHub.com", "kind": "basic", "outcome": "placeholder", "value": "ph"}]
    assert GC.received_since(entries, 1, GC.CHANGED_HOST) == [("basic", "placeholder", "ph")]
    assert GC.received_since(entries, 0, GC.CHANGED_HOST)[0] == ("basic", "ok", "old")


class _FakeHosted:
    """Enough of HostedSut for the hosted cases' helpers: a states script
    (one per show) and the fake's requests per flow."""

    def __init__(self, states=None, routes=None) -> None:
        self.states, self.routes, self.reqs, self.shows = list(states or []), list(routes or []), [], 0

    def show(self, name):
        self.shows += 1
        st = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        return {"gate_credentials": [{"name": n, "state": st[0], "reason": st[1]} for n in GC.CREDENTIALS]}

    def flow(self, name, full=True):
        r = self.routes.pop(0) if len(self.routes) > 1 else self.routes[0]
        self.reqs += [{"route": k, "outcome": o} for k, os_ in r.items() for o in os_]

    def upstream(self, which):
        return list(self.reqs)


def test_states_now_does_not_wait_for_a_late_store():
    """sol #6 (r2): right after a bind or unbind route answers, one read of
    the API must show missing (source_offline) for both credentials, with
    no retry: a store cleared 0.5 s after the route answered fails."""
    import test_gate_credentials as TGC

    class Clock:
        """A store cleared `late` seconds after the route answered (t0)."""

        def __init__(self, late: float) -> None:
            self.t0, self.late, self.shows = time.monotonic(), late, 0

        def show(self, name):
            self.shows += 1
            st = ("missing", "source_offline") if time.monotonic() - self.t0 >= self.late else ("held", "")
            return {"gate_credentials": [{"name": n, "state": st[0], "reason": st[1]} for n in GC.CREDENTIALS]}

    now = Clock(0.0)
    TGC._states_now(now, "g", "missing", "source_offline", "bind")
    assert now.shows == 1
    late = Clock(0.5)
    with pytest.raises(pytest.fail.Exception, match="right after the route answered"):
        TGC._states_now(late, "g", "missing", "source_offline", "bind")
    assert late.shows == 1
    one = _FakeHosted([("missing", "source_offline")])
    one.show = lambda name: {"gate_credentials": [{"name": GC.GITHUB, "state": "missing", "reason": "source_offline"},
                                                  {"name": GC.MODEL, "state": "held", "reason": ""}]}
    with pytest.raises(pytest.fail.Exception):
        TGC._states_now(one, "g", "missing", "source_offline", "unbind")


def test_wait_placeholders_needs_every_route():
    """sol #5: the model call must show the placeholder too: a model key
    still swapped (`ok`) while the API shows the placeholder fails."""
    import test_gate_credentials as TGC

    both = _FakeHosted(routes=[{"api": ["placeholder"], "model": ["placeholder"]}])
    TGC._wait_placeholders(both, "g", "x", routes=("api", "model"), timeout=0)
    for bad in ({"api": ["placeholder"], "model": ["ok"]}, {"api": ["placeholder"], "model": []},
                {"api": ["placeholder", "ok"], "model": ["placeholder"]}):
        with pytest.raises(pytest.fail.Exception, match="not the placeholder on every one"):
            TGC._wait_placeholders(_FakeHosted(routes=[bad]), "g", "x", routes=("api", "model"), timeout=0)



def test_a_failed_tick_is_read_from_the_servers_own_lines():
    """sol r2 #2: a failed refresh tick of one shed, from the server's log
    (the formats of internal/delivery/hosted.go, values.go and
    internal/gatecred/lifecycle/lifecycle.go): the refresh request asked,
    its no answer (source_offline), and the lifecycle's line; by name, and
    only for refresh."""
    g = "itest-gch-ab12cd34"
    log = "\n".join([
        '2026/12/12 10:00:00 delivery: request r1 (start) for shed "itest-gch-ab12cd34" for user "itest-alice": '
        'asking the account service, deadline 2026-12-12T10:00:30Z',
        '2026/12/12 10:00:01 delivery: request r1 for shed "itest-gch-ab12cd34" for user "itest-alice": no answer '
        '(source_offline)',
        '2026/12/12 10:01:00 delivery: request r2 (refresh) for shed "itest-gch-ab12cd34" for user "itest-alice": '
        'asking the account service, deadline 2026-12-12T10:01:30Z',
        '2026/12/12 10:01:00 delivery: request r3 (refresh) for shed "x-itest-gch-ab12cd34" for user "itest-alice": '
        'asking the account service, deadline 2026-12-12T10:01:30Z',
        '2026/12/12 10:01:01 delivery: request r3 for shed "x-itest-gch-ab12cd34" for user "itest-alice": no answer '
        '(source_offline)',
        '2026/12/12 10:01:01 shed x-itest-gch-ab12cd34: the refresh request for its gate credentials got no answer',
    ])
    assert GC.failed_refresh_ticks(log, g) == ([], 0)  # a start's failure and another shed's tick do not count
    log += ('\n2026/12/12 10:01:01 delivery: request r2 for shed "itest-gch-ab12cd34" for user "itest-alice": '
            'no answer (source_offline)\n'
            '2026/12/12 10:01:01 shed itest-gch-ab12cd34: the refresh request for its gate credentials got no answer\n')
    assert GC.failed_refresh_ticks(log, g) == (["r2"], 1)
    timeout = log.replace("r2 for shed \"itest-gch-ab12cd34\" for user \"itest-alice\": no answer (source_offline)",
                          "r2 for shed \"itest-gch-ab12cd34\" for user \"itest-alice\": no answer (source_timeout)")
    assert GC.failed_refresh_ticks(timeout, g) == ([], 1)


def test_log_size_reads_through_sudo(tmp_path):
    """CodeRabbit 19: on [fc] the log's path goes to `sudo -n wc`, so the
    read is privileged (no redirection the unprivileged shell would open);
    the size is wc's first word. A failure fails the case."""
    import test_gate_credentials as TGC

    log = tmp_path / "shed-server.log"
    log.write_text("x" * 1234)
    sent = []

    def host(fc):
        def run(command, timeout=120):
            sent.append(command)
            local = command.removeprefix("sudo -n ") if fc else command
            return subprocess.run(["bash", "-c", local], capture_output=True, text=True, timeout=timeout)
        return run

    for fc in (True, False):
        sut = SimpleNamespace(fc=fc, server_log=lambda: str(log), host=host(fc))
        assert TGC.HostedSut.log_size(sut) == 1234
    assert sent[0] == f"sudo -n wc -c -- {log}" and "<" not in sent[0]
    assert sent[1] == f"wc -c -- {log}"
    gone = SimpleNamespace(fc=False, server_log=lambda: str(tmp_path / "gone.log"), host=host(False))
    with pytest.raises(pytest.fail.Exception):
        TGC.HostedSut.log_size(gone)
