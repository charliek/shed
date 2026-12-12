"""The **craze source and lane** in the Tauri app (plan 025 §3.6, C9).

**Hermetic, against the REAL craze hub.** Every craze process here is one of
the pinned binaries (`make craze-binaries`, CI's `craze-binaries` action):
`craze` itself, `craze-fake-host` (a registry entry whose stdin ops raise asks
and stream text), `craze-fake-agent` (what a created session runs as `grok`),
and `craze-0.0.1` (the real v0.0.1, for the too-old cell). They come from
`SHED_CRAZE_BIN_DIR`; without it the module SKIPS — and under
`SHED_CRAZE_REQUIRE=1` (CI) it FAILS instead, so a run can never go green on
skipped craze cells.

Four independent app instances (each its own throwaway HOME/XDG_RUNTIME_DIR,
so its own socket and single-instance lock, the session app untouched). None
of them dials a local craze: every hub is a listed shed reached over a fake
`ssh` that runs the remote command in that shed's jail and records it.

* `app` — two sheds, `czdesk` and `czother`, each with a RECORDING `craze`
  wrapper (it notes the `PATH` and argv it was run with, then execs a private
  copy of the real binary) and a hub the harness started BEFORE the app, so
  the app attaches with `bridge --hub --no-start`. `czdesk`'s roost is a
  `FakeRoost` pumped over that shed's `client-bridge`. Switches in the jail
  steer the wrapper: `outage` fails every craze run, and `proxy` runs each NEW
  `bridge --hub` — with or without `--no-start` — through `bridge_proxy.py`,
  which logs every `session.create` to `creates.log` and, while `drop-creates`
  exists, cuts the connection once the hub has the create. It records the
  replies too (`create-replies.log`, `attaches.log`): a first-frame claim is
  asserted on what the app was told. The settings cells use the same proxy for
  `session.set` (`sets.log`, and `drop-sets` cuts that connection).
* `app_shed` — one server and six sheds (dormant, too-old, probe-only,
  stopped-then-started, absent, and the desk's sibling is not here). The
  absent shed's jail holds a sentinel at an absolute ladder rung the jailed
  dial must never run.
* `app_no_start` — two sheds, each with a hub up before launch and a switch
  set before the first dial: one whose roster dial is held so its hub can end
  between the probe and the `--no-start` bridge, and one emulating a craze
  older than 0.2.0 (`--no-start` refused, so the dial falls back to a plain
  `bridge --hub`).
* the shutdown cells launch their own shed-only app per signal.

**Every craze process is torn down** at module end by its program path (each
rig's private copies, never this host's own craze), checked just before each
signal — every rig root is RESOLVED (`/tmp` is a symlink on macOS, and craze
runs itself again by its resolved path, so an unresolved prefix would miss
the hub); `/usr/local/bin/craze`, `~/.craze` and `~/.cache/craze` are never
touched — no rig's `PATH`, `HOME` or `CRAZE_HOME` reaches them.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

import ui
from client import ShedError, TauriClient, Timeout, scaled_timeout
from fake_roost import SESSION_PROTOCOL, FakeRoost
from mockserver import MockShedServer

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
#: Where the craze screenshots are KEPT when a runner asks (`SHED_CRAZE_SHOTS`);
#: every cell asserts the PNG it captured either way.
SHOTS = os.environ.get("SHED_CRAZE_SHOTS")

SERVER = "mock"
DESK = "czdesk"
OTHER = "czother"
TARGET = f"roost:{SERVER}/{DESK}"
OTHER_TARGET = f"roost:{SERVER}/{OTHER}"
#: A second session id registered on BOTH sheds, so an unsolicited lane-event
#: can be shown to route by `(target, session_id)` and not by id alone.
TWIN = "0a0a0a0a0a0a"
KIND = "craze"
#: The fake host's registry identity (twelve hex digits, as craze mints them).
FAKE_HOST = "0c0c0c0c0c0c"
FAKE_SESSION = "craze-desk-fake"
#: A second fake host, the one the stop-race cell stops (plan 032 §3.1): the
#: module's `FAKE_HOST` serves the cells after it.
RACE_HOST = "0f0f0f0f0f0f"
RACE_SESSION = "craze-desk-race"
#: The roost tab a craze TUI would run in, for the row merge.
CRAZE_TAB = 7
#: Every craze wait is bounded by this, scaled like every other harness wait.
WAIT = 30.0
BIN_NAMES = ("craze", "craze-fake-host", "craze-fake-agent", "craze-0.0.1")

HELLO = {"protocols": [1], "client": {"kind": "test", "name": "shedtest"}}

#: The create-logging, create-dropping `bridge --hub` proxy the recording
#: wrapper runs while the rig's `proxy` switch is on (C10). It relays NDJSON
#: lines both ways, unchanged; each client line that is a `session.create` is
#: logged (`creates.log`: its requestId, and whether it was dropped) — and while
#: `drop-creates` exists, relayed with nothing relayed back from then on, given
#: a second for the hub to take it, and then the connection is CUT: the hub has
#: the create (and a waiter that disconnects does not cancel one), the client
#: never sees its answer — an unknown outcome, exactly. A `session.set` (C11) is
#: the same: logged to `sets.log` with its params, and cut while `drop-sets`
#: exists — craze runs the change, and the lane never reads its answer. While
#: `refuse-dials` exists (plan 026 §3.1), a NEW bridge refuses the connection
#: before any hub: logged to `refused.log`, a line on stderr, exit 1 — the
#: dial never reaches craze (Unreachable), and connections already up (the
#: roster's) are untouched. A create's `title` is logged with its requestId,
#: and every `session.setTitle`, `session.stop` and `session.prompt` (plan 029
#: C4: what the `/` menu's commands put on the wire) goes to `verbs.log` with
#: its params. While `hold-titles` (a FIFO, `SetGate`) exists, a logged
#: `session.setTitle` is HELD — not relayed until one byte is written to it —
#: so a rename stays pending for as long as a cell needs. The REPLY to every
#: `session.create` (the `session` row the hub answers with) goes to
#: `create-replies.log`, and the reply to every `session.attach` (whether it
#: carried a snapshot, and that snapshot's `settings.title`) to
#: `attaches.log` — each written as it comes DOWN the wire, before it is
#: relayed, so it is on record by the time the client has read it: what a
#: client was first told, which no poll of its state can prove (P26). While
#: `swap-plan` exists (plan 030 FU7), every slash catalog coming DOWN has the
#: mode id behind its `plan` row rewritten (`-swapped` appended): the same
#: rows in the same order, another action behind one of them — a catalog swap
#: no fake agent directive can make. Every `session.reopen` (plan 032 §3.4)
#: goes to `reopens.log` with its saved id, and while `hold-reopens` (a FIFO,
#: `SetGate`) exists it is HELD the way a rename is — so a resume stays
#: running for as long as a cell needs to look at it; its REPLY goes to
#: `reopen-replies.log` as it comes down, a create's way — what a cell that
#: fails mid-resume waits for before it changes the rig (`_settle_reopens`).
BRIDGE_PROXY = r"""
import json, os, subprocess, sys, threading, time
root = os.path.dirname(os.path.abspath(__file__))
if os.path.exists(os.path.join(root, "refuse-dials")):
    with open(os.path.join(root, "refused.log"), "a") as log:
        log.write(json.dumps({"argv": sys.argv[2:]}) + "\n")
    sys.stderr.write("shedtest: the bridge refused the connection\n")
    sys.stderr.flush()
    os._exit(1)
child = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
cut = threading.Event()
# The requests whose REPLY is recorded too, by their id as JSON (so 1 and "1"
# stay apart): the log it goes to, and what the request said.
watched = {}
def note(name, entry):
    with open(os.path.join(root, name), "a") as log:
        log.write(json.dumps(entry) + "\n")
def answered(line):
    # A reply to a watched request, recorded as it came down — before it is
    # relayed (`relayed`: whether the client is given it at all).
    if not watched:
        return
    try:
        msg = json.loads(line)
    except ValueError:
        return
    if not isinstance(msg, dict) or "method" in msg or "id" not in msg:
        return
    w = watched.pop(json.dumps(msg["id"]), None)
    if w is None:
        return
    name, entry = w
    result = msg.get("result") if isinstance(msg.get("result"), dict) else {}
    entry["error"] = msg.get("error")
    entry["relayed"] = not cut.is_set()
    if name == "create-replies.log":
        entry["session"] = result.get("session")
    elif name == "reopen-replies.log":
        entry["hostId"] = (result.get("session") or {}).get("hostId")
    else:
        snap = result.get("snapshot")
        settings = (snap.get("settings") or {}) if isinstance(snap, dict) else {}
        entry["hostId"] = (result.get("session") or {}).get("hostId")
        entry["after"] = result.get("after")
        entry["snapshot"] = isinstance(snap, dict)
        entry["title"] = settings.get("title")
    note(name, entry)
def hold(gate):
    # While `gate` (a FIFO) exists, the line is held — logged, not yet relayed —
    # until one byte is read from it: the verb is on the wire and PENDING.
    # Removing the gate lets it through too, so a cell that fails while one is
    # held never wedges the lane's connection.
    if not os.path.exists(gate):
        return
    fd = os.open(gate, os.O_RDONLY | os.O_NONBLOCK)
    try:
        while os.path.exists(gate):
            try:
                if os.read(fd, 1):
                    return
            except BlockingIOError:
                pass
            time.sleep(0.02)
    finally:
        os.close(fd)
def swapped(line):
    # While `swap-plan` exists, a slash section coming down names another mode
    # behind its `plan` row; any other line is relayed byte for byte.
    if b'"slash"' not in line or not os.path.exists(os.path.join(root, "swap-plan")):
        return line
    try:
        msg = json.loads(line)
    except ValueError:
        return line
    hits = []
    # Only a catalog: a snapshot's `settings.slash` or a meta update's
    # `state.slash` — never a `slash` that some other payload happens to hold.
    def walk(v, parent=None):
        if isinstance(v, list):
            for x in v:
                walk(x)
        if not isinstance(v, dict):
            return
        for k, x in v.items():
            if (k == "slash" and parent in ("settings", "state") and isinstance(x, dict)
                    and isinstance(x.get("items"), list)):
                for it in x["items"]:
                    run = it.get("run") if isinstance(it, dict) else None
                    setting = run.get("setting") if isinstance(run, dict) else None
                    if (it.get("name") == "plan" and isinstance(setting, dict)
                            and isinstance(setting.get("value"), str)):
                        setting["value"] += "-swapped"
                        hits.append(it)
            else:
                walk(x, k)
    walk(msg)
    return (json.dumps(msg) + "\n").encode() if hits else line
def down():
    for line in child.stdout:
        answered(line)
        if cut.is_set():
            continue
        sys.stdout.buffer.write(swapped(line))
        sys.stdout.buffer.flush()
    os._exit(0)
threading.Thread(target=down, daemon=True).start()
for line in sys.stdin.buffer:
    drop = False
    try:
        msg = json.loads(line)
    except ValueError:
        msg = None
    if isinstance(msg, dict) and msg.get("method") == "session.create":
        drop = os.path.exists(os.path.join(root, "drop-creates"))
        params = msg.get("params") or {}
        entry = {"requestId": params.get("requestId"), "dropped": drop}
        if "title" in params:
            entry["title"] = params["title"]
        with open(os.path.join(root, "creates.log"), "a") as log:
            log.write(json.dumps(entry) + "\n")
        if "id" in msg:
            watched[json.dumps(msg["id"])] = ("create-replies.log", {"requestId": params.get("requestId")})
    if isinstance(msg, dict) and msg.get("method") == "session.attach" and "id" in msg:
        params = msg.get("params") or {}
        watched[json.dumps(msg["id"])] = ("attaches.log", {"sessionId": params.get("sessionId"),
                                                           "cursor": params.get("cursor") is not None})
    if isinstance(msg, dict) and msg.get("method") in ("session.setTitle", "session.stop", "session.prompt"):
        with open(os.path.join(root, "verbs.log"), "a") as log:
            log.write(json.dumps({"method": msg["method"], "params": msg.get("params")}) + "\n")
        if msg["method"] == "session.setTitle":
            hold(os.path.join(root, "hold-titles"))
    if isinstance(msg, dict) and msg.get("method") == "session.reopen":
        saved = (msg.get("params") or {}).get("id")
        with open(os.path.join(root, "reopens.log"), "a") as log:
            log.write(json.dumps({"id": saved}) + "\n")
        if "id" in msg:
            watched[json.dumps(msg["id"])] = ("reopen-replies.log", {"id": saved})
        hold(os.path.join(root, "hold-reopens"))
    if isinstance(msg, dict) and msg.get("method") == "session.set":
        drop = os.path.exists(os.path.join(root, "drop-sets"))
        with open(os.path.join(root, "sets.log"), "a") as log:
            log.write(json.dumps({"params": msg.get("params"), "dropped": drop}) + "\n")
    if drop:
        cut.set()
    child.stdin.write(line)
    child.stdin.flush()
    if drop:
        time.sleep(1.0)
        child.kill()
        os._exit(0)
try:
    child.stdin.close()
except OSError:
    pass
child.wait()
os._exit(0)
"""


# ---------------------------------------------------------------------------
# the binaries, and the skip-or-require rule
# ---------------------------------------------------------------------------


def _bins() -> Path:
    """`SHED_CRAZE_BIN_DIR`, every binary present — or a skip, which
    `SHED_CRAZE_REQUIRE=1` turns into a failure (plan 025 §3.6.7)."""
    raw = os.environ.get("SHED_CRAZE_BIN_DIR", "")
    missing: list[str] = []
    if not raw:
        why = "SHED_CRAZE_BIN_DIR is unset (make craze-binaries prints it)"
    else:
        missing = [n for n in BIN_NAMES if not os.access(Path(raw) / n, os.X_OK)]
        why = f"SHED_CRAZE_BIN_DIR={raw} lacks {', '.join(missing)}" if missing else ""
    if why:
        if os.environ.get("SHED_CRAZE_REQUIRE") == "1":
            pytest.fail(f"SHED_CRAZE_REQUIRE=1 and the craze binaries are missing: {why}",
                        pytrace=False)
        pytest.skip(f"craze cells skipped: {why}")
    return Path(raw)


@pytest.fixture(scope="module")
def bins() -> Path:
    return _bins()


# ---------------------------------------------------------------------------
# the rigs
# ---------------------------------------------------------------------------


def _mkdir_0700(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    p.chmod(0o700)
    return p


def _write_exec(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    path.chmod(0o755)
    return path


def _program_args(pid: int) -> str:
    out = subprocess.run(["ps", "-ww", "-o", "args=", "-p", str(pid)],
                         capture_output=True, text=True, check=False)
    return out.stdout.strip()


def _processes_under(prefix: str) -> list[int]:
    """Pids whose PROGRAM (argv[0]) is under `prefix` — a rig's private copies."""
    out = subprocess.run(["ps", "-A", "-ww", "-o", "pid=,args="],
                         capture_output=True, text=True, check=False)
    pids = []
    for line in out.stdout.splitlines():
        pid_s, _, args = line.strip().partition(" ")
        if not pid_s.isdigit():
            continue
        pid = int(pid_s)
        if pid in (0, 1, os.getpid()):
            continue
        if args.strip().startswith(prefix):
            pids.append(pid)
    return pids


def _signal_under(prefix: str, sig: int) -> None:
    for pid in _processes_under(prefix):
        # Re-read just before the signal: a pid can be reused.
        if _program_args(pid).startswith(prefix):
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass


def _teardown_under(prefix: str) -> list[int]:
    """SIGTERM, a bounded wait, SIGKILL — everything run from `prefix`. Answers
    what was still there at the end (nothing, normally)."""
    _signal_under(prefix, signal.SIGTERM)
    deadline = time.monotonic() + 10
    while _processes_under(prefix) and time.monotonic() < deadline:
        time.sleep(0.1)
    _signal_under(prefix, signal.SIGKILL)
    time.sleep(0.2)
    return _processes_under(prefix)


class _Stderr:
    """A fake host's standard error, drained into lines by a thread of its own
    (so the host never blocks on a full pipe) for [`_fake_host_op`]'s barrier."""

    def __init__(self, stream):
        self._lines: list[str] = []
        self._closed = False
        self._cond = threading.Condition()
        threading.Thread(target=self._drain, args=(stream,), daemon=True).start()

    def _drain(self, stream) -> None:
        for raw in iter(stream.readline, b""):
            with self._cond:
                self._lines.append(raw.decode(errors="replace").rstrip("\n"))
                self._cond.notify_all()
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def wait_for(self, needle: str, timeout: float) -> bool:
        """Whether a line holding `needle` came within `timeout`."""
        deadline = time.monotonic() + timeout
        with self._cond:
            while not any(needle in line for line in self._lines):
                left = deadline - time.monotonic()
                if self._closed or left <= 0:
                    return False
                self._cond.wait(left)
            return True

    def lines(self) -> list[str]:
        with self._cond:
            return list(self._lines)


#: Each fake host's drained standard error, by process.
_STDERR: dict[int, _Stderr] = {}
_BARRIERS = itertools.count(1)


def _fake_host_process(argv: list[str], env: dict[str, str], cwd: Path) -> subprocess.Popen:
    """A `craze-fake-host`, its stdin the ops channel and its stderr drained;
    returns once its ready line is in."""
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, cwd=str(cwd))
    _STDERR[proc.pid] = _Stderr(proc.stderr)
    line = proc.stdout.readline()
    assert line, f"craze-fake-host exited before its ready line: {_STDERR[proc.pid].lines()}"
    return proc


def _fake_host_op(proc: subprocess.Popen, op: dict) -> None:
    """Run one op on a fake host, returning only once the host has RUN it.

    The host reads its ops from stdin on a goroutine of its own, apart from the
    hub's connections, so a write alone is no order: a host starved of CPU (a
    shared CI runner) has the op and the next prompt runnable at once when it is
    scheduled again, and the prompt can win — `hang_next` then hangs nothing and
    the turn ends at once (the stop-race cell's CI failure). So every op is
    followed by a barrier: a name the host does not know, which it answers on
    stderr only after the op before it has returned. `quit` ends the host and
    has no barrier."""
    proc.stdin.write((json.dumps(op) + "\n").encode())
    if op.get("name") != "quit":
        mark = f"shedtest-barrier-{next(_BARRIERS)}"
        proc.stdin.write((json.dumps({"name": mark}) + "\n").encode())
    proc.stdin.flush()
    if op.get("name") == "quit":
        return
    said = _STDERR[proc.pid]
    assert said.wait_for(f'"{mark}"', scaled_timeout(WAIT)), \
        f"the fake host never ran {op.get('name')!r}: {said.lines()[-5:]}"


class CrazeEnv:
    """One craze namespace: a HOME, a `CRAZE_HOME`, a short 0700 runtime dir
    under /tmp, a `PATH` directory, and the binaries COPIED into a private
    directory (`real/`) so every craze process of this namespace's — each
    bridge, the hub, each host it creates — runs a program under it, which is
    how teardown tells them from anything else.

    `kind` is what the PATH directory offers: `recipe` (a recording `craze`
    wrapper over the private copy), `empty` (craze not installed), `old` (the
    real v0.0.1 as `craze`)."""

    def __init__(self, bins: Path, root: Path, home: Path, kind: str = "recipe"):
        self.root = root
        self.home = _mkdir_0700(home)
        self.craze_home = _mkdir_0700(root / "ch")
        self.runtime = _mkdir_0700(root / "r")
        self.path_dir = _mkdir_0700(root / "bin")
        self.real = _mkdir_0700(root / "real")
        self.work = _mkdir_0700(root / "w")
        self.calls = root / "craze-calls.log"
        self.fake_hosts: list[subprocess.Popen] = []
        self.bridges: list[subprocess.Popen] = []
        shutil.copy(bins / "craze", self.real / "craze")
        shutil.copy(bins / "craze-fake-host", self.real / "craze-fake-host")
        shutil.copy(bins / "craze-0.0.1", self.real / "craze-0.0.1")
        agent = self.real / "craze-fake-agent"
        shutil.copy(bins / "craze-fake-agent", agent)
        for p in self.real.iterdir():
            p.chmod(0o755)
        self.grok_echo = _write_exec(
            root / "grok-echo-agent",
            f"#!/bin/sh\nexec '{agent}' -script grok-echo \"$@\"\n")
        (self.craze_home / "config.toml").write_text(
            'provider = "grok"\nhost_idle_exit = "10m"\n\n'
            f'[agents]\ngrok = "{self.grok_echo}"\n')
        if kind == "recipe":
            # The recording wrapper: what the ladder found, run with what PATH
            # — and the C10 switches (the class doc): an outage, and the
            # create-logging (and -dropping) bridge proxy.
            (self.root / "bridge_proxy.py").write_text(BRIDGE_PROXY)
            _write_exec(self.path_dir / "craze", (
                "#!/bin/sh\n"
                f"printf '%s\\t%s\\n' \"$PATH\" \"$*\" >> '{self.calls}'\n"
                f"if [ -e '{self.root / 'outage'}' ]; then\n"
                "  printf '%s\\n' 'craze: a simulated outage (shedtest)' >&2; exit 1\n"
                "fi\n"
                # The roster and a lane dial `bridge --hub --no-start`; an explicit
                # create dials plain `bridge --hub`. Both must be recordable.
                f"case \"$*\" in\n"
                f"  'bridge --hub'|'bridge --hub --no-start')\n"
                f"    if [ -e '{self.root / 'proxy'}' ]; then\n"
                f"      exec '{sys.executable}' '{self.root / 'bridge_proxy.py'}' '{self.real / 'craze'}' \"$@\"\n"
                f"    fi\n"
                f"    ;;\n"
                f"esac\n"
                f"exec '{self.real / 'craze'}' \"$@\"\n"))
        elif kind == "old":
            os.symlink(self.real / "craze-0.0.1", self.path_dir / "craze")

    def _jsonl(self, name: str) -> list[dict]:
        """The proxy's log `name`, one JSON object a line, in order."""
        log = self.root / name
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines() if line.strip()]

    def creates(self) -> list[dict]:
        """Every `session.create` a proxied bridge carried: `{requestId,
        dropped}`, in order."""
        return self._jsonl("creates.log")

    def create_replies(self) -> list[dict]:
        """The hub's REPLY to every `session.create` a proxied bridge carried,
        recorded as it came down the wire: `{requestId, session, error,
        relayed}`, in order — `session` the roster row it answered with."""
        return self._jsonl("create-replies.log")

    def attaches(self) -> list[dict]:
        """The reply to every `session.attach` a proxied bridge carried,
        recorded as it came down the wire: `{sessionId, cursor, hostId,
        after, snapshot, title, error, relayed}`, in order — `snapshot`
        whether it carried one, `title` that snapshot's `settings.title`."""
        return self._jsonl("attaches.log")

    def refused(self) -> list[dict]:
        """Every NEW bridge the proxy refused while `refuse-dials` was on."""
        return self._jsonl("refused.log")

    def set_grok(self, agent: Path) -> None:
        """Point `[agents].grok` at `agent` (craze reads it at every create)."""
        self.set_agents(grok=agent)

    def set_agents(self, **agents: Path) -> None:
        """Point each named `[agents].<provider>` at its agent, grok staying the
        default provider (craze reads it at every create). Naming `cursor` makes
        cursor READY here — so the C10 sheet cell, which asserts it is not,
        must never see it: restore with `set_grok` once the create is done."""
        lines = "".join(f'{p} = "{a}"\n' for p, a in agents.items())
        (self.craze_home / "config.toml").write_text(
            'provider = "grok"\nhost_idle_exit = "10m"\n\n'
            f'[agents]\n{lines}')

    def verbs(self, method: str | None = None) -> list[dict]:
        """Every `session.setTitle` / `session.stop` / `session.prompt` a
        proxied bridge carried (`{method, params}`, in order) — `method`'s
        alone when one is named."""
        return [v for v in self._jsonl("verbs.log") if method is None or v["method"] == method]

    def sets(self) -> list[dict]:
        """Every `session.set` a proxied bridge carried: `{params, dropped}`,
        in order."""
        return self._jsonl("sets.log")

    def reopens(self) -> list[dict]:
        """Every `session.reopen` a proxied bridge carried: `{id}`, in
        order."""
        return self._jsonl("reopens.log")

    def reopen_replies(self) -> list[dict]:
        """The hub's REPLY to every `session.reopen` a proxied bridge
        carried, recorded as it came down the wire: `{id, hostId, error,
        relayed}`, in order — `hostId` the session it answered with."""
        return self._jsonl("reopen-replies.log")

    def switch(self, name: str, on: bool) -> None:
        """Turn one of the wrapper's switches (`outage`, `proxy`,
        `drop-creates`, `drop-sets`, `refuse-dials`, `swap-plan`) on or
        off."""
        flag = self.root / name
        if on:
            flag.touch()
        else:
            flag.unlink(missing_ok=True)

    def env(self) -> dict[str, str]:
        """Exactly what a craze process of this namespace sees."""
        return {"HOME": str(self.home), "CRAZE_HOME": str(self.craze_home),
                "CRAZE_RUNTIME_DIR": str(self.runtime), "PATH": str(self.path_dir)}

    def recorded(self) -> list[tuple[str, str]]:
        """Every `(PATH, argv)` the recording wrapper was run with."""
        if not self.calls.exists():
            return []
        return [tuple(line.split("\t", 1)) for line in self.calls.read_text().splitlines()]

    def fake_host(self, host_id: str, session_id: str) -> subprocess.Popen:
        """A `craze-fake-host` listed in this namespace's registry, its stdin the
        ops channel; returns once its ready line (registry entry written) is in."""
        proc = _fake_host_process(
            [str(self.real / "craze-fake-host"), "--registry", str(self.home),
             "--host-id", host_id, "--session-id", session_id],
            env=self.env(), cwd=self.root)
        self.fake_hosts.append(proc)
        return proc

    def op(self, proc: subprocess.Popen, op: dict) -> None:
        _fake_host_op(proc, op)

    def bridge(self) -> "Bridge":
        """A `craze bridge --hub` of this namespace's own (its hub, born by the
        first one), for the harness's own hub calls."""
        b = Bridge([str(self.real / "craze"), "bridge", "--hub"], self.env(), self.root)
        self.bridges.append(b.proc)
        return b

    def hub_pids(self) -> list[int]:
        hubs = self.home / ".cache" / "craze" / "hubs"
        pids = []
        for rec in hubs.glob("*.json"):
            try:
                pids.append(int(json.loads(rec.read_text())["pid"]))
            # A hub that exits removes its record between the glob and the
            # read (seen on macOS CI, plan 032 C6's race cell): a record that is
            # gone is a hub that is gone.
            except (FileNotFoundError, ValueError, KeyError, json.JSONDecodeError):
                pass
        return pids

    def sigterm_hub(self) -> None:
        """SIGTERM this namespace's hub, by the pid its record names, checked to
        run this namespace's private copy just before. A record whose pid no
        longer runs (a hub stopped earlier in the module) is skipped; at least
        one live hub must be signalled."""
        pids = self.hub_pids()
        assert pids, "no hub record"
        signalled = 0
        for pid in pids:
            args = _program_args(pid)
            if not args:
                continue
            assert args.startswith(str(self.real)), f"pid {pid} is not this rig's hub: {args!r}"
            os.kill(pid, signal.SIGTERM)
            signalled += 1
        assert signalled, f"no live hub among the records: {pids}"

    def teardown(self) -> list[int]:
        for proc in self.fake_hosts + self.bridges:
            try:
                proc.stdin.close()
            except (BrokenPipeError, OSError, AttributeError):
                pass
        for proc in self.fake_hosts + self.bridges:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        return _teardown_under(str(self.real))


class Bridge:
    """One NDJSON JSON-RPC connection to a hub through `craze bridge --hub` —
    the harness's own client, for what the app does not offer in C9 (a create)."""

    def __init__(self, argv: list[str], env: dict[str, str], cwd: Path):
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, env=env, cwd=str(cwd))
        self._next = 0
        self.notes: list[dict] = []

    def call(self, method: str, params: dict, timeout: float = WAIT) -> dict:
        return self.wait(self.send(method, params), method, timeout)

    def send(self, method: str, params: dict) -> int:
        """Write one request and return its id, without waiting for the
        answer ([`Bridge.wait`] reads it)."""
        self._next += 1
        rid = self._next
        self.proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": rid, "method": method,
                                           "params": params}) + "\n").encode())
        self.proc.stdin.flush()
        return rid

    def wait(self, rid: int, method: str, timeout: float = WAIT) -> dict:
        """The answer to request `rid` (`method` names it in a failure)."""
        deadline = time.monotonic() + scaled_timeout(timeout)
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                raise AssertionError(f"{method}: the bridge closed before answering")
            msg = json.loads(line)
            if msg.get("id") == rid:
                assert "error" not in msg, f"{method} was refused: {msg}"
                return msg["result"]
            self.notes.append(msg)
        raise AssertionError(f"{method}: no answer within {timeout}s")

    def close(self) -> None:
        try:
            self.proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()


def _launch(mock, *, runtime_dir: Path, ssh_bin: Path | None = None,
            config: Path = FIXTURES / "config-craze-shed.yaml"):
    """An independent app instance: its own HOME/XDG_RUNTIME_DIR, its own
    machine identity, the session app untouched. Sheds are
    reached over `ssh_bin`; there is no local craze seam and no roost-socket
    map (a non-empty map would stop every shed from spawning ssh)."""
    cfg = ui._SUBPROC["tauri"]
    if not cfg.binary.exists():
        raise RuntimeError(f"tauri binary not found at {cfg.binary}; build it first (make tauri-build).")
    client = proc = log_fh = None
    try:
        sock = runtime_dir / cfg.sock_rel
        log = runtime_dir / "craze-ui.log"
        env = ui.subproc_env(
            cfg, runtime_dir=runtime_dir, mock_base_url=mock.base_url,
            config_path=config, ssh_bin=ssh_bin)
        log_fh = open(log, "wb")
        proc = subprocess.Popen([str(cfg.binary)], env=env, stdout=log_fh, stderr=subprocess.STDOUT)
        ui.await_hermetic("tauri", sock=sock, mock_base_url=mock.base_url, proc=proc, log=log)
        client = TauriClient(sock)
        client.wait_until(lambda: client.current_pane() is not None, timeout=30,
                          what="tauri frontend ready")
    except BaseException:
        # A launch that failed after its spawn still owns what it started (plan
        # 026 §3.3, F9): the app — and with it its children — and its log handle,
        # each released even if another's release fails.
        try:
            if client is not None:
                client.close()
        finally:
            try:
                if proc is not None:
                    ui.terminate(proc)
            finally:
                if log_fh is not None:
                    log_fh.close()
        raise
    return client, proc, log_fh


def _stop(client, proc, log_fh) -> None:
    if client is not None:
        client.close()
    started = time.monotonic()
    ui.terminate(proc)
    took = time.monotonic() - started
    log_fh.close()
    print(f"\n[craze] app pid {proc.pid} stopped in {took:.2f}s (exit {proc.returncode})")
    # Plan 026 §3.3: the harness's SIGTERM runs the app's orderly shutdown,
    # which ends it by itself — the 5 s grace, and the SIGKILL after it, must
    # never be what ends an app.
    assert proc.returncode != -signal.SIGKILL, \
        f"the app needed the harness's SIGKILL after {took:.2f}s: its orderly shutdown hung"


def _running_shed(name: str) -> dict:
    return {"name": name, "status": "running", "backend": "vz",
            "created_at": "2026-10-09T12:00:00Z", "started_at": "2026-10-09T12:00:01Z"}


_ROOST_IDENTITY = json.dumps({
    "app_version": "0.0.21",
    "session_protocol": SESSION_PROTOCOL,
    "libghostty_build": "ghostty-3f6b1c9a4d2e5f80+snapshot.v1",
})


def _roost_stub() -> str:
    """The shed's `roost-session`: identify prints a current session, and
    `client-bridge` pumps to `SHED_FAKE_ROOST_SOCKET` once a session is up."""
    return f"""#!/bin/sh
printf '%s\\n' "$1" >> "${{HOME}}/.calls"
case "$1" in
  identify)
    printf '%s\\n' '{_ROOST_IDENTITY}'
    ;;
  start)
    : > "${{HOME}}/.session-running"
    printf 'ready pid=%s\\n' "$$"
    ;;
  client-bridge)
    if [ ! -f "${{HOME}}/.session-running" ]; then
      printf '%s\\n' 'client-bridge: no session is listening' >&2
      exit 1
    fi
    exec python3 -c '
import os, socket, sys, threading
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
def up():
    try:
        while True:
            chunk = os.read(0, 65536)
            if not chunk:
                break
            s.sendall(chunk)
    except Exception:
        pass
    try:
        s.shutdown(socket.SHUT_WR)
    except Exception:
        pass
threading.Thread(target=up, daemon=True).start()
try:
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        os.write(1, chunk)
except Exception:
    pass
' "${{SHED_FAKE_ROOST_SOCKET}}"
    ;;
  *)
    exit 2
    ;;
esac
"""


def _arm_roost(env: CrazeEnv, fake: FakeRoost) -> None:
    """Point `env`'s shed at `fake`: the socket path the fake ssh reads, the
    session marker, and the stub `client-bridge` pumps through."""
    (env.root / "socket").write_text(str(fake.socket_path))
    (env.home / ".session-running").touch()
    _write_exec(env.home / ".local" / "bin" / "roost-session", _roost_stub())


class Desk:
    """The main world: two listed sheds, each with a hub the harness started
    before the app, and `czdesk`'s roost a `FakeRoost` over its fake ssh.

    Setup is one `ExitStack`: a failure after the roost or a hub is up still
    closes that socket and those processes."""

    def __init__(self, bins: Path):
        self._stack = contextlib.ExitStack()
        try:
            self.remote = Remote(bins, jails=((DESK, "recipe"), (OTHER, "recipe")), prefix="shcd-")
            self._stack.callback(self._stop_remote)
            self.env = self.remote.jails[DESK]
            self.other = self.remote.jails[OTHER]
            self.roost = FakeRoost().start()
            self._stack.callback(self.roost.shutdown)
            _arm_roost(self.env, self.roost)
            # An absolute ladder rung under the desk shed's HOME. The jailed dial
            # must never run it.
            self.sentinel_log = self.remote.root / "sentinel.log"
            _write_exec(self.env.home / ".nix-profile" / "bin" / "craze",
                        f"#!/bin/sh\necho ran >> '{self.sentinel_log}'\nexit 2\n")
            self.host = self.env.fake_host(FAKE_HOST, FAKE_SESSION)
            self.holder = self.env.bridge()
            assert self.holder.call("hello", HELLO)["endpoint"]["kind"] == "hub"
            self.other_host = self.other.fake_host(TWIN, "craze-twin")
            self.other_holder = self.other.bridge()
            assert self.other_holder.call("hello", HELLO)["endpoint"]["kind"] == "hub"
            self.mock = MockShedServer()
            self.mock.set_sheds([_running_shed(DESK), _running_shed(OTHER)])
            self.mock.start()
            self._stack.callback(self.mock.stop)
        except BaseException:
            self._stack.close()
            raise

    def _stop_remote(self) -> None:
        left = self.remote.teardown()
        assert not left, f"craze processes left behind: {left}"

    def teardown(self) -> None:
        self._stack.close()


@pytest.fixture(scope="module")
def desk(bins):
    world = None
    try:
        world = Desk(bins)
        yield world
    finally:
        if world is not None:
            world.teardown()


@pytest.fixture(scope="module")
def rig(desk):
    """`czdesk`'s recording craze — the cells' `rig.bridge` / `rig.op`."""
    return desk.env


@pytest.fixture(scope="module")
def roost(desk):
    return desk.roost


@pytest.fixture(scope="module")
def app(desk):
    """The main instance. Both hubs are already up, so the app attaches with
    `--no-start`, and the first roster seeds with the desk's fake host."""
    runtime = Path(tempfile.mkdtemp(prefix="shcd-app-", dir="/tmp")).resolve()
    started = _launch(desk.mock, runtime_dir=runtime, ssh_bin=desk.remote.ssh)
    client = started[0]
    try:
        client.wait_until(lambda: _row(client, FAKE_HOST) is not None, timeout=WAIT,
                          what="the fake host's craze row")
        client.fake_host = desk.host  # type: ignore[attr-defined]
        yield client
    finally:
        _stop(*started)
        shutil.rmtree(runtime, ignore_errors=True)


@pytest.fixture(scope="module")
def created(app, rig) -> dict:
    """A session created through the hub (the harness's own bridge: the create
    sheet is C10's) — a real `craze serve` running the fake agent as grok, its
    first prompt taken. Answers the created row as the app lists it."""
    b = rig.bridge()
    try:
        assert b.call("hello", HELLO)["endpoint"]["kind"] == "hub"
        res = b.call("session.create", {"cwd": str(rig.work), "prompt": "hello desk",
                                        "requestId": "shedtest-craze-1"}, timeout=90)
        assert res["prompt"] == "accepted", res
        host_id = res["session"]["hostId"]
    finally:
        b.close()
    app.wait_until(lambda: _row(app, host_id) is not None, timeout=WAIT,
                   what="the created session's craze row")
    return _row(app, host_id)


# ---------------------------------------------------------------------------
# reading
# ---------------------------------------------------------------------------


def _as_target(name: str) -> str:
    """A shed name or an already-formed `roost:<server>/<shed>` token."""
    return name if name.startswith("roost:") else f"roost:{SERVER}/{name}"


def _rows(app: TauriClient, shed: str = DESK) -> list[dict]:
    target = _as_target(shed)
    return [r for r in app.call("rc.list").get("sessions", []) if r.get("target") == target]


def _row(app: TauriClient, host_id: str, shed: str = DESK) -> dict | None:
    return next((r for r in _rows(app, shed)
                 if r.get("source") == "craze" and r.get("slug") == host_id), None)


def _status(app: TauriClient, name: str = DESK) -> dict | None:
    """The shed's craze status: its host row once one exists, else the
    `shed_craze` entry a dormant or too-old shed is offered through."""
    target = _as_target(name)
    listed = app.call("rc.list")
    row = next((h for h in listed.get("hosts") or []
                if h.get("origin") == target or h.get("target") == target), None)
    if row is not None:
        return row
    return next((e for e in listed.get("shed_craze") or [] if e.get("origin") == target), None)


def _lane(app: TauriClient, op: str, host_id: str, shed: str = DESK, **extra) -> dict:
    return app.call(op, {"target": _as_target(shed), "session_id": host_id, **extra})


def _messages(app: TauriClient, host_id: str, shed: str = DESK) -> dict:
    return _lane(app, "lane.messages", host_id, shed)


def _texts(app: TauriClient, host_id: str, shed: str = DESK) -> list[str]:
    return [m.get("text") or "" for m in _messages(app, host_id, shed)["messages"]]


def _wait_unscaled(pred, timeout: float, what: str) -> None:
    """`wait_until` scales with `SHED_TAURI_TEST_TIMEOUT_SCALE`. A ceiling that
    has to sit under the 30 s dormant probe must stay a wall-clock deadline."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if pred():
                return
        except ShedError:
            pass
        time.sleep(0.1)
    raise AssertionError(f"timed out after {timeout}s (unscaled) waiting for {what}")


def _ready(app: TauriClient, host_id: str, shed: str = DESK) -> dict:
    _lane(app, "lane.open", host_id, shed)
    app.wait_until(lambda: _messages(app, host_id, shed)["generation"] >= 1, timeout=WAIT,
                   what=f"the seeded craze lane on {host_id}")
    return _messages(app, host_id, shed)


def _dump(app: TauriClient) -> dict | None:
    return app.call("lane.dump")["lane"]


def _panel(app: TauriClient, host_id: str, shed: str = DESK) -> dict:
    target = _as_target(shed)
    app.call("ui.show_lane", {"target": target, "session_id": host_id})
    app.wait_until(lambda: bool((d := _dump(app)) and d["session_id"] == host_id
                                and d.get("target") == target
                                and (d["generation"] >= 1 or d["error"])),
                   timeout=WAIT, what="the transcript panel to mount and report")
    return _dump(app)


def _unmount(app: TauriClient) -> None:
    app.call("ui.close_lane")
    app.wait_until(lambda: _dump(app) is None, timeout=20, what="the panel to unmount")


def _shot(app: TauriClient, name: str) -> None:
    if platform.system() == "Darwin":
        return
    png, w, h = app.screenshot(scale=1)
    assert png[:8] == PNG_MAGIC and w > 0 and h > 0
    if SHOTS:
        out = Path(SHOTS).expanduser()
        out.mkdir(parents=True, exist_ok=True)
        (out / name).write_bytes(png)


def _error(fn) -> ShedError:
    with pytest.raises(ShedError) as caught:
        fn()
    return caught.value


# ---------------------------------------------------------------------------
# (1) rows — this machine's hub, eager
# ---------------------------------------------------------------------------


def test_rows_from_a_fake_host_and_a_created_session(app, created):
    """**This machine's hub rows are rows** (plan 025 §3.6.3): the fake host's
    and a session the hub created, each `source: "craze"`, keyed by its hostId
    (P11), with the roster's own facts, and an `agent_lane` that names the kind
    and the hostId. The machine's craze is `live`."""
    fake = _row(app, FAKE_HOST)
    assert fake["kind"] == KIND and fake["source"] == "craze", fake
    assert fake["origin"] == TARGET and fake["origin_kind"] == "shed"
    assert fake["agent_lane"] == {"kind": KIND, "session_id": FAKE_HOST}
    assert fake["stale"] is False
    assert created["slug"] == created["agent_lane"]["session_id"]
    assert created["provider"] == "grok", created
    assert created["workdir"].endswith("/w"), created
    status = _status(app)
    assert status["craze"]["state"] == "live", status
    assert status["craze"]["create"] is True

    app.navigate("agents")
    app.wait_until(lambda: any(s.get("slug") == created["slug"]
                               for s in app.call("agents.dump")["sessions"]),
                   timeout=20, what="the Agents pane to render the craze rows")
    rendered = {s["slug"]: s for s in app.call("agents.dump")["sessions"]}
    assert rendered[FAKE_HOST]["source"] == "craze"
    _shot(app, "craze-rows.png")


def test_the_shed_dial_is_jailed(app, rig, desk):
    """**The shed dial is the jailed ladder** (plan 025 §3.6.1): every craze
    the app ran was the shed's wrapper, found with `PATH` exactly that jail's
    bin, and the roster attached with `bridge --hub --no-start`. The absolute
    rung under the shed's HOME was never run."""
    calls = rig.recorded()
    assert calls, "the app's craze dials ran the shed's craze"
    paths = {path for path, _ in calls}
    assert paths == {str(rig.path_dir)}, f"a dial ran with another PATH: {paths}"
    assert any("bridge --hub --no-start" in argv for _, argv in calls), calls
    assert not (desk.remote.root / "refused").exists()
    assert not desk.sentinel_log.exists()


def test_a_live_shed_roster_dials_no_start_and_probes_once(app, desk):
    """**A live shed's roster attaches with `--no-start`** (plan 032 §3.5):
    the shed was probed once, then the roster dialled `bridge --hub
    --no-start` — never a plain `bridge --hub`. A lane opened on its row
    dials the same way and asks no probe of its own."""
    recs = _craze_records(desk.remote, DESK)
    first = next((i for i, r in enumerate(recs) if _is_no_start(r.text)), None)
    assert first is not None, f"the roster dialled --no-start: {recs}"
    assert [_is_probe(r.text) for r in recs[:first]] == [True], \
        f"exactly one probe, then the roster's --no-start: {recs}"
    assert not any(_is_plain_bridge(r.text) for r in recs), f"a plain bridge --hub ran: {recs}"
    probes = sum(_is_probe(r.text) for r in recs)
    no_starts = sum(_is_no_start(r.text) for r in recs)
    args = {"target": TARGET, "session_id": FAKE_HOST}
    app.call("lane.open", args)
    try:
        app.wait_until(lambda: app.call("lane.messages", args)["generation"] >= 1,
                       timeout=WAIT, what="the seeded shed craze lane")
        recs = _craze_records(desk.remote, DESK)
        assert sum(_is_no_start(r.text) for r in recs) > no_starts, \
            f"the lane dialled --no-start: {recs}"
        assert sum(_is_probe(r.text) for r in recs) == probes, f"the lane asked no probe: {recs}"
        assert not any(_is_plain_bridge(r.text) for r in recs), recs
    finally:
        app.call("lane.close", args)


# ---------------------------------------------------------------------------
# (2) the lane
# ---------------------------------------------------------------------------


def test_the_lane_seeds_sends_and_echoes(app, created):
    """A craze lane opens by hostId with `kind: "craze"` and seeds the created
    session's transcript (its first prompt and the fake agent's echo); a send is
    echoed; the panel renders it, badge and all."""
    host = created["slug"]
    view = _ready(app, host)
    caps = view["capabilities"]
    assert caps["kind"] == KIND and caps["stop"] is True, caps
    app.wait_until(lambda: "echo: hello desk" in _texts(app, host), timeout=WAIT,
                   what="the first prompt's echo")
    _lane(app, "lane.send", host, text="again please")
    app.wait_until(lambda: "echo: again please" in _texts(app, host), timeout=WAIT,
                   what="the send's echo")
    panel = _panel(app, host)
    app.wait_until(lambda: any(r["text"] == "echo: again please" for r in _dump(app)["rows"]),
                   timeout=WAIT, what="the panel to render the echo")
    panel = _dump(app)
    assert panel["kind"] == KIND and panel["target"] == TARGET
    assert panel["stop"] == {"confirming": False}, "a hub-created session offers Stop"
    _shot(app, "craze-lane.png")
    _unmount(app)


def test_the_lane_address_is_the_shed_and_the_session(app, created):
    """**A lane is the shed plus the session** (plan 025 §3.6.4, shed-only):
    a missing target is refused, and a stray kind is ignored — the craze lane
    still opens."""
    host = created["slug"]
    missing = _error(lambda: app.call("lane.open", {"session_id": host}))
    assert missing.code == "bad_request", missing
    app.call("lane.open", {"target": TARGET, "kind": "opencode", "session_id": host})
    app.wait_until(lambda: _messages(app, host)["generation"] >= 1
                   and _messages(app, host)["capabilities"]["kind"] == KIND,
                   timeout=WAIT, what="the craze lane, opened despite a stray kind")
    app.call("lane.close", {"target": TARGET, "session_id": host})


def test_asks_are_answered_through_the_lane(app, rig):
    """A permission, a question and a plan raised by the fake host reach the
    panel as cards and are answered through `lane.answer` — by option id, by
    label, and by the plan's synthesized `accept`."""
    host = FAKE_HOST
    _ready(app, host)
    _panel(app, host)
    rig.op(app.fake_host, {"name": "permission", "id": "perm-1", "tool": "Shell",
                           "options": [{"optionId": "allow", "name": "Allow", "kind": "allow_once"},
                                       {"optionId": "deny", "name": "Deny", "kind": "reject_once"}]})
    app.wait_until(lambda: any(c["id"] == "perm-1" for c in _dump(app)["approvals"]),
                   timeout=WAIT, what="the permission card")
    card = next(c for c in _dump(app)["approvals"] if c["id"] == "perm-1")
    assert [o["id"] for o in card["options"]] == ["allow", "deny"], card
    _shot(app, "craze-permission.png")
    _lane(app, "lane.answer", host, approval_id="perm-1", answer={"choice": "deny"})
    app.wait_until(lambda: not _lane(app, "lane.approvals", host)["approvals"], timeout=WAIT,
                   what="the permission resolved")

    rig.op(app.fake_host, {"name": "question", "id": "q-1", "title": "Pick", "questions": [
        {"id": "lang", "prompt": "Which language?",
         "options": [{"id": "rs", "label": "Rust"}, {"id": "go", "label": "Go"}]}]})
    app.wait_until(lambda: any(c["id"] == "q-1" for c in _dump(app)["approvals"]),
                   timeout=WAIT, what="the question card")
    _lane(app, "lane.answer", host, approval_id="q-1", answer={"question": [["Rust"]]})
    app.wait_until(lambda: "? Which language? → Rust" in _texts(app, host), timeout=WAIT,
                   what="the question's note")

    rig.op(app.fake_host, {"name": "plan", "id": "plan-1", "planName": "Refactor",
                           "overview": "Split it", "plan": "1. split"})
    app.wait_until(lambda: any(a["id"] == "plan-1"
                               for a in _lane(app, "lane.approvals", host)["approvals"]),
                   timeout=WAIT, what="the plan approval")
    _lane(app, "lane.answer", host, approval_id="plan-1", answer={"choice": "accept"})
    app.wait_until(lambda: "plan Refactor → accepted" in _texts(app, host), timeout=WAIT,
                   what="the plan's note")
    _unmount(app)


def test_cancel_ends_a_running_turn(app, rig):
    """Cancel on a WORKING session ends its turn (the fake host holds the turn
    open, `hang_next`); on an idle one craze answers `not_accepting`."""
    host = FAKE_HOST
    _ready(app, host)
    idle = _error(lambda: _lane(app, "lane.cancel", host))
    assert idle.code == "not_accepting", idle
    rig.op(app.fake_host, {"name": "hang_next"})
    _lane(app, "lane.send", host, text="a long one")
    app.wait_until(lambda: _messages(app, host)["activity"] == "working", timeout=WAIT,
                   what="the turn to be running")
    _lane(app, "lane.cancel", host)
    app.wait_until(lambda: _messages(app, host)["activity"] != "working", timeout=WAIT,
                   what="the cancelled turn to end")


def test_stop_ends_the_session_and_its_row(app, created):
    """`lane.stop` ends the SESSION: the row leaves the roster, and the lane —
    which outlives its row by a grace (plan 032 §3.1) — ends with the
    session's own `session_closed`: `ended` and `finished`, still readable
    (never `no_lane`), and a verb after it is refused `lane_ended`. (A 0.2.0
    host drops its row ahead of its last events; plan 025's desktop retired
    the lane with the row and the panel froze.)"""
    host = created["slug"]
    _ready(app, host)
    _lane(app, "lane.stop", host)
    app.wait_until(lambda: _row(app, host) is None, timeout=WAIT,
                   what="the stopped session's row to leave")
    app.wait_until(lambda: _messages(app, host)["finished"], timeout=WAIT,
                   what="the stopped session's lane to end")
    view = _messages(app, host)
    assert view["ended"] is True and view["stale"] == "session_closed", view
    refused = _error(lambda: _lane(app, "lane.send", host, text="after the end"))
    assert refused.code == "lane_ended", refused


def test_a_lane_outlives_its_stopping_row_and_ends_visibly(app, rig, request):
    """**A craze lane outlives its row by a grace, then ends VISIBLY** (plan 032
    §3.1, the Stop freeze; §7 W1 e2e 1). A fake host's turn is running, and
    `mark_stopping` makes the hub drop its row on its next round — ahead of
    the session's last events, exactly as a 0.2.0 host's stop does. The lane
    keeps its own connection: the late text and the turn's end still land on
    it, the host then quits, and the lane ENDS — `finished`, with a final
    reason — instead of freezing on its last frame. No read fails `no_lane`
    at any point, a send is refused `lane_ended`, and the panel shows the
    ended banner with its composer disabled.

    The fake host's `quit` sends no `session_closed` (PC14a), so the final
    reason is the lane's redial finding no such session (`unknown_session`)
    or the grace running out (`session_gone`); `session_closed` itself is
    `test_stop_ends_the_session_and_its_row`'s, through a real `craze serve`."""
    host = rig.fake_host(RACE_HOST, RACE_SESSION)
    # Every fake host has the same provider session, so a racing host left
    # listed by a failure here would make the fold cell's tab claimed twice
    # (and never folded): it quits whatever becomes of this cell.
    request.addfinalizer(lambda: _quit_fake_host(host))
    app.wait_until(lambda: _row(app, RACE_HOST) is not None, timeout=WAIT,
                   what="the racing fake host's row")
    _ready(app, RACE_HOST)
    _panel(app, RACE_HOST)
    rig.op(host, {"name": "hang_next"})
    _lane(app, "lane.send", RACE_HOST, text="the last turn")
    try:
        app.wait_until(lambda: _messages(app, RACE_HOST)["activity"] == "working",
                       timeout=WAIT, what="the last turn to be running")
    except Timeout as e:
        # An "echo:" reply in it is a turn that ran to its end: the hang missed it.
        raise AssertionError(f"the last turn never ran: {_messages(app, RACE_HOST)}") from e

    rig.op(host, {"name": "mark_stopping"})
    app.wait_until(lambda: _row(app, RACE_HOST) is None, timeout=WAIT,
                   what="the stopping host's row to leave the roster")
    view = _messages(app, RACE_HOST)
    assert view["finished"] is False, f"a departing lane is not over yet: {view}"
    late = "late words after the row left"
    rig.op(host, {"name": "text", "text": late})
    rig.op(host, {"name": "end"})
    app.wait_until(lambda: any(late in t for t in _texts(app, RACE_HOST)),
                   timeout=WAIT, what="the late text to land on the departing lane")
    rig.op(host, {"name": "quit"})
    host.wait(timeout=10)

    app.wait_until(lambda: _messages(app, RACE_HOST)["finished"], timeout=WAIT,
                   what="the lane to end with a final reason")
    view = _messages(app, RACE_HOST)
    assert view["ended"] is True, view
    assert view["stale"] in ("unknown_session", "session_gone"), view
    assert any(late in t for t in _texts(app, RACE_HOST)), "the transcript stays"
    assert _lane(app, "lane.approvals", RACE_HOST)["approvals"] == []
    refused = _error(lambda: _lane(app, "lane.send", RACE_HOST, text="anyone there?"))
    assert refused.code == "lane_ended", refused
    app.wait_until(lambda: bool((d := _dump(app)) and d["finished"]), timeout=20,
                   what="the panel to render the ended lane")
    panel = _dump(app)
    assert panel["ended"] is True and panel["composer_disabled"] is True, panel
    assert panel["can_cancel"] is False, panel
    assert panel["stale"] == view["stale"], panel
    _shot(app, "craze-lane-ended.png")
    _unmount(app)


def _quit_fake_host(host: subprocess.Popen) -> None:
    """`quit` a fake host that still runs (a cell that failed before its own),
    killed if it does not exit."""
    if host.poll() is not None:
        return
    try:
        _fake_host_op(host, {"name": "quit"})
        host.wait(timeout=10)
    except (BrokenPipeError, OSError, subprocess.TimeoutExpired):
        host.kill()
        host.wait()


def test_a_fake_host_op_returns_only_once_the_host_ran_it(bins):
    """**CONTROL for the op barrier** ([`_fake_host_op`]): an op written to a
    STOPPED fake host (a starved one, as on a loaded CI runner) has not run, so
    the harness must not go on as if it had — the call returns only after the
    host is let run again. Without the barrier the write alone returns at once,
    and the stop-race cell's prompt could overtake its `hang_next`."""
    root = Path(tempfile.mkdtemp(prefix="shco-", dir="/tmp")).resolve()
    proc = _fake_host_process(
        [str(bins / "craze-fake-host"), "--socket", str(root / "h.sock")],
        env={"PATH": "/usr/bin:/bin", "HOME": str(root)}, cwd=root)
    returned = threading.Event()
    flushed = threading.Event()
    failed: list[BaseException] = []

    class _FlushSignal:
        """The host's stdin, signalling once the op is flushed to the pipe, so
        the negative check below starts only after the write it must not trust."""

        def __init__(self, stream):
            self._stream = stream

        def write(self, data: bytes) -> int:
            return self._stream.write(data)

        def flush(self) -> None:
            self._stream.flush()
            flushed.set()

    proc.stdin = _FlushSignal(proc.stdin)

    def run() -> None:
        try:
            _fake_host_op(proc, {"name": "hang_next"})
            returned.set()
        except BaseException as e:  # noqa: BLE001 - reported by the cell
            failed.append(e)

    try:
        os.kill(proc.pid, signal.SIGSTOP)
        try:
            threading.Thread(target=run, daemon=True).start()
            assert flushed.wait(scaled_timeout(WAIT)), f"the op was never written: {failed}"
            # A bounded NEGATIVE check, begun after the write: nothing can make
            # it return while the host is stopped.
            assert not returned.wait(1.0), "an op returned while the fake host was stopped"
        finally:
            os.kill(proc.pid, signal.SIGCONT)
        assert returned.wait(scaled_timeout(WAIT)), f"the op never returned: {failed}"
    finally:
        _quit_fake_host(proc)
        shutil.rmtree(root, ignore_errors=True)


# ---------------------------------------------------------------------------
# (2b) the create sheet and Open in terminal (plan 025 §3.6.6, §3.8 — C10)
# ---------------------------------------------------------------------------

#: What the C10 cells hand on: the session the sheet created (Open in
#: terminal's subject).
C10: dict[str, str] = {}


def _sheet(app: TauriClient) -> dict | None:
    return app.call("craze_create.dump")["craze_create"]


def _open_sheet(app: TauriClient, shed: str = DESK) -> dict:
    """`ui.show_craze_create`, then the sheet's options read (or failed) — and,
    on an idle sheet, its provider settled: the preselection is an effect of
    the render that shows the options, so one dump can land between the two."""
    target = _as_target(shed)
    app.call("ui.show_craze_create", {"target": target})

    def settled() -> bool:
        d = _sheet(app)
        if not (d and d.get("target") == target and d["state"] != "loading"):
            return False
        return (d["state"] != "idle" or d["preselected"] is None
                or any(p["selected"] for p in d["providers"]))

    app.wait_until(settled, timeout=WAIT, what=f"the create sheet on {target} to read its options")
    return _sheet(app)


def _close_sheet(app: TauriClient) -> None:
    app.call("ui.close_craze_create")
    app.wait_until(lambda: _sheet(app) is None, timeout=20, what="the create sheet to close")


def _fill(app: TauriClient, **fill) -> dict:
    """Fill the sheet (test-mode door) and wait until it SHOWS what was typed."""
    app.call("ui.fill_craze_create", fill)
    labels = {"cwd": "Directory", "title": "Name", "prompt": "First prompt"}

    def shown() -> bool:
        d = _sheet(app) or {}
        return all(d.get("values", {}).get(labels[k]) == v for k, v in fill.items() if k in labels)

    app.wait_until(shown, timeout=20, what=f"the sheet to show {fill}")
    return _sheet(app)


def _submit_when_ready(app: TauriClient) -> None:
    app.wait_until(lambda: bool((d := _sheet(app)) and d["create_enabled"]), timeout=20,
                   what="the sheet's primary button to be enabled")
    app.call("ui.submit_craze_create")


def _rows_in(app: TauriClient, cwd: Path) -> list[dict]:
    return [r for r in _rows(app) if r.get("source") == "craze" and r.get("workdir") == str(cwd)]


def _exactly_one_session_in(app: TauriClient, cwd: Path) -> dict:
    """The one craze session in `cwd` — waited for, then given a moment for a
    second (which must never come) to be listed too."""
    app.wait_until(lambda: len(_rows_in(app, cwd)) >= 1, timeout=WAIT,
                   what=f"the session in {cwd} to be listed")
    time.sleep(scaled_timeout(2.0))
    rows = _rows_in(app, cwd)
    assert len(rows) == 1, f"exactly one session in {cwd}: {rows}"
    return rows[0]


def test_the_sheet_renders_crazes_options_in_order(app, created, rig):
    """**The create sheet** (plan 025 §3.8) renders craze's own createOptions,
    in craze's order: cursor UNAVAILABLE (no cursor-agent on the rig's PATH),
    claude UNAVAILABLE (craze 0.4.0's fourth provider, no adapter on the rig's
    PATH), antigravity UNAVAILABLE (craze 0.5.0's fifth, no `agy` on the rig's
    PATH) and native NEEDS_SETUP (no key) all dimmed, each with craze's reason and
    fix, and NOT selectable — a click on one is refused; grok ready and
    preselected as craze's default. The recent directories are craze's (the
    created session's), one tap each."""
    d = _open_sheet(app)
    assert d["state"] == "idle", d
    assert [p["id"] for p in d["providers"]] == ["cursor", "grok", "claude", "antigravity", "native"], d["providers"]
    cursor, grok, claude, antigravity, native = d["providers"]
    assert cursor["state"] == "unavailable" and cursor["dimmed"] is True, cursor
    assert cursor["reason"] == "cursor-agent not found on PATH", cursor
    assert "install cursor-agent" in (cursor["fix"] or ""), cursor
    assert claude["state"] == "unavailable" and claude["dimmed"] is True, claude
    assert antigravity["state"] == "unavailable" and antigravity["dimmed"] is True, antigravity
    assert antigravity["reason"] == "agy not found on PATH", antigravity
    assert native["state"] == "needs_setup" and native["dimmed"] is True, native
    assert native["reason"] and native["fix"], native
    assert grok["dimmed"] is False and grok["selected"] is True, grok
    assert d["preselected"] == "grok" == d["default_provider"], d
    assert not any(p["selected"] for p in (cursor, claude, antigravity, native))

    # A dimmed provider refuses the click (the prompt, typed in the same fill,
    # proves the click was delivered before it).
    d = _fill(app, provider="cursor", prompt="probe")
    assert [p["id"] for p in d["providers"] if p["selected"]] == ["grok"], d["providers"]
    _fill(app, prompt="")

    recent = d["recent_dirs"]
    assert str(rig.work) in recent, f"the created session's directory is a recent one: {recent}"
    d = _fill(app, cwd="")
    app.call("ui.fill_craze_create", {"recent": recent.index(str(rig.work))})
    app.wait_until(lambda: (_sheet(app) or {}).get("values", {}).get("Directory") == str(rig.work),
                   timeout=20, what="the recent directory tapped into the field")
    assert _sheet(app)["create_enabled"] is True
    _shot(app, "craze-create-sheet.png")
    _close_sheet(app)


def test_a_create_from_the_sheet_opens_its_transcript_at_once(app, rig):
    """**Create, then the transcript at once** (plan 025 §3.8, §3.6.4): a
    provider, a fresh directory and a first prompt; Create closes the sheet and
    opens the new session's transcript straight away — the row was folded in
    on the create's own answer — and it shows the prompt and the fake agent's
    echo, and its header says the session runs tools without asking. Exactly
    one session runs there."""
    cwd = _mkdir_0700(rig.root / "w-sheet")
    rig.switch("proxy", True)
    before = len(rig.creates())
    _open_sheet(app)
    _fill(app, cwd=str(cwd), prompt="hello sheet")
    _shot(app, "craze-create-filled.png")
    _submit_when_ready(app)
    app.wait_until(lambda: _sheet(app) is None, timeout=WAIT, what="the sheet to close on Created")
    app.wait_until(lambda: bool((lane := _dump(app)) and lane.get("target") == TARGET
                                and any(r["text"] == "echo: hello sheet" for r in lane["rows"])),
                   timeout=WAIT, what="the new session's transcript, with its first prompt's echo")
    lane = _dump(app)
    host = lane["session_id"]
    assert any(r["text"] == "hello sheet" for r in lane["rows"]), lane["rows"]
    # A sheet-created session runs bypass, and the panel it opened says so —
    # from the LIVE session row (`lane.messages`' `session`, which carries the
    # attach info document's `permissionMode`), never only from the row it was
    # opened with: that can be the create's own, with no permission mode, and
    # `lane.open` re-answers it for as long as the panel stays open (plan 025
    # §3.6.5; live leg 1). Which row the open got is a race this cell cannot
    # pin: the header rule is pinned by `crazeRows.test.mjs`'s REGRESSION, the
    # backend half by `lane.rs`'s `a_craze_lanes_permission_mode_arrives_on_
    # lane_messages_not_lane_open`.
    live = _messages(app, host)["session"]
    assert live and live["permission_mode"] == "bypass", live
    app.wait_until(lambda: (_dump(app) or {}).get("permission") == "runs tools without asking",
                   timeout=WAIT, what="the open panel's permission line, from the live row")
    row = _exactly_one_session_in(app, cwd)
    assert row["slug"] == host and row["provider"] == "grok", row
    sent = rig.creates()[before:]
    assert len(sent) == 1 and sent[0]["dropped"] is False, sent
    rig.switch("proxy", False)
    _shot(app, "craze-create-transcript.png")
    _unmount(app)
    C10["host"] = host


def test_an_unknown_outcome_is_retried_under_the_same_id(app, rig):
    """**An unknown outcome never makes a second session** (plan 025 §3.8): the
    bridge carrying the create is cut once the hub has it — and so is the
    source's one automatic retry, under the SAME requestId — so the sheet says
    the outcome is unknown and HOLDS that id. "Try again" resumes it: the same
    id a third time, craze answers with the session the first one started, and
    exactly one session runs."""
    cwd = _mkdir_0700(rig.root / "w-unknown")
    rig.switch("proxy", True)
    rig.switch("drop-creates", True)
    before = len(rig.creates())
    try:
        _open_sheet(app)
        _fill(app, cwd=str(cwd), prompt="")
        _submit_when_ready(app)
        try:
            app.wait_until(lambda: (_sheet(app) or {}).get("state") == "unknown", timeout=WAIT,
                           what="the sheet to report an unknown outcome")
        except Exception as e:
            raise AssertionError(f"{e}: sheet={_sheet(app)} creates={rig.creates()}") from e
    finally:
        rig.switch("drop-creates", False)
    d = _sheet(app)
    held = d["request_id"]
    assert held and held.startswith("shed-"), d
    assert d["primary"] == "Try again", d
    assert "check the session list" in d["rendered"], d["rendered"]
    assert d["error"]["code"] == "outcome_unknown", d["error"]
    sent = rig.creates()[before:]
    assert [c["requestId"] for c in sent] == [held, held], f"the source's own retry, same id: {sent}"
    assert all(c["dropped"] for c in sent), sent
    _shot(app, "craze-create-unknown.png")

    app.call("ui.submit_craze_create")  # Try again
    app.wait_until(lambda: _sheet(app) is None, timeout=WAIT, what="the sheet to close on Created")
    sent = rig.creates()[before:]
    assert [c["requestId"] for c in sent] == [held, held, held], f"Try again resumed the same request: {sent}"
    assert sent[-1]["dropped"] is False
    rig.switch("proxy", False)
    _exactly_one_session_in(app, cwd)
    _unmount(app)


def _lose_a_create(app: TauriClient, rig: CrazeEnv, cwd: Path) -> tuple[str, str, int]:
    """Submit a create in `cwd` whose answer is LOST (the `drop-creates` seam:
    the hub has it, the bridge is cut — and so is the source's one automatic
    retry), wait for the sheet to say the outcome is unknown, and for the
    session the hub started to be listed. Answers the held request id, that
    session's hostId, and where `rig.creates()` stood before the submit. The
    `proxy` switch is left ON (the caller logs its retries through it)."""
    rig.switch("proxy", True)
    rig.switch("drop-creates", True)
    before = len(rig.creates())
    try:
        _open_sheet(app)
        _fill(app, cwd=str(cwd), prompt="")
        _submit_when_ready(app)
        try:
            app.wait_until(lambda: (_sheet(app) or {}).get("state") == "unknown", timeout=WAIT,
                           what="the sheet to report an unknown outcome")
        except Exception as e:
            raise AssertionError(f"{e}: sheet={_sheet(app)} creates={rig.creates()}") from e
    finally:
        rig.switch("drop-creates", False)
    held = _sheet(app)["request_id"]
    assert held and held.startswith("shed-"), _sheet(app)
    sent = rig.creates()[before:]
    assert [c["requestId"] for c in sent] == [held, held], f"the source's own retry, same id: {sent}"
    app.wait_until(lambda: len(_rows_in(app, cwd)) == 1, timeout=WAIT,
                   what=f"the session the lost create started, in {cwd}")
    return held, _rows_in(app, cwd)[0]["slug"], before


def test_an_unknown_outcome_survives_its_provider_going_non_ready(app, rig):
    """**A held request id survives a re-read** (plan 026 §3.1, shed#401): after
    an unknown outcome, the create's provider goes non-ready (grok's agent no
    longer configured) and the sheet is closed and re-opened, so its options
    are read afresh. The held provider stays SELECTED (dimmed), the id is the
    same, and "Try again" works — readiness does not gate a replay, because
    craze answers a held id regardless. Pressed with grok STILL non-ready, it
    re-sends that id and craze answers with the session the first create
    started: its transcript opens, and exactly one session runs there."""
    cwd = _mkdir_0700(rig.root / "w-held-dimmed")
    held, host, before = _lose_a_create(app, rig, cwd)
    try:
        rig.set_agents()  # no [agents] at all: grok is not found, not ready
        _close_sheet(app)
        d = _open_sheet(app)
        grok = next((p for p in d["providers"] if p["id"] == "grok"), None)
        assert grok and grok["dimmed"] is True and grok["state"] != "ready", d["providers"]
        assert not any(p["dimmed"] is False for p in d["providers"]), \
            f"no provider is ready now: {d['providers']}"
        assert d["state"] == "unknown", d
        assert d["request_id"] == held, f"the same id after the re-read: {d}"
        assert [p["id"] for p in d["providers"] if p["selected"]] == ["grok"], d["providers"]
        assert d["primary"] == "Try again", d
        assert d["create_enabled"] is True, d
        assert "Changing the form starts a new request instead." in (d["note"] or ""), d["note"]
        assert "no provider is ready" not in (d["note"] or ""), d["note"]
        assert "held for the retry" in d["rendered"], d["rendered"]
        _shot(app, "craze-create-held-dimmed.png")

        _submit_when_ready(app)  # Try again, grok still not ready
        app.wait_until(lambda: _sheet(app) is None, timeout=WAIT, what="the sheet to close on Created")
        app.wait_until(lambda: (_dump(app) or {}).get("session_id") == host, timeout=WAIT,
                       what=f"the transcript of the ORIGINAL session {host}")
    finally:
        rig.set_grok(rig.grok_echo)
        rig.switch("proxy", False)
    sent = rig.creates()[before:]
    assert [c["requestId"] for c in sent] == [held, held, held], f"one id throughout: {sent}"
    assert sent[-1]["dropped"] is False, sent
    row = _exactly_one_session_in(app, cwd)
    assert row["slug"] == host, row
    _unmount(app)


def test_a_failed_manual_retry_keeps_the_held_id(app, rig):
    """**A held request id survives a failed retry** (plan 026 §3.1): after an
    unknown outcome, "Try again" is pressed while every NEW bridge refuses the
    connection — the retry never reaches craze, which says nothing about the
    request — so the sheet stays unknown, holding the SAME id (a definite error
    here would end it, and the next press would start a second session). With
    the bridges back, "Try again" re-sends that id and craze answers with the
    original session: one session, its hostId."""
    cwd = _mkdir_0700(rig.root / "w-held-refused")
    held, host, before = _lose_a_create(app, rig, cwd)
    refused_before = len(rig.refused())
    rig.switch("refuse-dials", True)
    try:
        _submit_when_ready(app)  # Try again, into a refused dial
        app.wait_until(
            lambda: "refused the connection" in (((_sheet(app) or {}).get("error") or {}).get("message") or ""),
            timeout=WAIT, what="the failed retry to settle")
        d = _sheet(app)
        assert d["state"] == "unknown", f"a retry that never reached craze is still unknown: {d}"
        assert d["request_id"] == held, f"the SAME id held: {d}"
        assert d["error"]["code"] == "outcome_unknown", d["error"]
        assert d["primary"] == "Try again" and d["create_enabled"] is True, d
        assert len(rig.refused()) - refused_before == 2, \
            f"the held attempt and its one retry, both refused: {rig.refused()}"
        assert len(rig.creates()) - before == 2, f"no create reached the hub: {rig.creates()[before:]}"
        _shot(app, "craze-create-held-refused.png")
    finally:
        rig.switch("refuse-dials", False)

    try:
        _submit_when_ready(app)  # Try again, the bridges back
        app.wait_until(lambda: _sheet(app) is None, timeout=WAIT, what="the sheet to close on Created")
        app.wait_until(lambda: (_dump(app) or {}).get("session_id") == host, timeout=WAIT,
                       what=f"the transcript of the ORIGINAL session {host}")
    finally:
        rig.switch("proxy", False)
    sent = rig.creates()[before:]
    assert [c["requestId"] for c in sent] == [held, held, held], f"one id throughout: {sent}"
    row = _exactly_one_session_in(app, cwd)
    assert row["slug"] == host, row
    _unmount(app)


def test_a_start_failure_shows_crazes_cause_and_try_again_mints_a_new_id(app, rig):
    """**A definite failure** (plan 025 §3.8): grok's agent dies at its start
    (`[agents]` → the fake's `exit-two-lines`), and the sheet shows craze's
    cause VERBATIM — the agent's two stderr lines — with the typed form intact
    and NO id held (craze would replay that failure under it). With the config
    fixed, "Try again" sends a NEW id, and one session results."""
    cwd = _mkdir_0700(rig.root / "w-fail")
    failing = _write_exec(rig.root / "grok-fail-agent",
                          f"#!/bin/sh\nexec '{rig.real / 'craze-fake-agent'}' -script exit-two-lines \"$@\"\n")
    rig.set_grok(failing)
    rig.switch("proxy", True)
    before = len(rig.creates())
    try:
        _open_sheet(app)
        _fill(app, cwd=str(cwd), prompt="this one will not start")
        _submit_when_ready(app)
        app.wait_until(lambda: (_sheet(app) or {}).get("state") == "refused", timeout=WAIT,
                       what="the start failure")
    finally:
        rig.set_grok(rig.grok_echo)
    d = _sheet(app)
    assert d["error"]["code"] == "failed", d["error"]
    assert "KEYCHAIN LOCKED" in d["cause"] and "Run unlock and retry." in d["cause"], d["cause"]
    assert d["cause"] == d["error"]["message"], "craze's cause, verbatim"
    assert d["request_id"] is None, "a definite answer ends the id's life"
    assert d["primary"] == "Try again"
    # "Name" is the optional title field (plan 029 D14), shown on this hub.
    assert d["values"] == {"Directory": str(cwd), "Name": "", "First prompt": "this one will not start"}, \
        d["values"]
    app.wait_until(lambda: not _rows_in(app, cwd), timeout=WAIT,
                   what="the failed start to leave no session")
    _shot(app, "craze-create-start-failed.png")

    app.call("ui.submit_craze_create")  # Try again, the config fixed
    app.wait_until(lambda: _sheet(app) is None, timeout=WAIT, what="the sheet to close on Created")
    sent = rig.creates()[before:]
    assert len(sent) == 2, sent
    assert sent[1]["requestId"] != sent[0]["requestId"], f"a NEW id after a definite failure: {sent}"
    rig.switch("proxy", False)
    _exactly_one_session_in(app, cwd)
    _unmount(app)


def test_the_typed_form_survives_the_machine_going_offline(app, rig):
    """**No state clears the typed form** (plan 025 §3.8): with the sheet open
    and filled, the shed's craze goes OFFLINE under it (its hub stopped, and
    craze unreachable for a while) — the sheet says so and disables Create, and
    keeps every typed character. A shed dial is attach-only, so the harness
    starts the hub again; once the app reattaches, the note goes and Create
    works again, the form as it was."""
    _open_sheet(app)
    typed = {"cwd": "/typed/before/the/outage", "prompt": "kept\nacross the outage"}
    _fill(app, **typed)
    rig.switch("outage", True)
    try:
        rig.sigterm_hub()
        app.wait_until(lambda: "offline" in ((_sheet(app) or {}).get("note") or ""), timeout=WAIT,
                       what="the sheet's offline note")
        d = _sheet(app)
        assert d["create_enabled"] is False, d
        # Offline, no hub says it takes a title: no Name field (none typed).
        assert d["values"] == {"Directory": typed["cwd"], "First prompt": typed["prompt"]}, d["values"]
        assert d["title_field"] is False, d
        assert [p["id"] for p in d["providers"] if p["selected"]] == ["grok"]
        _shot(app, "craze-create-offline.png")
    finally:
        # The harness's own bridge, not the wrapper: it starts the hub while
        # the app's dials are still refused, then the app is allowed to attach.
        holder = rig.bridge()
        assert holder.call("hello", HELLO)["endpoint"]["kind"] == "hub"
        rig.switch("outage", False)
    app.wait_until(lambda: (_status(app) or {}).get("craze", {}).get("state") == "live",
                   timeout=WAIT * 2, what="the shed's craze back")
    app.wait_until(lambda: (_sheet(app) or {}).get("note") is None, timeout=WAIT,
                   what="the offline note gone")
    d = _sheet(app)
    # Back live, the hub takes a title again: its Name field is back (empty).
    assert d["values"] == {"Directory": typed["cwd"], "Name": "", "First prompt": typed["prompt"]}, d["values"]
    assert d["create_enabled"] is True, d
    _fill(app, cwd="", prompt="")
    _close_sheet(app)


def test_open_in_terminal_attaches_a_tab_across_roost_snapshots(app, roost):
    """**Open in terminal** (plan 025 §3.6.6) on the headless session the sheet
    created: a roost `tab.open` whose argv is the `sh -c` ladder running
    `craze attach --session '<hostId>'` — it RUNS exactly that, through a real
    `sh` and a stub craze at the ladder's first rung — and whose cwd is the
    session's workspace. The row shows that tab, and still does after a full
    roost resync (roost reports the tab unowned; the app's own map keeps it);
    End tab on it only detaches — the session runs on."""
    host = C10.get("host")
    assert host, "the sheet's session (test_a_create_from_the_sheet_opens_its_transcript_at_once)"
    row = _row(app, host)
    assert row and "tab_id" not in row, row
    opens = len(roost.opens)
    out = app.call("craze.open_terminal", {"target": TARGET, "session_id": host})
    assert len(roost.opens) == opens + 1, "one tab.open reached roost"
    call = roost.opens[-1]
    assert call["argv"] == out["argv"], (call, out)
    assert call["argv"][:2] == ["sh", "-c"], call["argv"]
    assert f"attach --session '{host}'" in call["argv"][2], call["argv"][2]
    assert call["cwd"] == row["workdir"], (call, row)
    # What it runs: the first rung ($HOME/.local/bin) is a stub that records.
    stub_home = Path(tempfile.mkdtemp(prefix="shcz-attach-", dir="/tmp")).resolve()
    try:
        record = stub_home / "argv"
        _write_exec(stub_home / ".local" / "bin" / "craze",
                    f"#!/bin/sh\nprintf '%s\\n' \"$*\" > '{record}'\n")
        subprocess.run(call["argv"], env={"HOME": str(stub_home), "PATH": "/usr/bin:/bin"},
                       check=True, timeout=10)
        assert record.read_text().strip() == f"attach --session {host}"
    finally:
        shutil.rmtree(stub_home, ignore_errors=True)

    tab = out["tab_id"]
    app.wait_until(lambda: (_row(app, host) or {}).get("tab_id") == tab, timeout=WAIT,
                   what="the row to show its tab")
    lists = roost.tab_list_calls
    roost.end_stream()
    app.wait_until(lambda: roost.tab_list_calls > lists, timeout=WAIT, what="roost's resync")
    deadline = time.monotonic() + scaled_timeout(1.5)
    while time.monotonic() < deadline:
        assert (_row(app, host) or {}).get("tab_id") == tab, "the row keeps its tab across a roost snapshot"
        time.sleep(0.1)
    app.navigate("agents")
    _shot(app, "craze-open-terminal.png")
    assert _row(app, host) is not None, "the session runs on, on the shed"
    # Closing the roost tab only detaches: the attached id clears and the
    # craze session stays live.
    roost.close_tab(int(tab))
    app.wait_until(lambda: (row := _row(app, host)) is not None and "tab_id" not in row,
                   timeout=WAIT, what="closing the roost tab to clear the attached id")
    assert _row(app, host)["source"] == "craze"
    assert _status(app)["craze"]["state"] == "live"


# ---------------------------------------------------------------------------
# (2b') the sheet's Resume mode (plan 032 §3.4 — C5)
# ---------------------------------------------------------------------------

#: The saved sessions these cells seed (craze ids, as craze mints them): one
#: that resumes, and one whose directory never existed — still LISTED (craze
#: stats no workspace when it lists), refused `not_resumable` when reopened.
SAVED_ID = "0192f0aa-6666-7000-8000-00000000desk"
GONE_ID = "0192f0aa-6666-7000-8000-00000000gone"
#: What the fake agent's `grok-load` replays on every `session/load` — the
#: resumed transcript's proof (craze's reopen recipe, and shed-craze's).
REPLAYED = "the workspace holds main.py and README.md"
RESUMING = "Resuming… (this can take a few minutes)"


def _saved_row(craze_id: str, provider_session: str, cwd: Path, title: str, updated_at: str) -> dict:
    """One row of craze's session index (`sessions.jsonl`) as craze writes it —
    craze's reopen recipe's shape (`shed_craze::testing::saved_index_row`): a
    grok session run in `cwd`."""
    return {"sessionId": provider_session, "provider": "grok", "cwd": str(cwd), "title": title,
            "pinned": False, "createdAt": "2026-10-12T09:00:00Z", "updatedAt": updated_at,
            "crazeId": craze_id}


def _seed_saved(rig: CrazeEnv, *rows: dict) -> None:
    """Add `rows` to the rig's session index the way craze's own writer does
    (`sessions.Store.Upsert`): under its lock file, flock'd, the index read
    whole and replaced by an atomic rename — so a row the running hub writes
    at the same moment is never lost, nor ours. The hub reads the index afresh
    on every `sessions.saved` and `session.reopen`, so the shared rig needs no
    new hub (craze's recipe seeds before its hub starts only because it has
    none yet). A repeated row is harmless: craze keeps the last per key."""
    import fcntl

    index = rig.craze_home / "sessions.jsonl"
    with open(f"{index}.lock", "a+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            text = index.read_text() if index.exists() else ""
            if text and not text.endswith("\n"):
                text += "\n"
            text += "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)
            tmp = rig.craze_home / "sessions.jsonl.shedtest"
            tmp.write_text(text)
            tmp.chmod(0o600)
            os.replace(tmp, index)
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def _choose_resume(app: TauriClient) -> dict:
    """Choose Resume (test-mode door, the control's own gate) and wait for the
    saved list it reads on that first choice."""
    app.call("ui.choose_craze_mode", {"mode": "resume"})
    app.wait_until(lambda: bool((d := _sheet(app)) and d["mode"] == "resume"
                                and (d["saved"] or {}).get("state") in ("ready", "failed")),
                   timeout=WAIT, what="the Resume half's saved list")
    return _sheet(app)


def _saved_of(d: dict | None, saved_id: str) -> dict | None:
    """The rendered saved row `saved_id` in a `craze_create.dump`, if listed."""
    rows = ((d or {}).get("saved") or {}).get("rows", [])
    return next((r for r in rows if r["id"] == saved_id), None)


def _resuming(d: dict | None) -> bool:
    """Whether a `craze_create.dump` shows a reopen running."""
    return any(r["state"] == "resuming" for r in ((d or {}).get("saved") or {}).get("rows", []))


def _settle_reopens(app: TauriClient, rig: CrazeEnv, sent: int, replied: int) -> None:
    """Settle every reopen a FAILING Resume cell left outstanding, and close
    what it left on screen — before the cell restores the rig (C5 review P3).

    A failure inside the reopen hold leaves the held `session.reopen` to go
    through on its own (`SetGate`'s exit removes the FIFO, and the proxy then
    relays it) and the app waiting on it, its sheet locked on "Resuming…".
    Restoring `grok-echo` at once would let craze run that reopen with an
    agent that cannot load a session, and the next cell would open a sheet
    still locked on it, or be navigated by its late answer. So, with the
    agent still the one it was meant for: craze's answer to every reopen
    sent since `sent` comes down the wire (`reopen-replies.log`, counted from
    `replied`); the app lands it — its sheet closes onto the transcript, or
    its row leaves the running state; a dismissed sheet, which keeps the
    reopen running behind it, is opened again to see that — and then the
    sheet, and any transcript it opened, are closed."""
    if len(rig.reopens()) > sent or _resuming(_sheet(app)):
        app.wait_until(lambda: len(rig.reopen_replies()) - replied >= len(rig.reopens()) - sent,
                       timeout=WAIT * 3, what="craze's answer to every reopen the cell sent")
        if _sheet(app) is None:
            app.call("ui.show_craze_create", {"target": TARGET})
            app.wait_until(lambda: _sheet(app) is not None, timeout=WAIT,
                           what="the sheet, to see its reopen land")
        app.wait_until(lambda: not _resuming(_sheet(app)), timeout=WAIT * 3,
                       what="the outstanding reopen to land in the app")
    if _sheet(app) is not None:
        _close_sheet(app)
    if _dump(app) is not None:
        _unmount(app)


def test_a_saved_session_resumes_into_its_transcript(app, rig):
    """**Resume a saved session** (plan 032 §3.4, W4) — craze's reopen recipe
    through the app: the index holds a saved grok session, and the agent is
    the fake's `grok-load`, which replays a short transcript on every
    `session/load`. On this 0.2.0 hub the sheet offers `New | Resume` (the
    create options say `reopen`) and opens on New; Resume lists the session —
    title, provider, workspace with the home shortened to `~`, age — beside a
    second saved one. Its Resume sends ONE `session.reopen` (held at the proxy
    here, so the running state can be read): the row says "Resuming… (this
    can take a few minutes)", and every other button — the other row's, the
    mode control — waits, a press of one refused by its gate. On craze's
    answer the sheet closes onto the session's transcript, which shows the
    replayed answer; the session is listed, and — running — no longer
    saved."""
    work = _mkdir_0700(rig.home / "resume-me")
    _seed_saved(rig,
                _saved_row(SAVED_ID, "desk-saved", work, "a saved desk session", "2026-10-12T10:00:00Z"),
                _saved_row(GONE_ID, "desk-gone", rig.root / "w-resume-gone",
                           "a session whose directory went", "2026-10-11T10:00:00Z"))
    loader = _write_exec(rig.root / "grok-load-agent",
                         f"#!/bin/sh\nexec '{rig.real / 'craze-fake-agent'}' -script grok-load \"$@\"\n")
    rig.set_grok(loader)
    rig.switch("proxy", True)
    before = len(rig.reopens())
    replied = len(rig.reopen_replies())
    try:
        d = _open_sheet(app)
        assert d["modes"] == {"offered": True, "enabled": True}, d["modes"]
        assert d["mode"] == "new" and d["saved"] is None, d
        d = _choose_resume(app)
        assert d["saved"]["state"] == "ready", d["saved"]
        assert d["primary"] == "" and d["create_enabled"] is False, "no Create in the Resume half"
        row = _saved_of(d, SAVED_ID)
        assert row, d["saved"]["rows"]
        assert row["title"] == "a saved desk session" and row["provider"] == "grok", row
        # A shed reports `/home/shed` as its home, so a jail path is not shortened.
        assert row["workspace"] == str(work), row
        assert row["updated"], row
        assert (row["state"], row["button"], row["enabled"]) == ("idle", "Resume", True), row
        assert _saved_of(d, GONE_ID), "a session whose directory went is still listed"
        _shot(app, "craze-resume-list.png")

        with SetGate(rig.root / "hold-reopens", what="reopen") as gate:
            app.call("ui.resume_saved", {"id": SAVED_ID})
            app.wait_until(lambda: len(rig.reopens()) > before, timeout=WAIT,
                           what="the reopen on the wire, held")
            app.wait_until(lambda: (_saved_of(_sheet(app), SAVED_ID) or {}).get("state") == "resuming",
                           timeout=WAIT, what="the row resuming")
            d = _sheet(app)
            row = _saved_of(d, SAVED_ID)
            assert (row["button"], row["enabled"]) == (RESUMING, False), row
            others = [r for r in d["saved"]["rows"] if r["id"] != SAVED_ID]
            assert others and not any(r["enabled"] for r in others), f"every other button waits: {others}"
            assert d["modes"] == {"offered": True, "enabled": False}, d["modes"]
            # Pressed anyway, the other row's gate refuses it (nothing sent).
            app.call("ui.resume_saved", {"id": GONE_ID})
            _shot(app, "craze-resume-resuming.png")
            gate.release()
            app.wait_until(lambda: _sheet(app) is None, timeout=WAIT * 3,
                           what="the sheet to close on the reopen's answer")
    except BaseException:
        # Failed mid-resume: its reopen may still be outstanding. Settle it —
        # with `grok-load` still the agent — and close its sheet BEFORE the
        # rig is restored, so it can leak into no later cell.
        _settle_reopens(app, rig, before, replied)
        raise
    finally:
        rig.switch("proxy", False)
        rig.set_grok(rig.grok_echo)
    assert rig.reopens()[before:] == [{"id": SAVED_ID}], "one reopen; the refused press sent nothing"

    app.wait_until(lambda: bool((lane := _dump(app)) and lane.get("target") == TARGET
                                and any(REPLAYED in (r.get("text") or "") for r in lane["rows"])),
                   timeout=WAIT, what="the resumed session's transcript, with its replayed answer")
    host = _dump(app)["session_id"]
    assert any(REPLAYED in t for t in _texts(app, host))
    row = _row(app, host)
    assert row and row["workdir"] == str(work) and row["provider"] == "grok", row
    _shot(app, "craze-resume-transcript.png")
    _unmount(app)

    # Read afresh on the next open: running, it is no longer saved.
    _open_sheet(app)
    d = _choose_resume(app)
    assert _saved_of(d, SAVED_ID) is None, d["saved"]["rows"]
    assert _saved_of(d, GONE_ID), d["saved"]["rows"]
    _close_sheet(app)


def test_a_saved_session_that_cannot_run_is_dropped_from_the_list(app, rig):
    """**`gone` drops the row** (plan 032 §3.4): a saved session whose
    directory is gone is still listed, and its Resume is refused by craze
    (`not_accepting`/`not_resumable` → `gone`): the row leaves the list, the
    sheet says why where it was — the session's title and craze's words — and
    stays open on Resume. No session starts there."""
    gone_dir = rig.root / "w-resume-gone"
    assert not gone_dir.exists()
    _seed_saved(rig, _saved_row(GONE_ID, "desk-gone", gone_dir, "a session whose directory went",
                                "2026-10-11T10:00:00Z"))
    _open_sheet(app)
    d = _choose_resume(app)
    assert _saved_of(d, GONE_ID), d["saved"]["rows"]
    app.call("ui.resume_saved", {"id": GONE_ID})
    app.wait_until(lambda: bool((d := _sheet(app)) and (d["saved"] or {}).get("gone")),
                   timeout=WAIT * 2, what="the gone row's note")
    d = _sheet(app)
    assert _saved_of(d, GONE_ID) is None, "the row is dropped"
    gone = d["saved"]["gone"]
    assert "a session whose directory went" in gone and "no longer a directory" in gone, gone
    assert d["mode"] == "resume" and d["modes"]["enabled"] is True, d
    assert all(r["enabled"] for r in d["saved"]["rows"]), "nothing runs: every button works"
    assert not _rows_in(app, gone_dir), "no session started there"
    _shot(app, "craze-resume-gone.png")
    _close_sheet(app)


# ---------------------------------------------------------------------------
# (2c) the settings sheet (plan 025 §3.10 — C11)
# ---------------------------------------------------------------------------

#: The permodel session's starting state, cursor's own (`craze-fake-agent
#: -script permodel`): four models, each with option catalog of its OWN.
PERMODEL_MODELS = ["grok-4.6", "composer-2.5", "claude-opus-5", "glm-5.2"]
#: The stale-model refusal as the sheet words it (`laneSettings.ts`).
STALE_MODEL_TEXT = "the model changed; try again"


def _settings(app: TauriClient) -> dict | None:
    return app.call("lane_settings.dump")["lane_settings"]


def _row_of(app: TauriClient, row: str) -> dict:
    d = _settings(app) or {}
    return next((r for r in d.get("rows", []) if r["id"] == row), {})


def _press(app: TauriClient, row: str, value: str) -> None:
    """Press `value` on the sheet's `row` (test-mode door) — the press a person
    makes, through the row's own gate."""
    app.call("ui.pick_lane_setting", {"row": row, "value": value})


def _agent_sets(calls: Path) -> list[str]:
    """The config sets the permodel agent was ASKED for (`<id>=<value>`), in
    order — its own record (`CRAZE_FAKE_DUMP_CALLS`)."""
    if not calls.exists():
        return []
    return [line.split(" ", 1)[1] for line in calls.read_text().splitlines()
            if line.startswith("session/set_config_option ")]


class SetGate:
    """The permodel agent's set gate (`CRAZE_FAKE_SET_GATE`): while the FIFO
    exists, each `set_config_option` waits for one byte before the agent
    answers — so a change stays PENDING, and the engine's one-at-a-time queue
    holds every set behind it. Absent, sets run at once. Also the held
    session's turn gate (`CRAZE_FAKE_GATE`, `what="turn"`): one byte lets one
    held turn finish. And the proxy's rename hold (`hold-titles`,
    `what="rename"`): one byte relays one held `session.setTitle` — and its
    reopen hold (`hold-reopens`, `what="reopen"`, plan 032 §3.4), one held
    `session.reopen`."""

    def __init__(self, path: Path, what: str = "set"):
        self.path = path
        self.what = what

    def __enter__(self) -> "SetGate":
        os.mkfifo(self.path, 0o600)
        return self

    def release(self) -> None:
        """Let one waiting set (or turn) through (a reader holds the FIFO while
        one waits; open for writing only once it does)."""
        deadline = time.monotonic() + scaled_timeout(WAIT)
        while True:
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK)
                break
            except OSError:
                assert time.monotonic() < deadline, f"no {self.what} is waiting at the gate"
                time.sleep(0.05)
        try:
            os.write(fd, b"x")
        finally:
            os.close(fd)

    def __exit__(self, *_exc) -> None:
        self.path.unlink(missing_ok=True)


@pytest.fixture(scope="module")
def permodel(app, rig) -> dict:
    """A craze session running cursor's per-model catalogs — `craze-fake-agent
    -script permodel` as `cursor` (`[agents]` makes cursor ready; grok stays the
    default and the config is restored at once, so nothing else here sees
    cursor ready) — created through the harness's own bridge. Its lane's bridge
    runs through the rig's proxy (`sets.log`, `drop-sets`), which stays on for
    the settings cells. Answers `{host, calls, gate}`."""
    calls = rig.root / "permodel-calls"
    gate = rig.root / "set-gate"
    agent = _write_exec(rig.root / "permodel-agent", (
        "#!/bin/sh\n"
        f"export CRAZE_FAKE_DUMP_CALLS='{calls}'\n"
        f"export CRAZE_FAKE_SET_GATE='{gate}'\n"
        f"exec '{rig.real / 'craze-fake-agent'}' -script permodel \"$@\"\n"))
    rig.set_agents(grok=rig.grok_echo, cursor=agent)
    try:
        host = _hub_create(rig, "shedtest-settings-1", "w-settings", provider="cursor")
    finally:
        rig.set_grok(rig.grok_echo)
    app.wait_until(lambda: _row(app, host) is not None, timeout=WAIT,
                   what="the permodel session's craze row")
    rig.switch("proxy", True)
    try:
        yield {"host": host, "calls": calls, "gate": gate}
    finally:
        rig.switch("proxy", False)


def _sheet_open(app: TauriClient, host: str) -> dict:
    """`ui.show_lane_settings` on `host`, then the sheet's first report."""
    app.call("ui.show_lane_settings", {"target": TARGET, "session_id": host})
    app.wait_until(lambda: bool((d := _settings(app)) and d["session_id"] == host and d["rows"]),
                   timeout=WAIT, what="the settings sheet to open and report its rows")
    return _settings(app)


def test_the_chip_and_sheet_render_crazes_settings(app, permodel):
    """**The chip and the sheet render the session's settings** (plan 025
    §3.10): the transcript header's chip reads `<model> · <effort> · fast` from
    the CURRENT values; the sheet lists the model (a list, craze's order), the
    current model's options — the model and mode rows excluded, each ≤ 4 values
    a segmented control — and the mode; no context meter (an ACP session
    reports no usage)."""
    host = permodel["host"]
    _ready(app, host)
    _panel(app, host)
    app.wait_until(lambda: (_dump(app) or {}).get("settings_chip") == "Grok 4.6 · High · fast",
                   timeout=WAIT, what="the header's settings chip")
    d = _sheet_open(app, host)
    assert d["chip"] == "Grok 4.6 · High · fast", d
    rows = {r["id"]: r for r in d["rows"]}
    assert [r["id"] for r in d["rows"]] == ["model", "effort", "fast", "mode"], d["rows"]
    assert rows["model"]["control"] == "list"
    assert [v["id"] for v in rows["model"]["values"]] == PERMODEL_MODELS
    assert rows["model"]["current"] == "grok-4.6"
    assert rows["effort"]["control"] == "segmented" and rows["effort"]["current"] == "high"
    assert [v["name"] for v in rows["effort"]["values"]] == ["Low", "Medium", "High", "Extra High"]
    assert rows["fast"]["control"] == "segmented" and rows["fast"]["current"] == "true"
    assert rows["mode"]["control"] == "segmented"
    assert [v["id"] for v in rows["mode"]["values"]] == ["agent", "plan", "ask"]
    assert all(r["state"] is None and r["enabled"] for r in d["rows"]), d["rows"]
    assert d["usage"] is None, "an ACP session reports no usage: no context meter"
    _shot(app, "craze-settings-sheet.png")


def test_a_model_change_is_pending_then_redraws_the_options(app, rig, permodel):
    """**A press applies at once and the sheet re-renders from the next
    `Settings`** (plan 025 §3.10): with the agent holding its answer, the model
    row reads PENDING (and takes no other press); once it answers, the sheet
    redraws claude-opus-5's OWN options — thinking and effort (thought_level)
    before context and fast (model_config), effort now five values and so a
    list. An option change and a mode change come back the same way."""
    host = permodel["host"]
    _sheet_open(app, host)
    with SetGate(permodel["gate"]) as gate:
        _press(app, "model", "claude-opus-5")
        app.wait_until(lambda: _row_of(app, "model").get("state") == "pending", timeout=WAIT,
                       what="the model row pending")
        row = _row_of(app, "model")
        assert row["text"] == "applying…" and row["enabled"] is False, row
        assert row["current"] == "grok-4.6", "no optimistic value while pending"
        _shot(app, "craze-settings-pending.png")
        gate.release()
        app.wait_until(lambda: _row_of(app, "model").get("current") == "claude-opus-5",
                       timeout=WAIT, what="the model change in the sheet")
    app.wait_until(lambda: _row_of(app, "model").get("state") is None, timeout=WAIT,
                   what="the model row settled")
    d = _settings(app)
    assert [r["id"] for r in d["rows"]] == ["model", "thinking", "effort", "context", "fast", "mode"], d["rows"]
    effort = _row_of(app, "effort")
    assert effort["control"] == "list" and len(effort["values"]) == 5, effort
    assert [v["id"] for v in _row_of(app, "model")["values"]][0] == "claude-opus-5", \
        "the current model first"
    assert d["chip"] == "Claude Opus 5 · High", "fast is off on claude-opus-5: the chip says nothing of it"
    _shot(app, "craze-settings-model-changed.png")

    _press(app, "effort", "low")
    app.wait_until(lambda: _row_of(app, "effort").get("current") == "low", timeout=WAIT,
                   what="the option change")
    _press(app, "mode", "plan")
    app.wait_until(lambda: _row_of(app, "mode").get("current") == "plan", timeout=WAIT,
                   what="the mode change")
    assert _settings(app)["chip"] == "Claude Opus 5 · Low"
    sets = [e["params"]["setting"] for e in rig.sets()]
    assert {"kind": "config", "id": "effort", "value": "low", "forModel": "claude-opus-5"} in sets, sets
    assert {"kind": "mode", "value": "plan"} in sets, sets


def test_a_stale_model_is_refused_inline_and_the_retry_is_a_new_command(app, rig, permodel):
    """**`stale_model`, inline** (plan 025 §3.10): a second client moves the
    session back to grok-4.6 while the agent holds that change; the sheet's
    effort press — chosen on claude-opus-5, and bound to it (`forModel`) —
    queues behind it, and once the move lands craze refuses it `stale_model`:
    the effort row says "the model changed; try again" and the sheet shows
    grok-4.6's options. The change never reached the agent. The retry is a NEW
    command, bound to grok-4.6, and takes."""
    host = permodel["host"]
    calls = permodel["calls"]
    _sheet_open(app, host)
    assert _row_of(app, "model").get("current") == "claude-opus-5"
    other = rig.bridge()
    try:
        assert other.call("hello", HELLO)["endpoint"]["kind"] == "hub"
        other.call("session.connect", {"sessionId": host})
        other.call("hello", HELLO)
        sid = other.call("sessions.list", {})["sessions"][0]["sessionId"]
        with SetGate(permodel["gate"]) as gate:
            moved = other.send("session.set", {"sessionId": sid, "commandId": "1",
                                               "setting": {"kind": "model", "value": "grok-4.6"}})
            app.wait_until(lambda: _agent_sets(calls)[-1:] == ["model=grok-4.6"], timeout=WAIT,
                           what="the other client's move at the agent")
            before = len(rig.sets())
            _press(app, "effort", "max")
            app.wait_until(lambda: len(rig.sets()) > before, timeout=WAIT,
                           what="the sheet's change on the wire")
            chosen = rig.sets()[-1]["params"]
            assert chosen["setting"] == {"kind": "config", "id": "effort", "value": "max",
                                         "forModel": "claude-opus-5"}, chosen
            assert _row_of(app, "effort").get("state") == "pending"
            # Let the change reach craze's queue behind the held move.
            time.sleep(scaled_timeout(0.5))
            gate.release()
            app.wait_until(lambda: _row_of(app, "effort").get("state") == "refused", timeout=WAIT,
                           what="the stale_model refusal on the effort row")
        assert other.wait(moved, "session.set")["value"] == "grok-4.6"
    finally:
        other.close()
    row = _row_of(app, "effort")
    assert row["text"] == STALE_MODEL_TEXT, row
    assert _row_of(app, "model")["current"] == "grok-4.6", "the sheet redrew the session's model"
    assert [r["id"] for r in _settings(app)["rows"]] == ["model", "effort", "fast", "mode"]
    assert "effort=max" not in _agent_sets(calls), "a change chosen for another model reached the agent"
    _shot(app, "craze-settings-stale-model.png")

    _press(app, "effort", "medium")
    app.wait_until(lambda: _row_of(app, "effort").get("current") == "medium", timeout=WAIT,
                   what="the retry taking")
    assert _row_of(app, "effort")["state"] is None
    retry = rig.sets()[-1]["params"]
    assert retry["setting"]["forModel"] == "grok-4.6", retry
    assert retry["commandId"] != chosen["commandId"], "the retry is a NEW command"


def _other_client(rig: CrazeEnv, host: str) -> tuple["Bridge", str]:
    """A second client of `host`'s session — the rig's own `craze bridge
    --hub`, spliced to the host — and the craze session id it speaks for."""
    other = rig.bridge()
    assert other.call("hello", HELLO)["endpoint"]["kind"] == "hub"
    other.call("session.connect", {"sessionId": host})
    other.call("hello", HELLO)
    return other, other.call("sessions.list", {})["sessions"][0]["sessionId"]


def test_an_option_is_bound_to_the_model_the_sheet_displayed(app, rig, permodel):
    """**The model the sheet DISPLAYED binds an option** (plan 025 Amendment
    A13): a second client moves the session to composer-2.5 and the lane FOLDS
    it (`lane.messages` says composer-2.5), while the sheet still shows
    grok-4.6 (the panel's view held, `ui.hold_lane_view` — the frame between
    the adapter folding a change and the panel rendering it). The fast press —
    an option composer-2.5 also has — goes out bound to grok-4.6, and craze
    refuses it `stale_model`, inline on its row, rather than apply it to
    composer-2.5. It never reaches the agent. Released, the sheet shows
    composer-2.5; the session is moved back to grok-4.6 for the next cell."""
    host = permodel["host"]
    calls = permodel["calls"]
    lane_args = {"target": TARGET, "session_id": host}
    _sheet_open(app, host)
    assert _row_of(app, "model").get("current") == "grok-4.6"
    assert _row_of(app, "fast").get("current") == "true"
    other, sid = _other_client(rig, host)
    try:
        app.call("ui.hold_lane_view", {"hold": True})
        try:
            other.call("session.set", {"sessionId": sid, "commandId": "1",
                                       "setting": {"kind": "model", "value": "composer-2.5"}})
            app.wait_until(lambda: (app.call("lane.messages", lane_args).get("settings") or {})
                           .get("model") == "composer-2.5",
                           timeout=WAIT, what="the move folded by the lane")
            assert _row_of(app, "model")["current"] == "grok-4.6", "the sheet still shows grok-4.6"
            before = len(rig.sets())
            _press(app, "fast", "false")
            app.wait_until(lambda: _row_of(app, "fast").get("state") == "refused", timeout=WAIT,
                           what="the stale_model refusal on the fast row")
            assert _row_of(app, "fast")["text"] == STALE_MODEL_TEXT
            sent = rig.sets()[before:]
            assert len(sent) == 1, sent
            assert sent[0]["params"]["setting"] == {"kind": "config", "id": "fast", "value": "false",
                                                    "forModel": "grok-4.6"}, sent
            assert "fast=false" not in _agent_sets(calls), "an option chosen on grok-4.6 reached composer-2.5"
            _shot(app, "craze-settings-displayed-model.png")
        finally:
            app.call("ui.hold_lane_view", {"hold": False})
        app.wait_until(lambda: _row_of(app, "model").get("current") == "composer-2.5", timeout=WAIT,
                       what="the sheet, released, showing the move")
        other.call("session.set", {"sessionId": sid, "commandId": "2",
                                   "setting": {"kind": "model", "value": "grok-4.6"}})
        app.wait_until(lambda: _row_of(app, "model").get("current") == "grok-4.6", timeout=WAIT,
                       what="the session back on grok-4.6")
    finally:
        other.close()


def test_a_change_lost_to_a_drop_is_not_confirmed_until_the_next_settings(app, rig, permodel):
    """**A lost answer is "not confirmed", never resent** (plan 025 §3.10): the
    lane's bridge is cut once craze has the fast change (and the redial fails a
    while — this machine's craze unreachable), so the fast row reads "not
    confirmed", still showing the old value; when craze is back the lane
    resumes, and its next `Settings` — the change DID run — replaces the mark
    with the real value. The agent was asked once, and the wire carried it
    once."""
    host = permodel["host"]
    calls = permodel["calls"]
    _sheet_open(app, host)
    assert _row_of(app, "fast").get("current") == "true"
    before = len(rig.sets())
    rig.switch("outage", True)
    rig.switch("drop-sets", True)
    try:
        _press(app, "fast", "false")
        app.wait_until(lambda: _row_of(app, "fast").get("state") == "not_confirmed", timeout=WAIT,
                       what="the fast row not confirmed")
        row = _row_of(app, "fast")
        assert row["current"] == "true", "the old value until the session says otherwise"
        assert row["text"].startswith("not confirmed"), row
        app.wait_until(lambda: bool((_dump(app) or {}).get("stale")), timeout=WAIT,
                       what="the panel to say the lane is reconnecting")
        assert _row_of(app, "fast").get("state") == "not_confirmed", "still not confirmed"
        assert "fast=false" in _agent_sets(calls), "craze ran the change"
        _shot(app, "craze-settings-not-confirmed.png")
    finally:
        rig.switch("drop-sets", False)
        rig.switch("outage", False)
    app.wait_until(lambda: _row_of(app, "fast").get("state") is None
                   and _row_of(app, "fast").get("current") == "false",
                   timeout=WAIT * 2, what="the resume's Settings replacing the mark")
    time.sleep(scaled_timeout(1.0))
    sent = [e for e in rig.sets()[before:] if e["params"]["setting"].get("id") == "fast"]
    assert len(sent) == 1 and sent[0]["dropped"] is True, f"never resent: {sent}"
    assert _agent_sets(calls).count("fast=false") == 1, _agent_sets(calls)
    app.call("ui.close_lane_settings")
    app.wait_until(lambda: _settings(app) is None, timeout=20, what="the sheet to close")
    assert (_dump(app) or {}).get("settings_chip"), "closing the sheet leaves the chip"
    _unmount(app)


def _activity_chip(s: dict) -> str | None:
    """The card's activity chip label, the same rule as `rcActivityLabel`."""
    if s.get("state") not in ("ready", "reconnecting"):
        return None
    return {"needs_input": "needs input", "needs_approval": "needs approval",
            "working": "working", "idle": "idle"}.get(s.get("activity") or "")


def test_a_passive_opencode_tab_has_no_transcript(app, roost):
    """**A passive opencode tab** (plan 038): a roost tab of kind `opencode`
    carrying `server_url` shows its label and activity, the shed advertises
    `feed: "activity"` and `watch: false` for that kind, and the Agents pane
    renders no Transcript button — there is no opencode lane."""
    roost.add_tab(90, cwd="/home/shed/oc", title="oc working", source="opencode",
                  session_id="ses_passive", lifecycle="working", detail="session_status",
                  metadata={"server_url": "http://127.0.0.1:4096"})
    app.wait_until(
        lambda: any(r.get("kind") == "opencode" and r.get("target") == TARGET
                    for r in app.call("rc.list")["sessions"]),
        timeout=WAIT, what="the opencode row")
    row = next(r for r in app.call("rc.list")["sessions"]
               if r.get("kind") == "opencode" and r.get("target") == TARGET)
    assert row["display_name"] == "oc working", row
    assert row.get("activity"), row
    assert not row.get("agent_lane"), row
    caps = app.call("rc.list")["capabilities"][TARGET]["kind_features"]["opencode"]
    # `watch: false` is omitted on the wire (omitempty); absence is false.
    assert caps["feed"] == "activity" and caps.get("watch", False) is False, caps
    app.navigate("agents")
    app.wait_until(
        lambda: any(s.get("kind") == "opencode" and s.get("transcript") is False
                    for s in app.call("agents.dump")["sessions"])
        and any(s.get("source") == "craze" and s.get("slug") == FAKE_HOST
                and s.get("transcript") is True
                for s in app.call("agents.dump")["sessions"]),
        timeout=20, what="the Agents pane: a craze Transcript button, and none on opencode")
    shown = next(s for s in app.call("agents.dump")["sessions"] if s.get("kind") == "opencode")
    craze = next(s for s in app.call("agents.dump")["sessions"]
                 if s.get("source") == "craze" and s.get("slug") == FAKE_HOST)
    assert shown["transcript"] is False
    assert craze["transcript"] is True, "the Transcript reporter sees a live craze row's button"
    assert shown["display_name"] == "oc working"
    assert shown.get("activity")
    # The chip is the rendered label (`working`), not only the row's activity word.
    assert shown.get("activity_chip") == _activity_chip(shown), shown
    assert craze.get("activity_chip") == _activity_chip(craze), craze
    _shot(app, "craze-opencode-passive.png")


# ---------------------------------------------------------------------------
# (2d) the `/` menu, a rename, and a name at create (plan 029 C4)
# ---------------------------------------------------------------------------
#
# Every session here is created by the hub (a real `craze serve` running the
# fake agent), so it publishes craze 0.1.1's slash catalog; its lane runs
# through the rig's proxy, so what each command put on the wire is in
# `verbs.log` (`session.setTitle`, `session.stop`, `session.prompt`) or
# `sets.log` (`session.set`). The composer is driven through its doors —
# `ui.type_lane_composer`, `ui.key_lane_composer` (a REAL keydown on the
# textarea), `ui.pick_slash_row`, `ui.answer_lane_stop` — and read through
# `lane.dump`'s `draft` and `slash_menu`.

#: The rows a hub-created session's menu SHOWS (craze 0.2.0's builtins this
#: client can run, then the agent's `research`), in catalog order; `help`,
#: `clear`, `tasks`, `theme` (local) and `btw` (aside) are hidden in phase 1.
#: `effort` (plan 032 §3.2) shows because each of these sessions' current
#: model has an effort option — the grok fake's `reasoning_effort` on
#: grok-4.6, the cursor fakes' `effort` — and would hide (and claim no name)
#: on a model without one.
MENU_ROWS = ["model", "rename", "plan", "ask", "agent", "exit", "effort", "research"]
#: Rows that wait for the turn (no `whileWorking`, not a prompt): dimmed and
#: refused while one runs.
WAITING_ROWS = {"model", "plan", "ask", "agent", "effort"}


def _hub_create(rig: CrazeEnv, request_id: str, workdir: str, **params) -> str:
    """A session created through the harness's own bridge (`session.create`
    on the rig's hub) in a fresh directory under the rig; its hostId."""
    b = rig.bridge()
    try:
        assert b.call("hello", HELLO)["endpoint"]["kind"] == "hub"
        res = b.call("session.create", {"cwd": str(_mkdir_0700(rig.root / workdir)),
                                        "requestId": request_id, **params}, timeout=90)
        return res["session"]["hostId"]
    finally:
        b.close()


def _hub_session(app: TauriClient, rig: CrazeEnv, request_id: str, workdir: str) -> str:
    """`_hub_create`, its row listed, and the proxy switched on BEFORE its
    lane's first dial (so its verbs are logged). Its hostId."""
    host = _hub_create(rig, request_id, workdir)
    app.wait_until(lambda: _row(app, host) is not None, timeout=WAIT, what=f"{request_id}'s craze row")
    rig.switch("proxy", True)
    return host


def _catalog(app: TauriClient, host: str) -> list[str]:
    """The names of the resolved menu's rows on the lane (`lane.messages`)."""
    return [r["name"] for r in (_messages(app, host).get("slash_menu") or {}).get("rows", [])]


def _effort_levels(app: TauriClient, host: str) -> list[str]:
    """The level ids of the resolved menu's `/effort` row (its
    `effort_picker`, plan 032 §3.2) on the lane — what a `/effort <level>`
    is matched against and craze's refusal lists. Empty without the row."""
    for r in (_messages(app, host).get("slash_menu") or {}).get("rows", []):
        if r["name"] == "effort" and r["action"]["kind"] == "effort_picker":
            return [lvl["id"] for lvl in r["action"]["levels"]]
    return []


def _menu(app: TauriClient) -> dict | None:
    """The composer's `/` menu as the panel rendered it (`lane.dump`)."""
    return (_dump(app) or {}).get("slash_menu")


def _draft(app: TauriClient) -> str | None:
    return (_dump(app) or {}).get("draft")


def _type(app: TauriClient, text: str) -> None:
    """Set the composer's draft (test-mode door) and wait until the panel
    SHOWS it. Re-sent until it lands (it is idempotent): the panel registers
    the door's listener after it mounts, and an event sent before that lands
    on nobody. It is the last door the panel registers, so once it lands the
    others are live."""
    def typed() -> bool:
        app.call("ui.type_lane_composer", {"text": text})
        return _draft(app) == text
    app.wait_until(typed, timeout=20, what=f"the composer to hold {text!r}")


def _key(app: TauriClient, key: str, **flags) -> None:
    """A real keydown on the composer (test-mode door)."""
    app.call("ui.key_lane_composer", {"key": key, **flags})


def _wait_menu(app: TauriClient, token: str, open_: bool = True) -> dict:
    """Wait for the menu to have answered `token`, open (or closed)."""
    app.wait_until(lambda: bool((m := _menu(app)) and m["token"] == token and m["open"] is open_),
                   timeout=20, what=f"the menu {'open' if open_ else 'closed'} for {token!r}")
    return _menu(app)


def _names(menu: dict) -> list[str]:
    return [r["name"] for r in menu["rows"]]


def _highlighted(menu: dict) -> str | None:
    return next((r["name"] for r in menu["rows"] if r["highlighted"]), None)


def _menu_ready(app: TauriClient, host: str) -> dict:
    """The lane open and seeded, its resolved menu in, its panel mounted."""
    _ready(app, host)
    app.wait_until(lambda: bool(_catalog(app, host)), timeout=WAIT, what=f"the resolved slash menu on {host}")
    _panel(app, host)
    app.wait_until(lambda: _menu(app) is not None, timeout=20, what="the composer to have the menu")
    return _messages(app, host)


def _settle(seconds: float = 1.0) -> None:
    """A bounded beat for a NEGATIVE assertion ("nothing was sent"): there is
    no event to wait on for a thing that must not happen."""
    time.sleep(scaled_timeout(seconds))


def _poll(read, what: str, timeout: float = WAIT):
    """Poll `read` until it answers something other than `None`, and return
    THAT answer — the first one this poll saw, which is all a poll can say. It
    is NOT a thing's first frame: an untitled seed renamed between two reads
    is never seen. A first-frame claim (P26) is asserted on the wire — on the
    replies the bridge proxy recorded (`rig.create_replies()`,
    `rig.attaches()`) — never by polling. A `ShedError` (a lane not open yet)
    counts as no answer."""
    deadline = time.monotonic() + scaled_timeout(timeout)
    while True:
        try:
            got = read()
        except ShedError:
            got = None
        if got is not None:
            return got
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.02)


@pytest.fixture(scope="module")
def slashed(app, rig) -> str:
    """A hub-created grok session (the echo agent) for the menu cells, its
    lane dialled through the proxy (switched on BEFORE the lane's first
    dial). Its hostId."""
    return _hub_session(app, rig, "shedtest-slash-1", "w-slash")


def test_no_menu_without_a_slash_capability(app, rig):
    """**No catalog, no menu** (plan 029 D11): the fake host's session states
    no `slashCatalog`, so its capabilities say `slash: false`, its view has no
    menu and the panel renders none — and a typed `/help` goes out as TEXT,
    a prompt, exactly as before the menu existed."""
    if _dump(app):
        _unmount(app)
    # Its own connection through the proxy: an earlier cell may have left the
    # lane open on one that is not.
    rig.switch("proxy", True)
    _lane(app, "lane.close", FAKE_HOST)
    view = _ready(app, FAKE_HOST)
    assert view["capabilities"]["slash"] is False, view["capabilities"]
    assert view["slash_menu"] is None
    _panel(app, FAKE_HOST)
    before = len(rig.verbs("session.prompt"))
    _type(app, "/help")
    _settle(0.5)
    assert _menu(app) is None, "no menu on a session without a catalog"
    _key(app, "Enter")
    app.wait_until(lambda: any(v["params"]["text"] == "/help" for v in rig.verbs("session.prompt")[before:]),
                   timeout=WAIT, what="`/help` sent to the fake host as a prompt")
    app.wait_until(lambda: _draft(app) == "", timeout=20, what="the sent draft cleared")
    _unmount(app)


def test_slash_lists_the_sessions_commands(app, rig, slashed):
    """**`/` lists what the session can run** (plan 029 §3.4-§3.5): the rows
    the shared core shows for a hub-created session, in craze's order, the
    first highlighted, none dimmed while idle — and not one of the phase-1
    hidden builtins. The catalog is the AGENT's, live: a `SET-COMMANDS`
    directive (the agent re-advertising its commands) replaces its row, and
    the open menu follows."""
    host = slashed
    view = _menu_ready(app, host)
    assert view["capabilities"]["slash"] is True and view["capabilities"]["set_title"] is True
    hidden = {h["name"] for h in view["slash_menu"]["hidden"]}
    assert {"help", "clear", "tasks", "theme", "btw"} <= hidden, hidden
    _type(app, "/")
    m = _wait_menu(app, "/")
    assert _names(m) == MENU_ROWS, _names(m)
    assert _highlighted(m) == "model" and not any(r["dimmed"] for r in m["rows"]), m["rows"]
    _shot(app, "craze-slash-menu.png")

    # `/r` matches `effort` too — by substring, after the two prefix matches.
    _type(app, "/r")
    m = _wait_menu(app, "/r")
    assert _names(m) == ["rename", "research", "effort"], _names(m)
    # P9: the highlight goes back to the first row on EVERY filter change —
    # `/RE` → `/re` lists the very same two rows, and still starts over.
    _type(app, "/RE")
    m = _wait_menu(app, "/RE")
    assert _names(m) == ["rename", "research"], _names(m)
    _key(app, "ArrowDown")
    app.wait_until(lambda: _highlighted(_menu(app)) == "research", timeout=20, what="↓ to research")
    _type(app, "/re")
    m = _wait_menu(app, "/re")
    assert _names(m) == ["rename", "research"], _names(m)
    assert _highlighted(m) == "rename", f"a new filter starts on its first row: {m['rows']}"

    # Dismissed with Esc, the menu STAYS closed when the catalog is replaced
    # under the same token — only a token change ends a dismissal (P9), and a
    # replaced menu awaiting its filter is no change of token.
    _key(app, "Escape")
    _wait_menu(app, "/re", open_=False)
    _lane(app, "lane.send", host, text="SET-COMMANDS alpha-cmd,beta-cmd")
    app.wait_until(lambda: _catalog(app, host)[-2:] == ["alpha-cmd", "beta-cmd"], timeout=WAIT,
                   what="the agent's new catalog on the lane")
    _settle()
    m = _menu(app)
    assert m["open"] is False and m["token"] == "/re" and _draft(app) == "/re", \
        f"a catalog refresh reopened a dismissed menu: {m}"
    _type(app, "/a")
    m = _wait_menu(app, "/a")
    assert _names(m) == ["ask", "agent", "alpha-cmd", "rename", "plan", "beta-cmd"], \
        f"prefix matches in menu order, then substring ones: {_names(m)}"
    _type(app, "/")
    assert "research" not in _names(_wait_menu(app, "/")), "the agent dropped it"
    _type(app, "")


def test_a_six_hundred_row_catalog_renders_whole(app, rig, slashed):
    """**No row cap** (plan 029 P16, P24): the agent re-advertises 600
    commands — a live catalog delta, which craze does not cap — and the menu
    lists every one of them after the builtins, the panel capped in height and
    scrolling (↑ from the first row wraps the highlight to the last). The
    agent's two-command catalog is put back for the cells after."""
    host = slashed
    _menu_ready(app, host)
    names = [f"cmd-{i:03}" for i in range(600)]
    builtins = MENU_ROWS[:-1]  # every shown row but the agent's `research`
    total = len(builtins) + len(names)
    _lane(app, "lane.send", host, text="SET-COMMANDS " + ",".join(names))
    app.wait_until(lambda: len(_catalog(app, host)) == total, timeout=WAIT,
                   what="the 600-command catalog on the lane")
    _type(app, "/")
    app.wait_until(lambda: len((_menu(app) or {}).get("rows", [])) == total, timeout=20,
                   what=f"the menu listing all {total} rows")
    m = _menu(app)
    assert _names(m)[:len(builtins)] == builtins and _names(m)[len(builtins):] == names, \
        _names(m)[:len(builtins) + 2]
    _key(app, "ArrowUp")
    app.wait_until(lambda: _highlighted(_menu(app)) == "cmd-599", timeout=20,
                   what="the highlight wrapped to the last row")
    _shot(app, "craze-slash-600.png")
    _type(app, "")
    _lane(app, "lane.send", host, text="SET-COMMANDS alpha-cmd,beta-cmd")
    app.wait_until(lambda: len(_catalog(app, host)) == len(builtins) + 2, timeout=WAIT,
                   what="the two-command catalog back")


def test_a_hidden_builtin_typed_is_refused_and_nothing_is_sent(app, rig, slashed):
    """**A builtin the menu hides is never sent as text** (plan 029 P5, E1):
    `/help` (a `local` row, hidden in phase 1) typed and sent is refused
    INLINE with the shared core's reason, the draft kept — and neither the
    hub nor the agent ever sees it. So is ` /help` (E9: read as it would be
    sent)."""
    host = slashed
    _menu_ready(app, host)
    before = len(rig.verbs("session.prompt"))
    for typed in ["/help", " /help"]:
        _type(app, typed)
        _key(app, "Enter")
        app.wait_until(lambda: (_menu(app) or {}).get("refusal") == "/help: not available here yet",
                       timeout=20, what=f"{typed!r} refused inline")
        assert _draft(app) == typed, "the draft is kept"
        if typed == "/help":
            _shot(app, "craze-slash-refused.png")
    _settle()
    assert len(rig.verbs("session.prompt")) == before, f"nothing was sent: {rig.verbs('session.prompt')[before:]}"
    assert not any("/help" in t for t in _texts(app, host)), "the agent never saw it"
    _type(app, "")
    app.wait_until(lambda: (_menu(app) or {}).get("refusal") is None, timeout=20,
                   what="an edit to clear the refusal")


def test_re_enter_accepts_then_enter_renames_via_the_delta(app, rig, slashed):
    """**`/re` + Enter completes, then Enter renames** (plan 029 P9, P19): the
    first Enter ACCEPTS the highlighted `rename` (the token does not spell it
    yet) — the draft becomes `/rename ` and nothing is sent; with a title
    typed, the second Enter runs it: ONE `session.setTitle` carrying exactly
    the trimmed argument, and the header shows the new title once craze's
    delta says so (the lane's session row). The draft clears, no note."""
    host = slashed
    _menu_ready(app, host)
    before = len(rig.verbs("session.setTitle"))
    _type(app, "/re")
    m = _wait_menu(app, "/re")
    assert _highlighted(m) == "rename", m["rows"]
    _key(app, "Enter")
    app.wait_until(lambda: _draft(app) == "/rename ", timeout=20, what="Enter to complete the token")
    _settle(0.5)
    assert len(rig.verbs("session.setTitle")) == before, "accepting sends nothing"
    _wait_menu(app, "/rename", open_=False)

    _type(app, "/rename   plan 029 desk ")
    _key(app, "Enter")
    app.wait_until(lambda: (_messages(app, host)["session"] or {}).get("title") == "plan 029 desk",
                   timeout=WAIT, what="the new title on the lane's session row (the delta)")
    app.wait_until(lambda: (_dump(app) or {}).get("title") == "plan 029 desk", timeout=20,
                   what="the panel header's new title")
    sent = rig.verbs("session.setTitle")[before:]
    assert [v["params"]["title"] for v in sent] == ["plan 029 desk"], sent
    app.wait_until(lambda: _draft(app) == "", timeout=20, what="the draft cleared on success")
    m = _menu(app)
    assert m["refusal"] is None and m["warning"] is None, m


def test_a_rename_that_lands_late_leaves_a_newer_draft_alone(app, rig, slashed):
    """**An earlier command's outcome never erases a newer draft** (plan 029
    §3.5, P8 — draft revision ownership): `/rename held late` + Enter goes
    out and is HELD on the wire (the proxy's `hold-titles` gate), pending,
    the composer still editable. A new draft typed meanwhile SURVIVES the
    rename's success: the rename lands — one `session.setTitle` with exactly
    its title, the lane's row titled by craze's delta — and the composer
    still holds the newer text, no note."""
    host = slashed
    _menu_ready(app, host)
    before = len(rig.verbs("session.setTitle"))
    newer = "a newer draft, typed while the rename was pending"
    title = lambda: (_messages(app, host)["session"] or {}).get("title")  # noqa: E731
    with SetGate(rig.root / "hold-titles", what="rename") as gate:
        _type(app, "/rename held late")
        _key(app, "Enter")
        app.wait_until(lambda: len(rig.verbs("session.setTitle")) > before, timeout=WAIT,
                       what="the rename on the wire, held")
        _type(app, newer)
        _settle(0.5)
        assert title() != "held late", "the rename is still pending"
        assert _draft(app) == newer
        gate.release()
        app.wait_until(lambda: title() == "held late", timeout=WAIT,
                       what="the held rename landing (craze's delta)")
    # The rename's own answer reaches the panel beside its delta; give it the
    # beat a negative assertion needs.
    _settle()
    assert _draft(app) == newer, "the rename's success erased the draft typed while it was pending"
    m = _menu(app)
    assert m["refusal"] is None and m["warning"] is None, m
    sent = rig.verbs("session.setTitle")[before:]
    assert [v["params"]["title"] for v in sent] == ["held late"], sent
    _type(app, "")


def test_ime_composition_and_shift_enter_send_nothing(app, rig, slashed):
    """**Every menu key is ignored while an IME composes, and Shift+Enter is
    a newline** (plan 029 P9, P28): with the menu open, a composing Enter,
    Tab, Esc or ↓ changes nothing; real ↑/↓ move the highlight (wrapping)
    instead of the caret; Shift+Enter inserts a newline (the menu closes on a
    multi-line draft) and sends nothing. A composing Enter on plain text sends
    nothing either — the composer's own Enter-to-send got the same guard —
    and a real Enter then sends it."""
    host = slashed
    _menu_ready(app, host)
    titles, prompts = len(rig.verbs("session.setTitle")), len(rig.verbs("session.prompt"))
    _type(app, "/")
    m = _wait_menu(app, "/")
    first, rows = _highlighted(m), _names(m)
    for key in ("Enter", "Tab", "Escape", "ArrowDown"):
        _key(app, key, composing=True)
    _settle(0.5)
    m = _menu(app)
    assert m["open"] is True and _draft(app) == "/" and _highlighted(m) == first, m
    _key(app, "ArrowDown")
    app.wait_until(lambda: _highlighted(_menu(app)) == rows[1], timeout=20, what="↓ to move the highlight")
    _key(app, "ArrowUp")
    _key(app, "ArrowUp")
    app.wait_until(lambda: _highlighted(_menu(app)) == rows[-1], timeout=20, what="↑ to wrap to the last row")
    assert _draft(app) == "/", "the arrows moved the highlight, not the text"

    _key(app, "Enter", shift=True)
    app.wait_until(lambda: _draft(app) == "/\n", timeout=20, what="Shift+Enter's newline")
    app.wait_until(lambda: (_menu(app) or {}).get("open") is False, timeout=20,
                   what="the menu closed on a multi-line draft")

    _type(app, "hello ime")
    _key(app, "Enter", composing=True)
    _settle()
    assert _draft(app) == "hello ime", "a composing Enter does not send"
    assert len(rig.verbs("session.prompt")) == prompts and len(rig.verbs("session.setTitle")) == titles
    _key(app, "Enter")
    app.wait_until(lambda: any(v["params"]["text"] == "hello ime" for v in rig.verbs("session.prompt")[prompts:]),
                   timeout=WAIT, what="the real Enter to send the text")
    app.wait_until(lambda: "echo: hello ime" in _texts(app, host), timeout=WAIT, what="the agent's echo")
    app.wait_until(lambda: _draft(app) == "", timeout=20, what="the sent draft cleared")


def test_double_escape_closes_the_menu_then_nothing_else(app, rig, slashed):
    """**Esc ordering, with real key events** (plan 029 P27, P9): the first
    Esc closes ONLY the menu — the draft, the panel and any open dialog stay
    — and the menu stays dismissed while the token is the same; the second
    Esc does nothing to the panel. With the craze create sheet open over it,
    the first Esc still closes only the menu (the sheet's Esc handler ignores
    an Esc the composer handled) and the second, no longer the composer's,
    closes the sheet — the panel untouched. A new token reopens the menu."""
    host = slashed
    _menu_ready(app, host)
    prompts = len(rig.verbs("session.prompt"))
    _type(app, "/")
    _wait_menu(app, "/")
    before = _dump(app)
    _key(app, "Escape")
    app.wait_until(lambda: (_menu(app) or {}).get("open") is False, timeout=20,
                   what="the first Esc to close the menu")
    after = _dump(app)
    assert after["session_id"] == host and after["draft"] == "/", after
    assert after["stop"] == before["stop"] and _settings(app) is None
    _key(app, "Escape")
    _settle(0.5)
    again = _dump(app)
    assert again is not None and again["session_id"] == host, "the panel stays"
    assert again["draft"] == "/" and again["slash_menu"]["open"] is False, again["slash_menu"]
    assert again["stop"] == before["stop"] and _settings(app) is None
    _type(app, "/r")
    _wait_menu(app, "/r")

    # With a dialog open over the panel.
    _type(app, "")
    _open_sheet(app)
    _type(app, "/")
    _wait_menu(app, "/")
    _key(app, "Escape")
    app.wait_until(lambda: (_menu(app) or {}).get("open") is False, timeout=20,
                   what="Esc to close the menu under the open sheet")
    _settle(0.5)
    assert _sheet(app) is not None, "the composer's Esc did not also close the sheet"
    _key(app, "Escape")
    app.wait_until(lambda: _sheet(app) is None, timeout=20, what="the second Esc to close the sheet")
    assert (_dump(app) or {}).get("session_id") == host and _draft(app) == "/", "the panel untouched"
    assert len(rig.verbs("session.prompt")) == prompts, "no Esc sent anything"
    _type(app, "")


def test_a_mode_runs_from_the_composer(app, rig, permodel):
    """**Modes from the composer** (plan 029 P7): `/ask` + Enter (the token
    spells the row, so Enter runs it) and a click on `/plan` each send ONE
    `session.set` mode change and the session moves — no settings sheet
    involved; re-selecting the current mode still sends. The draft clears."""
    host = permodel["host"]
    _menu_ready(app, host)
    mode = lambda: (_messages(app, host).get("settings") or {}).get("mode")  # noqa: E731
    sent = lambda: [e["params"]["setting"] for e in rig.sets()  # noqa: E731
                    if e["params"]["setting"].get("kind") == "mode"]
    before = len(sent())
    _type(app, "/ask")
    _wait_menu(app, "/ask")
    _key(app, "Enter")
    app.wait_until(lambda: mode() == "ask", timeout=WAIT, what="the session in ask mode")
    app.wait_until(lambda: _draft(app) == "", timeout=20, what="the draft cleared")
    _type(app, "/pl")
    m = _wait_menu(app, "/pl")
    assert "plan" in _names(m), m
    app.call("ui.pick_slash_row", {"name": "plan"})
    app.wait_until(lambda: mode() == "plan", timeout=WAIT, what="the session in plan mode")
    app.wait_until(lambda: _draft(app) == "", timeout=20, what="the draft cleared")
    _type(app, "/plan")
    _wait_menu(app, "/plan")
    _key(app, "Enter")
    app.wait_until(lambda: len(sent()) == before + 3, timeout=WAIT, what="the re-selected mode sent")
    assert sent()[before:] == [{"kind": "mode", "value": "ask"}, {"kind": "mode", "value": "plan"},
                               {"kind": "mode", "value": "plan"}], sent()[before:]
    assert _settings(app) is None, "no sheet was opened for it"


def test_model_opens_the_sheet_and_the_model_changes(app, rig, permodel):
    """**`/model` opens the picker** (plan 029 X2, §3.5): Enter on `/model`
    clears the draft and opens the settings sheet; a model pressed there
    changes the session's model end to end (`session.set` on the wire, the
    session's settings). `/model <id>` is refused inline (no inline model in
    phase 1), nothing sent."""
    host = permodel["host"]
    _menu_ready(app, host)
    before = len(rig.sets())
    prompts = len(rig.verbs("session.prompt"))
    _type(app, "/model composer-2.5")
    _key(app, "Enter")
    app.wait_until(lambda: (_menu(app) or {}).get("refusal")
                   == "/model: takes no argument — pick a model from the list",
                   timeout=20, what="an argument to /model refused")
    assert _draft(app) == "/model composer-2.5", "the refused draft is kept to fix"
    _settle()
    assert len(rig.sets()) == before and _settings(app) is None
    assert rig.verbs("session.prompt")[prompts:] == [], \
        f"nothing went out as text: {rig.verbs('session.prompt')[prompts:]}"
    assert _draft(app) == "/model composer-2.5", "still kept"
    _type(app, "/model")
    _wait_menu(app, "/model")
    _key(app, "Enter")
    app.wait_until(lambda: bool((d := _settings(app)) and d["session_id"] == host), timeout=WAIT,
                   what="the settings sheet, opened by /model")
    assert _draft(app) == "", "the picker clears the draft"
    _press(app, "model", "composer-2.5")
    app.wait_until(lambda: (_messages(app, host).get("settings") or {}).get("model") == "composer-2.5",
                   timeout=WAIT, what="the session on composer-2.5")
    assert {"kind": "model", "value": "composer-2.5"} in [e["params"]["setting"] for e in rig.sets()[before:]]
    _press(app, "model", "grok-4.6")
    app.wait_until(lambda: _row_of(app, "model").get("current") == "grok-4.6", timeout=WAIT,
                   what="the session back on grok-4.6")
    app.call("ui.close_lane_settings")
    app.wait_until(lambda: _settings(app) is None, timeout=20, what="the sheet to close")


@pytest.fixture(scope="module")
def held(app, rig) -> dict:
    """A hub-created session whose turns after the first HOLD until the
    harness writes a byte (`craze-fake-agent -script sigint-hold` with
    `CRAZE_FAKE_GATE` a FIFO; cursor's dialect, so it runs as `cursor` — grok
    stays the default and the config is restored at once), recording every
    prompt it reads (`CRAZE_FAKE_DUMP_PROMPTS`). Its first prompt is answered
    at the create. Answers `{host, gate, prompts}`, `gate` a `SetGate`."""
    prompts = rig.root / "hold-prompts.jsonl"
    with SetGate(rig.root / "hold-gate", what="turn") as gate:
        agent = _write_exec(rig.root / "hold-agent", (
            "#!/bin/sh\n"
            f"export CRAZE_FAKE_GATE='{gate.path}'\n"
            f"export CRAZE_FAKE_DUMP_PROMPTS='{prompts}'\n"
            f"exec '{rig.real / 'craze-fake-agent'}' -script sigint-hold \"$@\"\n"))
        rig.set_agents(grok=rig.grok_echo, cursor=agent)
        try:
            host = _hub_create(rig, "shedtest-held-1", "w-held", provider="cursor", prompt="warm up")
        finally:
            rig.set_grok(rig.grok_echo)
        app.wait_until(lambda: _row(app, host) is not None, timeout=WAIT, what="the held session's craze row")
        rig.switch("proxy", True)
        yield {"host": host, "gate": gate, "prompts": prompts}


def _agent_read(prompts: Path, text: str) -> bool:
    """Whether the agent has READ a prompt carrying `text`."""
    return prompts.exists() and any(text in line for line in prompts.read_text().splitlines())


def test_while_a_turn_runs_rows_dim_and_a_prompt_row_queues(app, rig, held):
    """**While working** (plan 029 X7/P29, P23, P26): with a turn held open,
    the rows that wait for the turn are listed DIMMED ("after this turn") —
    `rename`, `exit` and the agent's prompt row are not — and a click on a
    dimmed `/plan` is refused inline, no `session.set` sent. So is a valid
    `/effort low` (plan 032 §3.2), while `/effort bogus` is refused for its
    level first, in craze's words. A PROMPT row
    queues: `/research deep dive` + Enter goes out as one queued
    `session.prompt` of the row's own spelling, the draft clears, and the
    agent does not read it while the turn holds; released, the agent reads
    the queued text and answers it.

    **The highlight starts on the first live row** (plan 030 FU8, §3.4): a
    `/` opened mid-turn highlights `rename` — the first row the turn does
    not refuse — under a dimmed `model`, and Enter right away COMPLETES
    `/rename ` (it takes a title): no refusal, nothing sent."""
    host = held["host"]
    _menu_ready(app, host)
    _lane(app, "lane.send", host, text="hold this turn")
    app.wait_until(lambda: _messages(app, host)["activity"] == "working", timeout=WAIT,
                   what="the held turn running")
    app.wait_until(lambda: _agent_read(held["prompts"], "hold this turn"), timeout=WAIT,
                   what="the agent holding the turn")
    # The PANEL's own view working (what the menu's first answer for `/` is
    # filtered with) — the lane's alone could still be ahead of it.
    app.wait_until(lambda: (_dump(app) or {}).get("activity") == "working", timeout=20,
                   what="the panel showing the turn")
    titles, prompts, sets = len(rig.verbs("session.setTitle")), len(rig.verbs("session.prompt")), len(rig.sets())
    _type(app, "/")
    m = _wait_menu(app, "/")
    assert _names(m) == MENU_ROWS, _names(m)
    assert m["rows"][0]["name"] == "model" and m["rows"][0]["dimmed"] is True, \
        f"the first row is dimmed (not vacuous): {m['rows']}"
    assert _highlighted(m) == "rename", f"the highlight starts on the first live row: {m['rows']}"
    _key(app, "Enter")
    app.wait_until(lambda: _draft(app) == "/rename ", timeout=20, what="Enter to complete /rename")
    m = _menu(app)
    assert m["refusal"] is None and m["warning"] is None, m
    _settle(0.5)
    assert (len(rig.verbs("session.setTitle")), len(rig.verbs("session.prompt")), len(rig.sets())) \
        == (titles, prompts, sets), "completing sends nothing"
    _type(app, "")

    _type(app, "/")
    app.wait_until(lambda: any(r["dimmed"] for r in (_menu(app) or {}).get("rows", [])), timeout=20,
                   what="the waiting rows dimmed")
    m = _wait_menu(app, "/")
    assert {r["name"] for r in m["rows"] if r["dimmed"]} == WAITING_ROWS, m["rows"]
    assert _names(m) == MENU_ROWS, _names(m)
    _shot(app, "craze-slash-dimmed.png")

    sets = len(rig.sets())
    app.call("ui.pick_slash_row", {"name": "plan"})
    app.wait_until(lambda: (_menu(app) or {}).get("refusal") == "/plan: runs after this turn",
                   timeout=20, what="the dimmed row refused")
    assert _draft(app) == "/", "the draft kept"
    _settle(0.5)
    assert len(rig.sets()) == sets, "nothing sent"

    # `/effort <level>` mid-turn (plan 032 §3.2): the level is judged FIRST —
    # one that names nothing is refused for that, in craze's words — and a
    # valid one is refused for the turn, as its dimmed row is. Nothing sent.
    levels = _effort_levels(app, host)
    assert levels, "the held session's model has an effort setting: /effort is its row"
    levels = ", ".join(levels)
    _type(app, "/effort bogus")
    _key(app, "Enter")
    app.wait_until(lambda: (_menu(app) or {}).get("refusal") == f"no effort bogus: one of {levels}",
                   timeout=20, what="a level naming nothing refused for that, mid-turn")
    _type(app, "/effort low")
    _key(app, "Enter")
    app.wait_until(lambda: (_menu(app) or {}).get("refusal") == "/effort: runs after this turn",
                   timeout=20, what="a valid level refused for the turn")
    assert _draft(app) == "/effort low", "the draft kept"
    _settle(0.5)
    assert len(rig.sets()) == sets, f"no effort was sent: {rig.sets()[sets:]}"

    prompts = len(rig.verbs("session.prompt"))
    _type(app, "/Research   deep dive ")
    _key(app, "Enter")
    app.wait_until(lambda: len(rig.verbs("session.prompt")) > prompts, timeout=WAIT,
                   what="the prompt row on the wire")
    sent = rig.verbs("session.prompt")[prompts:]
    assert [(v["params"]["text"], v["params"]["mode"]) for v in sent] == [("/research deep dive", "queue")], sent
    app.wait_until(lambda: _draft(app) == "", timeout=20, what="the queued prompt's draft cleared")
    _settle()
    assert not _agent_read(held["prompts"], "/research deep dive"), "queued: the agent has not read it"
    assert _messages(app, host)["activity"] == "working"

    held["gate"].release()  # the held turn ends; craze sends what it queued
    app.wait_until(lambda: _agent_read(held["prompts"], "/research deep dive"), timeout=WAIT,
                   what="the queued prompt reaching the agent")
    held["gate"].release()  # and its own turn (held too) ends
    app.wait_until(lambda: any("/research deep dive" in t and t.startswith("echo") for t in _texts(app, host)),
                   timeout=WAIT, what="the agent's answer to the queued prompt")
    app.wait_until(lambda: _messages(app, host)["activity"] != "working", timeout=WAIT,
                   what="the session idle again")
    _type(app, "")


def _plan_mode(app: TauriClient, host: str) -> str | None:
    """The mode id behind the resolved menu's `plan` row (`lane.messages`)."""
    for r in (_messages(app, host).get("slash_menu") or {}).get("rows", []):
        if r["name"] == "plan":
            return ((r.get("action") or {}).get("change") or {}).get("id")
    return None


def _idle(app: TauriClient, host: str) -> None:
    """The session idle — on the lane, and in the panel's own view."""
    app.wait_until(lambda: _messages(app, host)["activity"] == "idle", timeout=WAIT,
                   what="the session idle")
    app.wait_until(lambda: (_dump(app) or {}).get("activity") == "idle", timeout=20,
                   what="the panel showing it idle")


def test_a_working_flip_keeps_an_arrowed_to_row(app, rig, held):
    """**A working flip alone moves no highlight** (plan 030 §3.4): `/`
    opened idle and ↓↓ to `plan` (a row that waits for the turn); a turn
    starts under the open menu (`lane.send` never touches the composer) and
    `plan` dims — the highlight STAYS on it: Enter is refused "runs after
    this turn", nothing sent, and Tab still completes `/plan ` for after
    the turn (X7)."""
    host = held["host"]
    _menu_ready(app, host)
    _idle(app, host)
    _type(app, "/")
    m = _wait_menu(app, "/")
    assert _names(m) == MENU_ROWS and not any(r["dimmed"] for r in m["rows"]), m["rows"]
    assert _highlighted(m) == "model", m["rows"]
    _key(app, "ArrowDown")
    _key(app, "ArrowDown")
    app.wait_until(lambda: _highlighted(_menu(app)) == "plan", timeout=20, what="↓↓ to plan")

    sets, prompts = len(rig.sets()), len(rig.verbs("session.prompt"))
    _lane(app, "lane.send", host, text="hold the flip")
    app.wait_until(lambda: _agent_read(held["prompts"], "hold the flip"), timeout=WAIT,
                   what="the agent holding the turn")
    app.wait_until(lambda: {r["name"] for r in (_menu(app) or {}).get("rows", []) if r["dimmed"]} == WAITING_ROWS,
                   timeout=20, what="the waiting rows dimmed under the open menu")
    m = _menu(app)
    assert _highlighted(m) == "plan", f"the working flip moved the highlight: {m['rows']}"
    _key(app, "Enter")
    app.wait_until(lambda: (_menu(app) or {}).get("refusal") == "/plan: runs after this turn",
                   timeout=20, what="Enter on the dimmed row refused")
    assert _draft(app) == "/", "the draft kept"
    _key(app, "Tab")
    app.wait_until(lambda: _draft(app) == "/plan ", timeout=20, what="Tab to complete /plan")
    _settle(0.5)
    assert len(rig.sets()) == sets, f"no mode was sent: {rig.sets()[sets:]}"
    assert [v["params"]["text"] for v in rig.verbs("session.prompt")[prompts:]] == ["hold the flip"], \
        "nothing but the held turn's own prompt"

    held["gate"].release()
    _idle(app, host)
    _type(app, "")


def test_a_catalog_swap_under_the_same_names_resets_the_highlight(app, rig, held):
    """**A new catalog resets the highlight, even under the same names**
    (plan 029 P9; plan 030 FU7, §3.5): with `/` open and the highlight
    arrowed off the first row to `plan`, the session's catalog is replaced by
    one with the SAME rows in the same order and another action behind
    `plan` (another mode id) — and the highlight goes back to where a new
    filter starts, its `start`. The swap: the agent re-advertises
    `research,help` — `help` is craze's own builtin, so the catalog comes out
    the same, and craze restates it anyway because the commands moved — and
    the proxy's `swap-plan` rewrites `plan`'s mode id in that section as it
    comes down. That prompt is a held turn, so the new catalog is filtered
    WORKING: its `start` is `rename`, the first row the turn does not refuse.

    Red-first on the base (71914ad, `start` not yet there, so "the first
    row"): GREEN — FU7 does not reproduce on the screen. The panel replaces
    its menu only on a value change, and a filter answered for the replaced
    menu is no longer shown (by identity), so the render between them
    re-keys the highlight. Kept as the regression pin; the highlight's key
    now names the catalog outright."""
    host = held["host"]
    _menu_ready(app, host)
    _idle(app, host)
    before = _plan_mode(app, host)
    assert before, "the plan row sets a mode"
    swapped = f"{before}-swapped"
    _type(app, "/")
    m = _wait_menu(app, "/")
    assert _names(m) == MENU_ROWS and not any(r["dimmed"] for r in m["rows"]), m["rows"]
    _key(app, "ArrowDown")
    _key(app, "ArrowDown")
    app.wait_until(lambda: _highlighted(_menu(app)) == "plan", timeout=20, what="↓↓ to plan")

    rig.switch("swap-plan", True)
    try:
        _lane(app, "lane.send", host, text="SET-COMMANDS research,help")
        app.wait_until(lambda: _plan_mode(app, host) == swapped, timeout=WAIT,
                       what="the swapped catalog on the lane")
    finally:
        rig.switch("swap-plan", False)
    assert _catalog(app, host) == MENU_ROWS, "the same rows, in the same order"
    app.wait_until(lambda: _highlighted(_menu(app)) == "rename", timeout=20,
                   what="the highlight back where the new filter starts (its first live row)")
    m = _menu(app)
    assert _names(m) == MENU_ROWS and m["open"] is True and _draft(app) == "/", m
    assert m["rows"][0]["dimmed"] is True, f"filtered working: `model` dimmed above `rename`: {m['rows']}"

    # The turn ends; the agent's catalog goes back to `research` alone (the
    # commands moved again, so craze restates the section, unswapped).
    app.wait_until(lambda: _agent_read(held["prompts"], "SET-COMMANDS research,help"), timeout=WAIT,
                   what="the agent holding the swap's turn")
    held["gate"].release()
    _idle(app, host)
    _lane(app, "lane.send", host, text="SET-COMMANDS research")
    app.wait_until(lambda: _plan_mode(app, host) == before, timeout=WAIT, what="the catalog restored")
    held["gate"].release()
    _idle(app, host)
    _type(app, "")


def test_exit_asks_first_and_keep_sends_nothing(app, rig):
    """**`/exit` stops the session, behind the confirm** (plan 029 §3.5, P26),
    on a session of its OWN: Enter on `/exit` opens Stop's confirm with the
    draft kept; Keep closes it and sends NOTHING (no `session.stop`), the
    draft still `/exit`; Enter again and Stop session sends one
    `session.stop` — the session ends and its row leaves — and the draft
    clears."""
    host = _hub_session(app, rig, "shedtest-exit-1", "w-exit")
    _menu_ready(app, host)
    before = len(rig.verbs("session.stop"))
    _type(app, "/exit")
    _wait_menu(app, "/exit")
    _key(app, "Enter")
    app.wait_until(lambda: (_dump(app) or {}).get("stop") == {"confirming": True}, timeout=20,
                   what="Stop's confirm, opened by /exit")
    assert _draft(app) == "/exit"
    app.call("ui.answer_lane_stop", {"stop": False})
    app.wait_until(lambda: (_dump(app) or {}).get("stop") == {"confirming": False}, timeout=20,
                   what="Keep to close the confirm")
    _settle()
    assert len(rig.verbs("session.stop")) == before, "Keep sent nothing"
    assert _draft(app) == "/exit", "and kept the draft"
    assert _row(app, host) is not None, "the session runs on"

    _wait_menu(app, "/exit")
    _key(app, "Enter")
    app.wait_until(lambda: (_dump(app) or {}).get("stop") == {"confirming": True}, timeout=20,
                   what="the confirm again")
    app.call("ui.answer_lane_stop", {"stop": True})
    app.wait_until(lambda: _row(app, host) is None, timeout=WAIT, what="the stopped session's row to leave")
    assert len(rig.verbs("session.stop")) == before + 1, rig.verbs("session.stop")[before:]
    app.wait_until(lambda: _draft(app) == "", timeout=20, what="the draft cleared once the stop took")
    _unmount(app)


def test_a_name_at_create_titles_the_session_from_its_first_frame(app, rig):
    """**"Name (optional)" at create** (plan 029 D14, P26): the sheet offers
    the field on this hub (it takes a title). A name craze normalizes to
    nothing is refused `bad_request` and shown UNDER the field, no id held,
    nothing listed; a real name goes out on the create (the wire carries
    it), and the session is titled from its FIRST frame — never untitled and
    renamed after.

    The first frame is asserted on the WIRE, on what the bridge proxy
    recorded coming down it before the app read it: the hub's answer to the
    create — the session's row — already carries the name, and so does the
    snapshot of the lane connection's FIRST attach. No poll of the app's
    state can prove that (an untitled seed renamed before the first read
    passes any poll). The app's own row, the lane's seeded view and the
    transcript header are then checked to carry the name too — eventual
    checks of what the app shows. One session in that directory."""
    name = "plan 029 desk name"
    cwd = _mkdir_0700(rig.root / "w-named")
    rig.switch("proxy", True)
    before = len(rig.creates())
    replied = len(rig.create_replies())
    d = _open_sheet(app)
    assert d["title_field"] is True, "this hub takes a title"
    _fill(app, cwd=str(cwd), title="\u200b\u202e", prompt="")
    _submit_when_ready(app)
    app.wait_until(lambda: (_sheet(app) or {}).get("state") == "refused", timeout=WAIT,
                   what="craze's refusal of a blank-once-normalized name")
    d = _sheet(app)
    assert d["error"]["code"] == "bad_request" and d["error"]["where"] == "title", d["error"]
    assert d["title_problem"] == "params.title is blank once normalized: send none instead", d
    assert d["cwd_problem"] is None and d["request_id"] is None, d
    assert _rows_in(app, cwd) == [], "the refused create listed nothing"

    _fill(app, title=name)
    _submit_when_ready(app)
    # The FIRST frame, on the wire: the hub's answer to the create — the
    # session's row, recorded before the app read it — already carries the
    # name.
    app.wait_until(lambda: len(rig.create_replies()) - replied >= 2, timeout=WAIT,
                   what="the hub's answer to the titled create, on the wire")
    sent = rig.creates()[before:]
    assert [c.get("title") for c in sent] == ["\u200b\u202e", name], sent
    replies = rig.create_replies()[replied:]
    assert [r["requestId"] for r in replies] == [c["requestId"] for c in sent], (sent, replies)
    refused, created = replies
    assert ((refused["error"] or {}).get("data") or {}).get("code") == "bad_request", refused
    assert created["error"] is None and created["relayed"], created
    answer = created["session"]
    assert (answer.get("row") or {}).get("title") == name, \
        f"the create's own answer — the session's row — is already titled: {answer}"
    host = answer["hostId"]

    # What the app shows — EVENTUAL checks (`_poll`), not the first frame.
    # The roster can list the host before it has read the session's row, and
    # such a row is titled with the workspace's basename until it has: wait
    # for the name, not just for a row.
    rows: list = []

    def titled_row():
        rows[:] = _rows_in(app, cwd)
        return next((r for r in rows if r["display_name"] == name), None)

    try:
        shown = _poll(titled_row, "the new session's row in rc.list, titled")
    except AssertionError as e:
        raise AssertionError(f"the session's row is titled: {rows}") from e
    assert shown["slug"] == host, (shown, answer)
    seeded = _poll(lambda: v if (v := _messages(app, host))["generation"] >= 1 else None,
                   "the lane's seeded view")
    assert seeded["generation"] == 1, seeded["generation"]
    assert (seeded["session"] or {}).get("title") == name, \
        f"the lane's seeded view is titled: {seeded['session']}"

    # The FIRST frame of the lane, on the wire: its connection's first attach
    # for this session (recorded before the lane could seed from it) is a
    # fresh one, answered with a snapshot that already carries the name.
    first = next((a for a in rig.attaches() if a["sessionId"] == answer["sessionId"] and a["error"] is None),
                 None)
    assert first is not None, f"the lane's attach reply is on record: {rig.attaches()}"
    assert first["hostId"] == host and first["relayed"], first
    assert first["cursor"] is False and first["snapshot"] is True, \
        f"the lane's first attach is a fresh one, answered with a snapshot: {first}"
    assert first["title"] == name, f"the lane's FIRST attach snapshot is already titled: {first}"

    app.wait_until(lambda: _sheet(app) is None, timeout=WAIT, what="the sheet to close on Created")
    header = _poll(lambda: r if (r := _dump(app)) and r["session_id"] == host and r["generation"] >= 1 else None,
                   "the transcript's seeded report")
    assert header["target"] == TARGET and header["kind"] == KIND and header["title"] == name, \
        f"the transcript header: {header['title']!r}"
    row = _exactly_one_session_in(app, cwd)
    assert row["slug"] == host and row["display_name"] == name, row
    _unmount(app)


# ---------------------------------------------------------------------------
# (2e) `/effort` and the effort facts (plan 032 §3.2, §3.3 — C3)
# ---------------------------------------------------------------------------
#
# On the permodel session ((2c)'s, cursor's per-model catalogs): grok-4.6 and
# claude-opus-5 offer an `effort` select, composer-2.5 none, glm-5.2 a
# `reasoning` one. Whether `/effort` shows is the shared core's reading of the
# session's SETTINGS (a current model with an effort option), so a model
# switch — a settings change alone, the catalog as it was — moves the row.
# Every change goes out through the rig's proxy (`sets.log`) and reaches the
# agent's own record (`CRAZE_FAKE_DUMP_CALLS`, `_agent_sets`). An ACP session
# states no per-model effort facts (they are a native session's), so its model
# list carries no `effort → <level>` line; the line itself is the unit cells'
# (`laneSettings.test.mjs`), there being no fake host that states the facts.

#: craze's refusal of a level grok-4.6's effort select does not offer: its
#: levels, as the agent spells them, and no `default, ` (no effort facts, so
#: no default level).
GROK_EFFORT_REFUSAL = "no effort {typed}: one of low, medium, high, xhigh"


def _effort_sets(rig: CrazeEnv, before: int) -> list[dict]:
    """The config `session.set`s the proxy carried since `before`."""
    return [e["params"]["setting"] for e in rig.sets()[before:]
            if e["params"]["setting"].get("kind") == "config"]


def _option_current(app: TauriClient, host: str, option: str) -> str | None:
    """The current value of the session's option `option` (`lane.messages`)."""
    for o in (_messages(app, host).get("settings") or {}).get("options", []):
        if o["id"] == option:
            return o["current"]
    return None


def _on_model(app: TauriClient, host: str, model: str) -> None:
    """Move the session to `model` through the production door (`lane.set`) —
    a settings change, no new catalog — and wait until the lane has folded it
    and the PANEL's chip names it: the panel's own read, so the menu the
    composer filters is the new model's too."""
    if (_messages(app, host).get("settings") or {}).get("model") != model:
        _lane(app, "lane.set", host, change={"kind": "model", "id": model})
    app.wait_until(lambda: (_messages(app, host).get("settings") or {}).get("model") == model,
                   timeout=WAIT, what=f"the session on {model}")
    name = next(m["name"] for m in _messages(app, host)["settings"]["models"] if m["id"] == model)
    app.wait_until(lambda: ((_dump(app) or {}).get("settings_chip") or "").split(" · ")[0] == name,
                   timeout=20, what=f"the panel's chip on {name}")


def test_effort_follows_the_model_with_no_new_catalog(app, rig, permodel):
    """**`/effort` shows only while the current model has an effort setting**
    (plan 032 §3.2, PC7): on grok-4.6 it is listed and the lane names its
    effort option; a switch to composer-2.5 — a settings change, the catalog
    unchanged — takes the row out of the menu (every other row where it was)
    and the effort out of the chip, and typed it is refused with the shared
    core's reason, the draft kept, nothing sent; back on grok-4.6 the row
    returns where it was."""
    host = permodel["host"]
    _menu_ready(app, host)
    _type(app, "")
    _on_model(app, host, "grok-4.6")
    on_grok = _catalog(app, host)
    assert "effort" in on_grok, on_grok
    assert _messages(app, host)["effort_option"] == "effort"
    _type(app, "/")
    assert "effort" in _names(_wait_menu(app, "/"))
    _type(app, "")

    before = len(rig.sets())
    _on_model(app, host, "composer-2.5")
    view = _messages(app, host)
    assert _catalog(app, host) == [n for n in on_grok if n != "effort"], \
        f"only the effort row left: {_catalog(app, host)}"
    hidden = {h["name"]: h["reason"] for h in view["slash_menu"]["hidden"]}
    assert hidden.get("effort") == "the current model has no effort setting", hidden
    assert view["effort_option"] is None, view["effort_option"]
    assert _dump(app)["settings_chip"] in ("Composer 2.5", "Composer 2.5 · fast"), \
        f"no effort in the chip: {_dump(app)['settings_chip']}"
    _type(app, "/")
    assert "effort" not in _names(_wait_menu(app, "/")), "the composer's menu lists no /effort"
    _type(app, "/effort")
    _key(app, "Enter")
    app.wait_until(lambda: (_menu(app) or {}).get("refusal")
                   == "/effort: the current model has no effort setting",
                   timeout=20, what="a typed /effort refused on composer-2.5")
    assert _draft(app) == "/effort", "the draft is kept"
    _settle(0.5)
    assert _effort_sets(rig, before) == [] and _settings(app) is None, "nothing sent, no sheet"
    _shot(app, "craze-effort-hidden.png")

    _type(app, "")
    _on_model(app, host, "grok-4.6")
    assert _catalog(app, host) == on_grok, "the row returns where it was"
    _type(app, "/")
    assert "effort" in _names(_wait_menu(app, "/"))
    _type(app, "")


def test_bare_effort_opens_the_sheet_and_no_acp_model_names_an_effort(app, rig, permodel):
    """**Bare `/effort` is the effort picker: the settings sheet** (plan 032
    §3.2, PC8): Enter on `/effort` clears the draft and opens the sheet, its
    effort row the option the lane names; a pick of the row on `/eff` runs it
    too (it takes no argument here, so a pick runs the completed draft).
    Nothing is sent. **An ACP session's model list says nothing of effort**
    (§3.3): no model carries effort facts, and the sheet draws no secondary
    line under any of them — `secondary` is in the dump, `null`."""
    host = permodel["host"]
    _menu_ready(app, host)
    _type(app, "")
    _on_model(app, host, "grok-4.6")
    before = len(rig.sets())
    _type(app, "/effort")
    _wait_menu(app, "/effort")
    _key(app, "Enter")
    app.wait_until(lambda: bool((d := _settings(app)) and d["session_id"] == host), timeout=WAIT,
                   what="the settings sheet, opened by /effort")
    app.wait_until(lambda: _draft(app) == "", timeout=20, what="the picker clearing the draft")
    d = _settings(app)
    assert [r["id"] for r in d["rows"]] == ["model", "effort", "fast", "mode"], d["rows"]
    effort = _row_of(app, "effort")
    assert effort["current"] == _option_current(app, host, "effort"), effort
    assert d["chip"].startswith(f"Grok 4.6 · {effort['current_name']}"), d["chip"]

    models = _messages(app, host)["settings"]["models"]
    assert all(m.get("effort") is None for m in models), f"an ACP session states no effort facts: {models}"
    values = _row_of(app, "model")["values"]
    assert [v["id"] for v in values] == [m["id"] for m in models]
    assert [v["secondary"] for v in values] == [None] * len(values), \
        f"no model of an ACP session says where its effort lands: {values}"
    _shot(app, "craze-effort-sheet.png")

    app.call("ui.close_lane_settings")
    app.wait_until(lambda: _settings(app) is None, timeout=20, what="the sheet to close")
    _type(app, "/eff")
    _wait_menu(app, "/eff")
    app.call("ui.pick_slash_row", {"name": "effort"})
    app.wait_until(lambda: bool((d := _settings(app)) and d["session_id"] == host), timeout=WAIT,
                   what="the settings sheet, opened by a pick of /effort")
    app.wait_until(lambda: _draft(app) == "", timeout=20, what="the pick clearing the draft")
    _settle(0.5)
    assert len(rig.sets()) == before, f"opening the picker sent nothing: {rig.sets()[before:]}"
    app.call("ui.close_lane_settings")
    app.wait_until(lambda: _settings(app) is None, timeout=20, what="the sheet to close")


def test_an_effort_level_is_sent_bound_to_its_model_even_the_current_one(app, rig, permodel):
    """**`/effort <level>` sets the effort from the composer** (plan 032
    §3.2): `/effort low` sends ONE `session.set` — the lane's effort option,
    `low`, bound to the model the menu was resolved on (`forModel`) — the
    agent is asked for it, the session's effort and the chip follow, and the
    draft clears; no sheet opens. `/effort LOW` matches the level by id in any
    case, and — `low` now being the current level — is sent all the same
    (craze's rule: a dropped no-op could lose a concurrent change), where a
    press on the sheet's current value sends nothing."""
    host = permodel["host"]
    calls = permodel["calls"]
    _menu_ready(app, host)
    _type(app, "")
    _on_model(app, host, "grok-4.6")

    def to_level(level):
        _type(app, f"/effort {level}")
        _key(app, "Enter")
        app.wait_until(lambda: _option_current(app, host, "effort") == level, timeout=WAIT,
                       what=f"the session's effort at {level}")
        app.wait_until(lambda: _draft(app) == "", timeout=20, what="the draft cleared")

    # The session is module-scoped: start from a known level other than `low`
    # and leave the effort where it was found, whatever this cell's order.
    start = _option_current(app, host, "effort")
    if start == "low":
        to_level("high")
    try:
        before = len(rig.sets())
        asked = _agent_sets(calls).count("effort=low")

        to_level("low")
        want = {"kind": "config", "id": "effort", "value": "low", "forModel": "grok-4.6"}
        assert _effort_sets(rig, before) == [want], _effort_sets(rig, before)
        assert _agent_sets(calls).count("effort=low") == asked + 1, _agent_sets(calls)
        app.wait_until(lambda: ((_dump(app) or {}).get("settings_chip") or "").startswith("Grok 4.6 · Low"),
                       timeout=20, what="the chip at Low")
        assert (_menu(app) or {}).get("refusal") is None and _settings(app) is None

        _type(app, "/effort LOW")
        _key(app, "Enter")
        app.wait_until(lambda: len(_effort_sets(rig, before)) == 2, timeout=WAIT,
                       what="the current level sent again")
        assert _effort_sets(rig, before) == [want, want], _effort_sets(rig, before)
        app.wait_until(lambda: _draft(app) == "", timeout=20, what="the draft cleared")
        assert (_menu(app) or {}).get("refusal") is None
        assert _option_current(app, host, "effort") == "low"
        _shot(app, "craze-effort-set.png")
    finally:
        if start and _option_current(app, host, "effort") != start:
            to_level(start)


def test_an_effort_level_naming_nothing_is_refused_in_crazes_words(app, rig, permodel):
    """**A level the option does not offer is refused with craze's own text**
    (plan 032 §3.2, PC9): `/effort bogus` reads `no effort bogus: one of low,
    medium, high, xhigh` — the draft kept, nothing sent. `default` is
    reserved for the model's default level, which only effort facts state:
    an ACP session has none, so `/effort default` is refused the same way."""
    host = permodel["host"]
    _menu_ready(app, host)
    _type(app, "")
    _on_model(app, host, "grok-4.6")
    assert _effort_levels(app, host) == ["low", "medium", "high", "xhigh"]
    before = len(rig.sets())
    for typed in ["bogus", "default"]:
        _type(app, f"/effort {typed}")
        _key(app, "Enter")
        app.wait_until(lambda: (_menu(app) or {}).get("refusal") == GROK_EFFORT_REFUSAL.format(typed=typed),
                       timeout=20, what=f"/effort {typed} refused")
        assert _draft(app) == f"/effort {typed}", "the draft is kept"
        if typed == "bogus":
            _shot(app, "craze-effort-refused.png")
    _settle()
    assert len(rig.sets()) == before, f"nothing was sent: {rig.sets()[before:]}"
    _type(app, "")


def test_glm_reasoning_is_its_effort(app, rig, permodel):
    """**A `reasoning` select is an effort** (plan 032 §3.2, craze's
    `EffortOption`): on glm-5.2 the lane names `reasoning` as the effort
    option, `/effort` is listed and the chip shows its value; `/effort <the
    other level>` sends a config change of `reasoning`, bound to glm-5.2, and
    the agent is asked for it. The session goes back to grok-4.6 after."""
    host = permodel["host"]
    calls = permodel["calls"]
    _menu_ready(app, host)
    _type(app, "")
    try:
        _on_model(app, host, "glm-5.2")
        view = _messages(app, host)
        assert view["effort_option"] == "reasoning", view["effort_option"]
        assert "effort" in _catalog(app, host), _catalog(app, host)
        assert _effort_levels(app, host) == ["high", "max"]
        current = _option_current(app, host, "reasoning")
        names = {"high": "High", "max": "Max"}
        app.wait_until(lambda: (_dump(app) or {}).get("settings_chip") == f"GLM 5.2 · {names[current]}",
                       timeout=20, what="the chip naming the reasoning value")
        target = "max" if current != "max" else "high"
        before = len(rig.sets())
        _type(app, f"/effort {target}")
        _key(app, "Enter")
        app.wait_until(lambda: _option_current(app, host, "reasoning") == target, timeout=WAIT,
                       what=f"glm-5.2's reasoning at {target}")
        assert _effort_sets(rig, before) == [
            {"kind": "config", "id": "reasoning", "value": target, "forModel": "glm-5.2"}], \
            _effort_sets(rig, before)
        assert f"reasoning={target}" in _agent_sets(calls), _agent_sets(calls)
        app.wait_until(lambda: (_dump(app) or {}).get("settings_chip") == f"GLM 5.2 · {names[target]}",
                       timeout=20, what="the chip following")
        app.wait_until(lambda: _draft(app) == "", timeout=20, what="the draft cleared")
        _shot(app, "craze-effort-reasoning.png")
    finally:
        _type(app, "")
        _on_model(app, host, "grok-4.6")


# ---------------------------------------------------------------------------
# the same session id on two sheds, and a reopen outliving its shed
# ---------------------------------------------------------------------------

SUPER_ID = "0192f0aa-6666-7000-8000-00000000supr"


def test_an_unsolicited_lane_event_stays_on_its_shed(app, rig, desk):
    """**A lane-event routes by shed and session** (plan 038): the same
    session id is live on two sheds. The desk panel is mounted on it. The
    other shed's host then quits, and that lane's `down` is the terminal
    event. The mounted panel keeps the desk's live transcript — it does not
    go `ended` or take the other shed's banner.

    The view is held first, so a `down` applied off the event cannot be wiped
    by the reread of the mounted lane. Dropping `ev.target === target` in the
    panel's listener paints `ended` from the other shed's `down` and this
    fails. (`lane.stop` is not the event: a fake host refuses `session.stop`.)"""
    twin = rig.fake_host(TWIN, "craze-desk-twin")
    app.wait_until(lambda: _row(app, TWIN) is not None, timeout=WAIT,
                   what="the twin session on the desk shed")
    app.wait_until(lambda: _row(app, TWIN, OTHER) is not None, timeout=WAIT,
                   what="the twin session on the other shed")
    _panel(app, TWIN)
    _lane(app, "lane.open", TWIN, OTHER)
    try:
        app.wait_until(lambda: _messages(app, TWIN, OTHER)["generation"] >= 1, timeout=WAIT,
                       what="the other shed's lane seeded")
        rig.op(twin, {"name": "text", "text": "only on this shed"})
        app.wait_until(
            lambda: any((r.get("text") or "") == "only on this shed"
                        for r in (_dump(app) or {}).get("rows", [])),
            timeout=WAIT, what="the desk panel's own text")
        app.call("ui.hold_lane_view", {"hold": True})
        # The hold event has to land before the other shed's `down`, or the
        # reread of this lane would clear a banner the missing target check painted.
        time.sleep(scaled_timeout(0.5))
        desk.other.op(desk.other_host, {"name": "quit"})
        desk.other_host.wait(timeout=10)
        app.wait_until(lambda: _messages(app, TWIN, OTHER).get("ended") is True, timeout=WAIT,
                       what="the other shed's lane to end")
        deadline = time.monotonic() + scaled_timeout(1.5)
        while time.monotonic() < deadline:
            panel = _dump(app)
            assert panel is not None, "the desk panel stays mounted"
            assert panel["target"] == TARGET and panel["session_id"] == TWIN, panel
            assert panel.get("ended") is not True, panel
            assert not panel.get("stale"), panel
            assert any((r.get("text") or "") == "only on this shed" for r in panel["rows"]), panel["rows"]
            time.sleep(0.05)
        assert _messages(app, TWIN).get("ended") is not True, "the desk lane is still live"
        assert _row(app, TWIN) is not None, "the desk session stays listed"
        assert _row(app, TWIN, OTHER) is None, "the stopped session left the other shed"
    finally:
        try:
            app.call("ui.hold_lane_view", {"hold": False})
        except ShedError:
            pass
        _unmount(app)
        for shed in (DESK, OTHER):
            try:
                app.call("lane.close", {"target": _as_target(shed), "session_id": TWIN})
            except ShedError:
                pass


def test_a_reopen_is_superseded_when_the_shed_is_removed(app, rig, desk):
    """**A reopen that outlives its shed is superseded** (plan 038): Resume is
    held, the shed is removed, and craze's answer says the session resumed but
    was not opened — the note names the removal, and no transcript opens."""
    work = _mkdir_0700(rig.home / "supersede-me")
    _seed_saved(rig, _saved_row(SUPER_ID, "desk-super", work, "a superseded resume",
                                "2026-10-13T10:00:00Z"))
    loader = _write_exec(rig.root / "grok-load-super",
                         f"#!/bin/sh\nexec '{rig.real / 'craze-fake-agent'}' -script grok-load \"$@\"\n")
    rig.set_grok(loader)
    rig.switch("proxy", True)
    before = len(rig.reopens())
    try:
        _open_sheet(app)
        _choose_resume(app)
        app.wait_until(lambda: _saved_of(_sheet(app), SUPER_ID) is not None, timeout=WAIT,
                       what="the saved row")
        with SetGate(rig.root / "hold-reopens", what="reopen") as gate:
            app.call("ui.resume_saved", {"id": SUPER_ID})
            app.wait_until(lambda: len(rig.reopens()) > before, timeout=WAIT,
                           what="the reopen on the wire, held")
            desk.mock.set_sheds([_running_shed(OTHER)])
            app.call("sheds.list")
            app.wait_until(lambda: _status(app, DESK) is None, timeout=WAIT,
                           what="the desk shed to leave the listing")
            gate.release()
            app.wait_until(
                lambda: "removed and added again" in (
                    ((_saved_of(_sheet(app), SUPER_ID) or {}).get("error") or "")),
                timeout=WAIT * 3, what="the superseded note on the saved row")
        replies = [r for r in rig.reopen_replies() if r.get("id") == SUPER_ID]
        assert replies, "craze answered the reopen"
        opened = replies[-1].get("hostId")
        assert opened, replies[-1]
        panel = _dump(app)
        # A resumed transcript is addressed by the new host id, not by the
        # saved id — either one on screen means the superseded reopen opened.
        assert panel is None or panel.get("session_id") not in {SUPER_ID, opened}, \
            (panel, opened)
        assert _sheet(app) is not None, "the sheet stays, to say why it was not opened"
    finally:
        desk.mock.set_sheds([_running_shed(DESK), _running_shed(OTHER)])
        try:
            app.call("sheds.list")
        except ShedError:
            pass
        rig.switch("proxy", False)
        rig.set_grok(rig.grok_echo)
        if _sheet(app) is not None:
            _close_sheet(app)
        if _dump(app) is not None:
            _unmount(app)
        app.wait_until(lambda: _row(app, FAKE_HOST) is not None, timeout=WAIT,
                       what="the desk shed's craze back after it was re-listed")


# ---------------------------------------------------------------------------
# (3) the row merge — a roost tab and a craze row on the same shed
# ---------------------------------------------------------------------------


def test_a_craze_tab_folds_into_its_hub_row_and_returns_when_the_feed_drops(app, rig, roost):
    """**D4 literally** (plan 025 §3.6.3): a roost tab owned `(craze, X)` is
    absorbed into the hub row whose providerSessionId is X — one row, the
    hub's, carrying the tab's id — and with the hub feed down roost's row
    stands alone again, beside the hub row's last-known, STALE copy.

    LAST of the desk app's cells: it renames the shed's craze so nothing can
    redial, and stops the hub."""
    fake = _row(app, FAKE_HOST)
    provider_session = fake.get("provider_session_id")
    assert provider_session, f"the fake host's row names its provider session: {fake}"
    roost.add_tab(CRAZE_TAB, cwd=str(rig.work), title="craze", source="craze",
                  session_id=provider_session, lifecycle="working")
    app.wait_until(lambda: (_row(app, FAKE_HOST) or {}).get("tab_id") == str(CRAZE_TAB),
                   timeout=WAIT, what="the tab folded into the hub row")
    assert not [r for r in _rows(app) if r.get("source") == "roost" and r.get("slug") == str(CRAZE_TAB)], \
        "an absorbed craze tab is not also a roost row"

    # The feed goes down for good: no craze to redial, and the hub stopped.
    (rig.path_dir / "craze").rename(rig.path_dir / "craze.off")
    rig.sigterm_hub()
    app.wait_until(lambda: any(r.get("source") == "roost" and r["slug"] == str(CRAZE_TAB)
                               for r in _rows(app)),
                   timeout=WAIT, what="roost's row back once the feed is down")
    retained = _row(app, FAKE_HOST)
    assert retained["stale"] is True and retained["approximate"] is True, retained
    assert "tab_id" not in retained, "nothing is absorbed while the feed is down"
    assert _status(app)["craze"]["state"] in ("offline", "absent")


# ---------------------------------------------------------------------------
# (4) not installed — and the host's own craze never answers
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# (5) remote: attach-only, through a fake ssh
# ---------------------------------------------------------------------------


def _fake_ssh(root: Path) -> str:
    """A stand-in for `ssh` that runs each remote command in the jail its
    destination's USER names, recording every command first.

    * `-O exit` is a recorded no-op (each one's control path is appended to
      `exits.log`), held while the root's `wedge-exit` switch exists — a
      wedged master (plan 026 §3.3); `-O check` finds no master (there is no
      master process here); a remote `true` (roost's warm-up) succeeds;
      roost's `client-bridge` chain pumps to the jail's FakeRoost when the
      shed has one (`$jail/socket` plus `$HOME/.local/bin/roost-session`),
      and is `command not found` otherwise.
    * **A craze command naming an absolute ladder rung is REFUSED and
      recorded, never run** — the production ladder would reach this host's
      own craze there, and the remote dials must be the jailed composition.
      (roost's own bootstrap probe, which these machines also get, is not a
      craze command and is left alone.)
    * Everything else runs as `/bin/sh -c "$cmd"` under exactly the jail's
      `HOME`, `CRAZE_HOME`, `CRAZE_RUNTIME_DIR` and `PATH` (its own `bin`,
      which holds `sh` beside `craze`). A craze command (one `'sh' '-c' '…'`:
      the ladder, which `exec`s craze) is EXEC'd, so the process this fake ssh is
      becomes the craze process itself: its recorded pid (`pids/<record>`) is
      the bridge, and signalling it ends the connection the way a dropped ssh
      would (plan 026 §3.2).
    * Switches in the JAIL's root (plan 026 §3.2): `probe-127` makes the
      find-only probe exit 127 (the ladder's not-found) before running
      anything; `hold-roster` (its content a number N) holds the (N+1)-th
      `bridge --hub` of that jail — `--no-start` or not — recording its
      record's name in `held`, until the switch is removed, and lets every
      other one through.
    * **`bridge --hub --no-start`** (plan 032 §3.5) is matched BEFORE the
      plain bridge: it runs the REAL 0.2.0 bridge with the flag (attach to a
      running hub, else exit 3 and start none) — unless the jail's `craze-0.1`
      switch exists, which emulates a craze older than 0.2.0: the flag
      refused with 0.1.x's own line, exit 1, nothing run.
    """
    return f"""#!/bin/sh
set -u
root='{root}'
ctl=
want=0
prev=
is_exit=0
is_check=0
dest=
cmd=
for arg in "$@"; do
    if [ "$want" -eq 1 ]; then ctl="$arg"; want=0; fi
    if [ "$arg" = "-S" ]; then want=1; fi
    if [ "$prev" = "-O" ] && [ "$arg" = "exit" ]; then is_exit=1; fi
    if [ "$prev" = "-O" ] && [ "$arg" = "check" ]; then is_check=1; fi
    case "$arg" in
        *" "*) ;;
        *@*) dest="$arg" ;;
    esac
    prev="$arg"
    cmd="$arg"
done
if [ "$is_exit" -eq 1 ]; then
    printf 'exit %s\n' "$ctl" >> "$root/exits.log"
    while [ -e "$root/wedge-exit" ]; do sleep 0.1; done
    if [ -n "$ctl" ]; then rm -f "$ctl"; fi
    exit 0
fi
if [ "$is_check" -eq 1 ]; then
    printf 'Control socket connect(%s): No such file or directory\n' "$ctl" >&2
    exit 255
fi
if [ -n "$ctl" ] && [ ! -e "$ctl" ]; then : > "$ctl"; fi
user=${{dest##*://}}
user=${{user%@*}}
user=${{user%%:*}}
jail="$root/jails/$user"
# A refusal is marked BEFORE the command is recorded, so a reader that sees the
# record can trust the marker's absence.
refuse=0
case "$cmd" in
  *craze*)
    case "$cmd" in
      */usr/local/bin*|*/opt/homebrew/bin*) refuse=1; : > "$root/refused" ;;
    esac
    ;;
esac
rec=$(mktemp "$root/cmds/$user.XXXXXX")
printf '%s' "$cmd" > "$rec"
printf '%s' "$$" > "$root/pids/${{rec##*/}}"
if [ "$refuse" -eq 1 ]; then
    printf '%s\\n' 'fake ssh: refused a craze command naming an absolute rung' >&2
    exit 255
fi
if [ "$cmd" = "true" ]; then exit 0; fi
case "$cmd" in
  *client-bridge*)
    p="$jail/h/.local/bin/roost-session"
    socket=
    if [ -f "$jail/socket" ]; then socket=$(cat "$jail/socket"); fi
    if [ -x "$p" ] && [ -n "$socket" ]; then
        exec env -i HOME="$jail/h" PATH="/usr/bin:/bin" SHED_FAKE_ROOST_SOCKET="$socket" "$p" client-bridge
    fi
    printf '%s\\n' 'roost-session: command not found' >&2
    exit 127
    ;;
esac
if [ ! -d "$jail" ]; then
    printf '%s\\n' "ssh: Could not resolve hostname $dest" >&2
    exit 255
fi
case "$cmd" in
  *"bridge --hub --no-start"*)
    if [ -e "$jail/craze-0.1" ]; then
        printf '%s\\n' 'craze bridge: unknown or malformed flag; see craze bridge --help' >&2
        exit 1
    fi
    ;;
esac
case "$cmd" in
  *"providers --hub --json"*)
    if [ -e "$jail/probe-127" ]; then
        printf '%s\\n' 'sh: 1: craze: not found' >&2
        exit 127
    fi
    ;;
  *"bridge --hub"*)
    if [ -e "$jail/hold-roster" ]; then
        n=$(grep -l -F 'bridge --hub' "$root/cmds/$user".* 2>/dev/null | wc -l)
        pass=$(cat "$jail/hold-roster")
        if [ "$n" -eq $((pass + 1)) ]; then
            printf '%s' "${{rec##*/}}" > "$jail/held"
            while [ -e "$jail/hold-roster" ]; do sleep 0.1; done
        fi
    fi
    ;;
esac
case "$cmd" in
  "'sh' '-c' "*craze*|"sh -c "*craze*) exec env -i HOME="$jail/h" CRAZE_HOME="$jail/ch" CRAZE_RUNTIME_DIR="$jail/r" \\
      PATH="$jail/bin" /bin/sh -c "exec $cmd" ;;
esac
exec env -i HOME="$jail/h" CRAZE_HOME="$jail/ch" CRAZE_RUNTIME_DIR="$jail/r" \\
    PATH="$jail/bin" /bin/sh -c "$cmd"
"""


#: The remote machines' jails: `(user, kind)` — `kind` as `CrazeEnv` takes it.
MACHINE_JAILS = (("craze-dormant", "recipe"), ("craze-live", "recipe"), ("craze-old", "old"))


class Record:
    """One remote command the fake ssh recorded: its record's name, its text,
    the pid the fake ssh ran as, and when it was recorded."""

    def __init__(self, path: Path, pids: Path):
        self.name = path.name
        self.text = path.read_text()
        pid = pids / path.name
        self.pid = int(pid.read_text()) if pid.exists() and pid.read_text().isdigit() else 0
        self.at = path.stat().st_mtime_ns

    def __repr__(self) -> str:
        return f"Record({self.name}, pid={self.pid}, {self.text[-40:]!r})"


class Remote:
    """The remote module rig: a fake `ssh`, and one jail per machine (or shed:
    a shed's ssh user is its name) — each a `CrazeEnv` whose `bin` also holds
    `sh` (the remote command is `sh -c …`)."""

    def __init__(self, bins: Path, jails=MACHINE_JAILS, prefix: str = "shcr-"):
        self.root = Path(tempfile.mkdtemp(prefix=prefix, dir="/tmp")).resolve()
        _mkdir_0700(self.root / "cmds")
        _mkdir_0700(self.root / "pids")
        _mkdir_0700(self.root / "jails")
        self.jails: dict[str, CrazeEnv] = {}
        for name, kind in jails:
            jail = self.root / "jails" / name
            env = CrazeEnv(bins, _mkdir_0700(jail), jail / "h", kind=kind)
            os.symlink("/bin/sh", env.path_dir / "sh")
            self.jails[name] = env
        # The dormant jail's sentinel: an absolute rung under ITS HOME.
        self.sentinel_log = self.root / "sentinel.log"
        if "craze-dormant" in self.jails:
            _write_exec(self.jails["craze-dormant"].home / ".nix-profile" / "bin" / "craze",
                        f"#!/bin/sh\necho ran >> '{self.sentinel_log}'\nexit 2\n")
        self.ssh = _write_exec(self.root / "ssh", _fake_ssh(self.root))

    def commands(self, user: str) -> list[str]:
        return [p.read_text() for p in sorted((self.root / "cmds").glob(f"{user}.*"))]

    def records(self, user: str) -> list[Record]:
        """Every command `user`'s jail was sent, in the order recorded."""
        recs = [Record(p, self.root / "pids") for p in (self.root / "cmds").glob(f"{user}.*")]
        return sorted(recs, key=lambda r: (r.at, r.name))

    def live_bridges(self, user: str) -> list[int]:
        """The recorded pids of `user`'s `bridge --hub` commands that still run
        that jail's craze — checked against its program path, so a reused pid
        is never one of them."""
        real = str(self.jails[user].real)
        return [r.pid for r in self.records(user)
                if "bridge --hub" in r.text and r.pid > 1 and _program_args(r.pid).startswith(real)]

    def teardown(self) -> list[int]:
        left: list[int] = []
        for env in self.jails.values():
            left += env.teardown()
        shutil.rmtree(self.root, ignore_errors=True)
        return left


def _craze_state(app: TauriClient, name: str) -> dict:
    return ((_status(app, name) or {}).get("craze") or {})


def _craze_records(rig: "Remote", user: str) -> list["Record"]:
    """`user`'s craze commands (roost's own bootstrap steps left out), in
    order."""
    return [r for r in rig.records(user) if "craze" in r.text]


def _is_probe(text: str) -> bool:
    return "providers --hub --json" in text


def _is_no_start(text: str) -> bool:
    return "bridge --hub --no-start" in text


def _is_plain_bridge(text: str) -> bool:
    return "bridge --hub" in text and "--no-start" not in text


def _live_hubs(env: "CrazeEnv") -> list[int]:
    """The hubs of `env`'s namespace still running ITS private craze — a
    record whose pid is gone (a hub stopped by signal) is not one."""
    return [pid for pid in env.hub_pids() if _program_args(pid).startswith(str(env.real))]


# ---------------------------------------------------------------------------
# (5b) `--no-start` (plan 032 §3.5, W5): the race closed, and the fallback
# ---------------------------------------------------------------------------

#: Two sheds, each with a hub running BEFORE launch (the harness's own bridge
#: holds it) and its switch set before the app's first dial: `craze-race`'s
#: roster dial is HELD (`hold-roster` 0) so the cell can end its hub between
#: the probe and the bridge; `craze-legacy` emulates a craze older than 0.2.0
#: (`craze-0.1`: `--no-start` refused).
RACE_MACHINE = "craze-race"
LEGACY_MACHINE = "craze-legacy"
LEGACY_FAKE_HOST = "0b0b0b0b0b0b"
NO_START_JAILS = ((RACE_MACHINE, "recipe"), (LEGACY_MACHINE, "recipe"))
#: The app's log line when a host's dial falls back (`SshCrazeDial::fall_back`).
FELL_BACK = "does not know `bridge --hub --no-start`"


@pytest.fixture(scope="module")
def no_start_rig(bins):
    """The fake ssh, the two jails, their hubs and their switches."""
    r = Remote(bins, jails=NO_START_JAILS, prefix="shcn-")
    holders: dict[str, Bridge] = {}
    try:
        r.jails[LEGACY_MACHINE].fake_host(LEGACY_FAKE_HOST, "craze-legacy-fake")
        for name, _ in NO_START_JAILS:
            holders[name] = r.jails[name].bridge()
            assert holders[name].call("hello", HELLO)["endpoint"]["kind"] == "hub"
        (r.jails[RACE_MACHINE].root / "hold-roster").write_text("0")
        (r.jails[LEGACY_MACHINE].root / "craze-0.1").touch()
        r.holders = holders  # type: ignore[attr-defined]
        yield r
    finally:
        for env in r.jails.values():
            for switch in ("hold-roster", "craze-0.1"):
                (env.root / switch).unlink(missing_ok=True)
        for holder in holders.values():
            holder.close()
        left = r.teardown()
        assert not left, f"craze processes left behind: {left}"


@pytest.fixture(scope="module")
def app_no_start(no_start_rig):
    """The two W5 sheds, listed by a private mock and reached through the fake ssh.

    The mock, the runtime dir and the app are one `ExitStack`, so a launch
    that fails after the mock is up still stops it and removes the dir."""
    with contextlib.ExitStack() as stack:
        m = MockShedServer()
        m.set_sheds([_running_shed(name) for name, _ in NO_START_JAILS])
        m.start()
        stack.callback(m.stop)
        runtime_dir = Path(tempfile.mkdtemp(prefix="shns-", dir="/tmp")).resolve()
        stack.callback(lambda: shutil.rmtree(runtime_dir, ignore_errors=True))
        started = _launch(m, runtime_dir=runtime_dir, ssh_bin=no_start_rig.ssh)
        stack.callback(lambda: _stop(*started))
        client = started[0]
        client.log_path = runtime_dir / "craze-ui.log"  # type: ignore[attr-defined]
        yield client


def test_a_hub_gone_between_the_probe_and_the_bridge_leaves_the_source_dormant(
        app_no_start, no_start_rig):
    """**The race is closed** (plan 032 §3.5): the probe finds the hub, the
    roster's dial is held, and the hub is ended before that dial runs. The
    dial is `bridge --hub --no-start`, so it finds no hub and starts none
    (exit 3): the source goes DORMANT — no row listed — and NO hub is born
    (the jail's hub count stays 0). Its next craze command is a probe, on the
    30 s dormant clock, not a redial."""
    app = app_no_start
    jail = no_start_rig.jails[RACE_MACHINE]
    app.wait_until(lambda: (jail.root / "held").exists(), timeout=WAIT,
                   what="the roster's dial to be held behind the probe")
    recs = _craze_records(no_start_rig, RACE_MACHINE)
    held = (jail.root / "held").read_text().strip()
    assert [r.name for r in recs if not _is_probe(r.text)] == [held], recs
    assert _is_no_start(recs[-1].text) and _is_probe(recs[0].text), recs
    assert _craze_state(app, RACE_MACHINE).get("state") != "live"

    # The hub goes, between the probe that saw it and the bridge behind it.
    no_start_rig.holders[RACE_MACHINE].close()
    jail.sigterm_hub()
    deadline = time.monotonic() + scaled_timeout(WAIT)
    while _live_hubs(jail) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not _live_hubs(jail), "the hub did not stop"

    (jail.root / "hold-roster").unlink()
    released = time.monotonic()
    app.wait_until(lambda: _craze_state(app, RACE_MACHINE).get("state") == "dormant",
                   timeout=WAIT, what="the source to go dormant on the bridge's exit 3")
    assert not _rows(app, RACE_MACHINE), "dormant: nothing listed"
    assert not _live_hubs(jail), "the find-only bridge started a hub"

    seen = len(_craze_records(no_start_rig, RACE_MACHINE))
    app.wait_until(lambda: len(_craze_records(no_start_rig, RACE_MACHINE)) > seen,
                   timeout=45, what="the dormant source's next craze command")
    after = _craze_records(no_start_rig, RACE_MACHINE)[seen:]
    assert all(_is_probe(r.text) for r in after), f"dormant: only the probe: {after}"
    assert time.monotonic() - released >= 20, "the dormant clock, not a redial's backoff"
    assert not _live_hubs(jail), "still no hub"
    assert not any(_is_plain_bridge(r.text)
                   for r in _craze_records(no_start_rig, RACE_MACHINE)), "a plain bridge ran"
    _shot(app, "craze-no-start-race.png")


def test_a_craze_older_than_0_2_falls_back_once_and_goes_live(app_no_start, no_start_rig):
    """**A craze older than 0.2.0 falls back, once** (plan 032 PC12): its
    roster's `--no-start` is refused (0.1.x's own line, exit 1), the host's
    ONE dial swaps to the older way — the probe, then `bridge --hub` — and
    the roster goes live with its row. A lane opened on that row dials the
    older way too: `--no-start` was sent exactly once, and the app said so
    once."""
    app = app_no_start
    machine = LEGACY_MACHINE
    app.wait_until(lambda: _craze_state(app, machine).get("state") == "live",
                   timeout=WAIT, what="the 0.1.x machine live through the fallback")
    app.wait_until(lambda: _row(app, LEGACY_FAKE_HOST, machine) is not None, timeout=WAIT,
                   what="its fake host's row")
    recs = _craze_records(no_start_rig, machine)
    kinds = ["probe" if _is_probe(r.text) else "no-start" if _is_no_start(r.text)
             else "bridge" if _is_plain_bridge(r.text) else r.text for r in recs]
    assert kinds[:4] == ["probe", "no-start", "probe", "bridge"], kinds

    args = {"target": _as_target(machine), "session_id": LEGACY_FAKE_HOST}
    app.call("lane.open", args)
    try:
        app.wait_until(lambda: app.call("lane.messages", args)["generation"] >= 1,
                       timeout=WAIT, what="the seeded lane on the 0.1.x machine")
        recs = _craze_records(no_start_rig, machine)
        assert sum(_is_no_start(r.text) for r in recs) == 1, f"--no-start once: {recs}"
        assert sum(_is_plain_bridge(r.text) for r in recs) == 2, \
            f"the roster's and the lane's plain bridge: {recs}"
        assert _is_probe(recs[-2].text) and _is_plain_bridge(recs[-1].text), \
            f"the lane's dial probed first: {recs}"
    finally:
        app.call("lane.close", args)
    log = app.log_path.read_text(errors="replace")
    assert log.count(FELL_BACK) == 1, f"the fallback is logged once: {log.count(FELL_BACK)}"


# ---------------------------------------------------------------------------
# (6) a running shed's craze: offer, don't list (plan 026 §3.2, shed#399)
# ---------------------------------------------------------------------------

#: The sheds the shed instance's private mock lists running, each with its own
#: jail (a shed's ssh user is its name) — so each cell's craze is its own:
#: `czoffer` is created on, `czold` runs the real v0.0.1, `czprobe` has its
#: probe switched, `czstop` is stopped, `czabsent` has no craze at all.
SHED_JAILS = (("czoffer", "recipe"), ("czold", "old"), ("czprobe", "recipe"),
              ("czstop", "recipe"), ("czabsent", "empty"))
TOO_OLD_NOTE = "craze on this shed is too old; update it"


def _shed_target(name: str) -> str:
    return f"roost:{SERVER}/{name}"


@pytest.fixture(scope="module")
def shed_rig(bins):
    """The fake ssh and one jail per running shed."""
    r = Remote(bins, jails=SHED_JAILS, prefix="shcs-")
    absent = r.jails["czabsent"]
    r.absent_sentinel = r.root / "absent-sentinel.log"
    _write_exec(absent.home / ".nix-profile" / "bin" / "craze",
                f"#!/bin/sh\necho ran >> '{r.absent_sentinel}'\nexit 2\n")
    try:
        yield r
    finally:
        for env in r.jails.values():
            for switch in ("hold-roster", "probe-127"):
                (env.root / switch).unlink(missing_ok=True)
        left = r.teardown()
        assert not left, f"craze processes left behind: {left}"


@pytest.fixture(scope="module")
def shed_mock():
    """A private mock shed-server listing the cells' sheds running — the
    session mock's sheds (and its per-test reset) never reach this instance."""
    m = MockShedServer()
    m.set_sheds([_running_shed(name) for name, _ in SHED_JAILS])
    m.start()
    try:
        yield m
    finally:
        m.stop()


@pytest.fixture(scope="module")
def app_shed(shed_rig, shed_mock):
    """No local craze, no machines (`config-craze-shed.yaml`): one server whose
    running sheds reach their jails through the fake ssh — so each shed has an
    attach-only craze source, and no roost-session to list it."""
    runtime_dir = Path(tempfile.mkdtemp(prefix="shsh-", dir="/tmp")).resolve()
    started = _launch(shed_mock, runtime_dir=runtime_dir, ssh_bin=shed_rig.ssh)
    try:
        yield started[0]
    finally:
        _stop(*started)
        shutil.rmtree(runtime_dir, ignore_errors=True)


def _offered(app: TauriClient, name: str) -> dict | None:
    """The shed's `rc.list` `shed_craze` entry, or None."""
    return next((e for e in app.call("rc.list").get("shed_craze") or []
                 if e["origin"] == _shed_target(name)), None)


def _offered_as(app: TauriClient, name: str) -> dict:
    return (_offered(app, name) or {}).get("craze") or {}


def _listed(app: TauriClient, name: str) -> bool:
    """Whether the shed is a LISTED host: a status row of `rc.list`."""
    return any(m.get("origin") == _shed_target(name) for m in app.call("rc.list").get("hosts") or [])


def _shed_row(app: TauriClient, name: str) -> dict | None:
    """The running shed's Sheds-pane row as rendered (`shed_roost.dump`)."""
    return (app.call("shed_roost.dump")["sheds"] or {}).get(_shed_target(name))


def _shed_craze_commands(rig: Remote, name: str) -> list[str]:
    return [r.text for r in rig.records(name) if "craze" in r.text]


def _offered_on_its_row(app: TauriClient, name: str) -> None:
    """Wait for the dormant shed's entry, then for its Sheds-pane row's New
    craze session (the pane on screen)."""
    app.wait_until(lambda: _offered_as(app, name).get("state") == "dormant", timeout=WAIT,
                   what=f"{name} offered as dormant")
    app.navigate("sheds")
    app.wait_until(lambda: (_shed_row(app, name) or {}).get("craze_create") is True,
                   timeout=20, what=f"{name}'s row to offer New craze session")


def test_a_dormant_shed_offers_craze_on_its_row(app_shed, shed_rig):
    """**A dormant shed is offered craze, not listed** (plan 026 §3.2, shed#399).
    A running shed whose find-only probe says no hub runs there offers New
    craze session on its Sheds-pane row, and is NOT a listed host; until the
    click, the fake ssh carried only the probe.

    The click opens the sheet with its options loaded — and with no note —
    while the roster's `Ready` is HELD BACK (the fake ssh holds the roster's
    `bridge --hub`, the second, behind the sheet's), so the shed is still
    unlisted and only its `shed_craze` entry says what its craze is: Create
    is enabled. A create then lists the shed."""
    app = app_shed
    name = "czoffer"
    target = _shed_target(name)
    jail = shed_rig.jails[name]
    _offered_on_its_row(app, name)
    assert not _listed(app, name), "a dormant shed is not a listed host"
    assert _shed_row(app, name)["craze_note"] is None
    _shot(app, "craze-shed-offer.png")
    cmds = _shed_craze_commands(shed_rig, name)
    assert cmds and all("providers --hub --json" in c for c in cmds), \
        f"before the click, the find-only probe and nothing else: {cmds}"
    assert not jail.hub_pids(), "no hub before the click"

    (jail.root / "hold-roster").write_text("1")
    try:
        app.call("ui.show_craze_create", {"target": target})
        seen: list[dict] = []

        def loaded() -> bool:
            d = _sheet(app)
            if not (d and d.get("target") == target):
                return False
            seen.append(d)
            return d["state"] != "loading"

        app.wait_until(loaded, timeout=WAIT, what="the sheet's options")
        d = seen[-1]
        assert d["state"] == "idle", d
        assert [p["id"] for p in d["providers"]] == ["cursor", "grok", "claude", "antigravity", "native"], d["providers"]
        # The roster has dialled, and is held: still unlisted, still dormant.
        app.wait_until(lambda: (jail.root / "held").exists(), timeout=WAIT,
                       what="the roster's bridge --hub to be held")
        assert not _listed(app, name), "the roster's Ready is held back: the shed is unlisted"
        assert _offered_as(app, name).get("state") == "dormant"
        d = _fill(app, cwd=str(jail.work))
        assert d["create_enabled"] is True, f"Create is disabled before the roster's Ready: {d}"
        assert d["note"] is None, d
        assert all(d["note"] is None for d in seen), \
            f"the sheet read the unlisted shed as without craze: {[d['note'] for d in seen]}"
        # The first bridge --hub is the sheet's: none ran before the click, no
        # hub ran (a roster dial — `--no-start`, plan 032 — never starts one),
        # and the second — the one held — is the roster's.
        bridges = [r for r in shed_rig.records(name) if "bridge --hub" in r.text]
        held = (jail.root / "held").read_text().strip()
        assert len(bridges) >= 2 and bridges[0].name != held and bridges[1].name == held, \
            (bridges, held)
        _shot(app, "craze-shed-sheet.png")

        _submit_when_ready(app)
        app.wait_until(lambda: _sheet(app) is None, timeout=WAIT, what="the sheet to close on Created")
        app.wait_until(lambda: _listed(app, name), timeout=WAIT, what="the shed listed by its create")
        assert _offered(app, name) is None, "listed now: no longer a shed_craze entry"
        app.wait_until(lambda: bool(_rows(app, name)), timeout=WAIT,
                       what="the created session listed on the shed")
        _shot(app, "craze-shed-listed.png")
    finally:
        (jail.root / "hold-roster").unlink(missing_ok=True)
        app.call("ui.close_craze_create")
        app.call("ui.close_lane")
    app.wait_until(lambda: _dump(app) is None, timeout=20, what="the transcript panel to unmount")


def test_a_too_old_shed_says_so_on_its_row(app_shed, shed_rig):
    """**A too-old shed says so on its row** (plan 026 §3.2): the real craze
    v0.0.1 in a running shed reads too old — its `shed_craze` entry — and its
    Sheds-pane row shows the note and no New craze session; it is not listed,
    and nothing but the probe reached it."""
    app = app_shed
    name = "czold"
    app.wait_until(lambda: _offered_as(app, name).get("cause") == "too_old", timeout=WAIT,
                   what=f"{name} read as too old")
    assert not _listed(app, name), "a too-old shed is not a listed host"
    app.navigate("sheds")
    app.wait_until(lambda: (_shed_row(app, name) or {}).get("craze_note"), timeout=20,
                   what="the too-old shed's row note")
    row = _shed_row(app, name)
    assert row["craze_note"] == TOO_OLD_NOTE, row
    assert row["craze_create"] is False, "too old: no create entry"
    cmds = _shed_craze_commands(shed_rig, name)
    assert cmds and all("providers --hub --json" in c for c in cmds), cmds
    _shot(app, "craze-shed-too-old.png")


def test_a_dormant_shed_offer_follows_its_probe(app_shed, shed_rig):
    """**The offer follows the probe** (plan 026 §3.2), with the sheet closed —
    so the source stays dormant and keeps probing: a probe that exits 127 (not
    installed) takes the row's New craze session away, and a probe that says
    no hub again brings it back, each on the UI's own re-read. No
    `bridge --hub` ran.

    An OPEN sheet births the hub and the roster attaches, so the loop stops
    probing; the sheet's half is therefore its own: with the probe switched
    to exit 127, the roster's bridge is killed (by the pid the fake ssh
    recorded), the source probes, and the open sheet shows the note and
    disables Create."""
    app = app_shed
    name = "czprobe"
    target = _shed_target(name)
    jail = shed_rig.jails[name]
    probe_127 = jail.root / "probe-127"
    app.wait_until(lambda: _offered_as(app, name).get("state") == "dormant", timeout=WAIT,
                   what=f"{name} offered as dormant")
    early = _offered_as(app, name)
    assert early.get("create_title") is False, early
    assert early.get("create_options") is False, early
    app.navigate("sheds")
    app.wait_until(lambda: (_shed_row(app, name) or {}).get("craze_create") is True, timeout=20,
                   what="its row to offer it")
    probe_127.touch()
    try:
        # The next dormant probe (every 30 s) is the one that exits 127.
        app.wait_until(lambda: (_shed_row(app, name) or {}).get("craze_create") is False,
                       timeout=45, what="the offer to go once the probe exits 127")
        assert _offered(app, name) is None, "not installed: no entry"
        probe_127.unlink()
        # Not installed re-probes every 30 s too.
        app.wait_until(lambda: (_shed_row(app, name) or {}).get("craze_create") is True,
                       timeout=45, what="the offer back once the probe says no hub")
    finally:
        probe_127.unlink(missing_ok=True)
    assert not any("bridge --hub" in c for c in shed_rig.commands(name)), \
        "the sheet was closed: nothing dialled bridge --hub"

    # Anchor the wake to a probe that just landed, so the next background
    # probe is a full 30 s away. The attach has to happen inside that gap.
    seen = sum(_is_probe(r.text) for r in _craze_records(shed_rig, name))
    app.wait_until(lambda: sum(_is_probe(r.text) for r in _craze_records(shed_rig, name)) > seen,
                   timeout=45, what="a fresh dormant probe")
    dormant = _offered_as(app, name)
    assert dormant.get("state") == "dormant", dormant
    assert dormant.get("create_title") is False, dormant
    assert dormant.get("create_options") is False, dormant
    probes = sum(_is_probe(r.text) for r in _craze_records(shed_rig, name))
    d = _open_sheet(app, target)
    assert d["state"] == "idle" and d["note"] is None, d
    _wait_unscaled(
        lambda: _listed(app, name) and (_status(app, target) or {}).get("craze", {}).get("state") == "live",
        22, "the roster to attach from the sheet, inside the probe interval")
    extra = sum(_is_probe(r.text) for r in _craze_records(shed_rig, name)) - probes
    assert extra <= 1, \
        "the roster attached on the sheet's dial, not on another probe cycle"
    assert (_status(app, target) or {}).get("craze", {}).get("create_title") is True
    app.wait_until(lambda: (_sheet(app) or {}).get("title_field") is True, timeout=WAIT,
                   what="the Name field once the woken hub says it takes a title")
    d = _fill(app, cwd=str(jail.work))
    assert d["create_enabled"] is True, d
    probe_127.touch()
    try:
        pids = shed_rig.live_bridges(name)
        assert pids, "the roster's bridge runs: " + repr(
            [(r.pid, _program_args(r.pid)) for r in shed_rig.records(name) if "bridge --hub" in r.text])
        for pid in pids:
            # Guarded twice: `live_bridges` matched the program path, and it
            # is read again just before the signal (a pid can be reused).
            if pid > 1 and _program_args(pid).startswith(str(jail.real)):
                os.kill(pid, signal.SIGTERM)
        want = f"craze is not installed on {target}"
        app.wait_until(lambda: (_sheet(app) or {}).get("note") == want, timeout=WAIT,
                       what="the open sheet to say craze is gone")
        d = _sheet(app)
        assert d["create_enabled"] is False, d
        assert d["values"].get("Directory") == str(jail.work), "the form is kept"
        _shot(app, "craze-shed-sheet-gone.png")
    finally:
        probe_127.unlink(missing_ok=True)
        _close_sheet(app)


def test_a_stopped_dormant_shed_leaves_its_row(app_shed, shed_rig, shed_mock):
    """**A stopped dormant shed leaves its row** (plan 026 §3.2): stopping it
    in the mock server takes away its offer on the app's own shed refresh —
    no refresh by hand: the removal of a shed that was only OFFERED (never
    listed) still tells the UI to re-read."""
    app = app_shed
    name = "czstop"
    _offered_on_its_row(app, name)
    _, sheds = shed_mock.snapshot()
    shed_mock.set_sheds([dict(s, status="stopped") if s["name"] == name else s
                         for s in sheds or []])
    app.wait_until(lambda: _shed_row(app, name) is None, timeout=WAIT,
                   what="the stopped shed's row to leave on the app's own refresh")
    assert _offered(app, name) is None, "a stopped shed is no entry"
    assert not any("bridge --hub" in c for c in shed_rig.commands(name))


def test_an_absent_shed_offers_nothing_and_never_runs_a_host_craze(app_shed, shed_rig):
    """**Craze not installed** is not a note and not an offer. The sentinel at
    an absolute ladder rung under the shed's HOME never runs."""
    app = app_shed
    name = "czabsent"
    app.wait_until(
        lambda: any(_is_probe(text) for text in _shed_craze_commands(shed_rig, name)),
        timeout=WAIT, what="the absent shed's craze probe")
    assert not (shed_rig.root / "refused").exists(), \
        "a production-ladder refusal is not this shed's probe"
    app.navigate("sheds")
    app.wait_until(lambda: _shed_row(app, name) is not None, timeout=20,
                   what="the absent shed's row")
    row = _shed_row(app, name)
    assert row.get("craze_note") is None, row
    assert row.get("craze_create") is False, row
    assert _offered(app, name) is None
    assert not _rows(app, name)
    assert not shed_rig.absent_sentinel.exists(), "a host-installed craze answered the probe"


# ---------------------------------------------------------------------------
# (7) the orderly shutdown, from every exit path (plan 026 §3.3, shed#389)
# ---------------------------------------------------------------------------

#: The signal cells' shed: a live hub there (the harness's own bridge holds
#: it, started BEFORE launch), reached through the fake ssh. The app owns the
#: ssh bridges and the SshExec master; the hub and the session it created are
#: the remote's, and must survive the app.
SIG_SHED = "czsig"
SIG_FAKE_HOST = "0e0e0e0e0e0e"


def _ps_table() -> dict[int, tuple[int, str]]:
    """pid → (ppid, args), every process — `ps`, POSIX, no `/proc`."""
    out = subprocess.run(["ps", "-A", "-ww", "-o", "pid=,ppid=,args="],
                         capture_output=True, text=True, check=False)
    table: dict[int, tuple[int, str]] = {}
    for line in out.stdout.splitlines():
        parts = line.split(None, 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            table[int(parts[0])] = (int(parts[1]), parts[2] if len(parts) > 2 else "")
    return table


def _descendants(root: int, table: dict[int, tuple[int, str]] | None = None) -> dict[int, str]:
    """Every process descended from `root` (a ppid walk), `root` excluded: pid → args."""
    table = table if table is not None else _ps_table()
    kids: dict[int, list[int]] = {}
    for pid, (ppid, _) in table.items():
        kids.setdefault(ppid, []).append(pid)
    found: dict[int, str] = {}
    todo = list(kids.get(root, []))
    while todo:
        pid = todo.pop()
        if pid in found or pid in (0, 1, root):
            continue
        found[pid] = table[pid][1]
        todo.extend(kids.get(pid, []))
    return found


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class SigRig:
    """One signal cell's world: one listed shed, its hub started by the
    harness before the app, reached through the fake ssh."""

    def __init__(self, bins: Path, *, wedge: bool = False):
        self.started = None
        self.holder = None
        self.remote = None
        self.mock = None
        self.env = None
        self.log: Path | None = None
        self.runtimes: list[Path] = []
        try:
            self.remote = Remote(bins, jails=((SIG_SHED, "recipe"),), prefix="shsr-")
            self.env = self.remote.jails[SIG_SHED]
            self.env.fake_host(SIG_FAKE_HOST, "craze-sig-fake")
            self.holder = self.env.bridge()
            assert self.holder.call("hello", HELLO)["endpoint"]["kind"] == "hub"
            self.mock = MockShedServer()
            self.mock.set_sheds([_running_shed(SIG_SHED)])
            self.mock.start()
            if wedge:
                (self.remote.root / "wedge-exit").touch()
        except BaseException:
            try:
                self.teardown()
            except BaseException:
                pass
            raise

    def launch(self):
        """An app instance of this rig's own, pointed at the private mock."""
        runtime = Path(tempfile.mkdtemp(prefix="shsg-app-", dir="/tmp")).resolve()
        self.runtimes.append(runtime)
        self.log = runtime / "craze-ui.log"
        self.started = _launch(self.mock, runtime_dir=runtime, ssh_bin=self.remote.ssh)
        return self.started

    def exits(self) -> list[str]:
        log = self.remote.root / "exits.log"
        return log.read_text().splitlines() if log.exists() else []

    def teardown(self) -> list[int]:
        """Every step runs, whatever an earlier one raised."""
        failures: list[BaseException] = []
        left: list[int] = []

        def step(do):
            try:
                do()
            except BaseException as failure:
                failures.append(failure)

        if self.remote is not None:
            step(lambda: (self.remote.root / "wedge-exit").unlink(missing_ok=True))
        if self.started is not None:
            started, self.started = self.started, None
            step(lambda: _stop(*started))
        if self.holder is not None:
            step(self.holder.close)
        if self.remote is not None:
            step(lambda: left.extend(self.remote.teardown()))
        if self.mock is not None:
            step(self.mock.stop)
        for runtime in self.runtimes:
            shutil.rmtree(runtime, ignore_errors=True)
        if failures:
            if left:
                print(f"\n[craze] signal rig: craze processes left behind: {left}")
            raise failures[0]
        return left


@pytest.fixture
def sig_rig(bins):
    """A FUNCTION-scoped rig (plan 026 §3.3): each signal cell signals an app
    instance of its own, the way `test_tauri_downhost.py`'s fixture does —
    signalling the module's shared `app` would end every later cell's app."""
    rig = SigRig(bins)
    try:
        yield rig
    finally:
        left = rig.teardown()
        assert not left, f"craze processes left behind: {left}"


@pytest.fixture
def wedged_rig(bins):
    """A signal cell's rig whose masters WEDGE on `-O exit` (the fake ssh holds
    it while its `wedge-exit` switch exists)."""
    rig = SigRig(bins, wedge=True)
    try:
        yield rig
    finally:
        left = rig.teardown()
        assert not left, f"craze processes left behind: {left}"


def _remote_lane(app: TauriClient, host_id: str) -> None:
    """Open the shed's craze lane on `host_id` and wait for its seed."""
    args = {"target": _as_target(SIG_SHED), "session_id": host_id}
    app.call("lane.open", args)
    app.wait_until(lambda: app.call("lane.messages", args)["generation"] >= 1, timeout=WAIT,
                   what=f"the seeded craze lane on {host_id}")


def _set_up_children(app: TauriClient, rig: SigRig) -> str:
    """The shed's roster, a session created through the app (its `craze serve`
    is the hub's, so it must outlive the app), and an open lane over the fake
    ssh, with that shed's `SshExec` master. Answers the created session's hostId."""
    app.wait_until(lambda: _row(app, SIG_FAKE_HOST, SIG_SHED) is not None, timeout=WAIT,
                   what="the shed's craze row")
    cwd = _mkdir_0700(rig.env.root / "w-sig")
    created = app.call("craze.create", {"target": _as_target(SIG_SHED), "cwd": str(cwd),
                                        "prompt": "hello quit"})
    host = created["host_id"]
    app.wait_until(lambda: _row(app, host, SIG_SHED) is not None, timeout=WAIT,
                   what="the created session's row")
    _ready(app, SIG_FAKE_HOST, SIG_SHED)
    _ready(app, host, SIG_SHED)
    assert rig.remote.live_bridges(SIG_SHED), "the shed's ssh bridge runs"
    return host


def _app_owned(app_pid: int, rig: SigRig) -> tuple[dict[int, str], set[int]]:
    """The app's descendant tree, and, listed apart, the remote hub and
    everything under it. The harness started that hub, so it is not the
    app's; a session the app created is the hub's child and must be told
    apart the same way."""
    table = _ps_table()
    tree = _descendants(app_pid, table)
    persistent: set[int] = set()
    for hub in rig.env.hub_pids():
        if hub in table and table[hub][1].startswith(str(rig.env.real)):
            persistent.add(hub)
            persistent.update(_descendants(hub, table))
    owned = {pid: args for pid, args in tree.items() if pid not in persistent}
    return owned, persistent


def _quit(app: TauriClient, proc: subprocess.Popen, how: str) -> None:
    if how in ("app.quit", "app.terminate"):
        app.call(how)
    else:
        os.kill(proc.pid, getattr(signal, how))


def _quit_leaves_no_app_children(rig: SigRig, how: str) -> str:
    """One exit path, end to end (plan 026 §3.3 and AM7). An app instance of
    the rig's own is set up with a session created on its shed and an open
    lane over the fake ssh, with that shed's `SshExec` master; its descendant
    tree is recorded; then it is quit by `how` ([`_quit`]). Then:

    * it exits by itself within 5 s (the harness's kill is never used), with
      status 0;
    * every recorded app-owned descendant is dead — checked before any sweep;
    * the fake ssh logged `-O exit` for the remote host's `SshExec` master;
    * the orderly shutdown ran to its end;
    * the craze hub and the created session still run, and `craze ps` lists
      the session.

    Answers the created session's hostId."""
    app, proc, _log_fh = rig.launch()
    host = _set_up_children(app, rig)
    owned, persistent = _app_owned(proc.pid, rig)
    hubs = [p for p in rig.env.hub_pids() if p in persistent]
    assert hubs, "the shed's hub was recorded among the persistent processes"
    bridges = [pid for pid, args in owned.items() if "bridge" in args or "ssh" in args]
    assert bridges, f"the app's craze bridges were recorded among its children: {owned}"

    started = time.monotonic()
    _quit(app, proc, how)
    try:
        code = proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pytest.fail(f"{how}: the app did not exit by itself within 5 s")
    took = time.monotonic() - started

    # Every recorded app-owned descendant: dead — checked before any sweep.
    # The shutdown kills AND awaits its own children before the app exits, so
    # they are gone already; the half second (F9: at most 0.5 s) is for what
    # the shutdown does not own — a WebKit helper noticing its parent went, a
    # killed child's zombie being reaped once it is reparented.
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline and [p for p in owned if _pid_alive(p)]:
        time.sleep(0.05)
    survivors = {p: owned[p] for p in owned if _pid_alive(p)}
    assert not survivors, f"{how}: app-owned children outlived the app: {survivors}"
    # The child that WOULD outlive a hard kill: the remote host's `SshExec`
    # ControlMaster. ssh daemonizes it, so it is never in the descendant tree
    # above (the craze bridges and WebKit's helpers end with the app on their
    # own) — its proof is the `-O exit` the fake ssh logged.
    exits = rig.exits()
    assert any("shed-roost-x" in line for line in exits), \
        f"{how}: the remote host's SshExec master was never asked to -O exit: {exits}"

    assert code == 0, f"{how}: an orderly exit is a clean one (exit {code})"
    said = [line for line in rig.log.read_text(errors="replace").splitlines()
            if "shutdown" in line]
    assert any("shutdown: done" in line for line in said), \
        f"{how}: the orderly shutdown did not run: {said}"
    print(f"\n{how}: exited by itself in {took:.2f}s\n" + "\n".join(said))

    # The persistent processes the app does not own: still there.
    for hub in hubs:
        assert _pid_alive(hub) and _program_args(hub).startswith(str(rig.env.real)), \
            f"{how}: the craze hub {hub} did not survive the app"
    ps = subprocess.run([str(rig.env.real / "craze"), "ps", "--json"], env=rig.env.env(),
                        capture_output=True, text=True, timeout=30, cwd=str(rig.env.root))
    assert host in ps.stdout, f"{how}: craze ps no longer lists the session: {ps.stdout} {ps.stderr}"
    return host


@pytest.mark.parametrize("how", ["SIGTERM", "SIGINT", "SIGHUP", "app.quit"])
def test_sigterm_leaves_no_app_children(sig_rig, how):
    """**Every exit path ends every child the app owns, and nothing it does
    not** (plan 026 §3.3, shed#389). The app is sent SIGTERM, SIGINT or SIGHUP
    by its RECORDED pid — or the test-mode `app.quit` door, the tray's own
    `app.exit(0)` — and [`_quit_leaves_no_app_children`] checks the exit: by
    itself within 5 s, every app-owned descendant dead, the remote `SshExec`
    master asked to `-O exit`, the craze hub and the created session still
    running. Then a relaunched app re-opens its lane."""
    rig = sig_rig
    host = _quit_leaves_no_app_children(rig, how)

    # A relaunched app re-opens its lane (the first instance's own handles
    # released first: it has exited).
    first, rig.started = rig.started, None
    first[0].close()
    first[2].close()
    app2, _proc2, _fh2 = rig.launch()
    app2.wait_until(lambda: _row(app2, host, SIG_SHED) is not None, timeout=WAIT,
                    what="the session's row after the relaunch")
    _ready(app2, host, SIG_SHED)


@pytest.mark.skipif(sys.platform != "darwin",
                    reason="app.terminate is the macOS system-quit path ([NSApplication terminate:])")
def test_a_macos_system_quit_leaves_no_app_children(sig_rig):
    """**A macOS system quit ends every child the app owns, and nothing it
    does not** (plan 026 AM7). A Dock Quit, a logout and an AppleScript `quit`
    all take AppKit's `[NSApplication terminate:]`, which reaches the app ONLY
    as `RunEvent::Exit` (never `ExitRequested`), so only C3's `Exit` arm can run
    the orderly shutdown. The test-mode `app.terminate` door drives that path:
    an AppleScript quit sent from a harness raises a TCC Automation prompt.
    The same world and checks as `test_sigterm_leaves_no_app_children`'s
    `app.quit` case ([`_quit_leaves_no_app_children`]): the app exits by
    itself within 5 s with status 0, every recorded descendant is dead, the
    remote master got `-O exit`, and the hub and the session survive."""
    _quit_leaves_no_app_children(sig_rig, "app.terminate")


def test_a_second_signal_exits_at_once(wedged_rig):
    """**A second signal is the escape hatch** (plan 026 §3.3): with the remote
    masters' `-O exit` WEDGED (the fake ssh holds it), the first SIGTERM's
    orderly shutdown is held in its tunnels/masters phase; a second SIGTERM
    ends the app at once, with status 143 (128 + SIGTERM)."""
    rig = wedged_rig
    app, proc, _log_fh = rig.launch()
    app.wait_until(lambda: _row(app, SIG_FAKE_HOST, SIG_SHED) is not None,
                   timeout=WAIT, what="the shed's craze row")
    # The wedge is on from launch, so roost's own replace path may have logged
    # (and been held by) `-O exit`s already: wait for one the SHUTDOWN sends,
    # past its craze phase — and only then signal again. A second SIGTERM sent
    # before the signal thread took the first is coalesced with it by the OS
    # and tokio, which is no test of the escape.
    before = len(rig.exits())
    ui_log = rig.log
    os.kill(proc.pid, signal.SIGTERM)
    deadline = time.monotonic() + scaled_timeout(15)
    while not (len(rig.exits()) > before
               and "shutdown: phase 2" in ui_log.read_text(errors="replace")):
        assert proc.poll() is None, f"the app exited ({proc.returncode}) before any -O exit wedged"
        assert time.monotonic() < deadline, "the shutdown sent no -O exit to the wedged fake ssh"
        time.sleep(0.05)
    assert proc.poll() is None, "the shutdown is held by the wedge"
    second = time.monotonic()
    os.kill(proc.pid, signal.SIGTERM)
    code = proc.wait(timeout=5)
    took = time.monotonic() - second
    assert code == 143, f"a second SIGTERM exits with 128 + 15, not {code}"
    assert took < 1.5, f"the second signal took {took:.2f}s to end the app"

