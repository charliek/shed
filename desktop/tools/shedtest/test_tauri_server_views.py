"""The views that read the servers themselves (plan 039 PR B), driven through the real
app over two mock servers and one that is down:

* the sidebar's four entries (Sheds, Agents, Activity, System);
* **Activity** — every configured server's own feed (`GET /api/activity`), merged
  newest first, paged with its cursor ("Load older"), and a server that could not be
  read named above the list;
* a **shed's detail** — its delivery, for the shed of the server it was opened on; a
  shed created again under its name shows its own record, none of the old
  incarnation's; a shed with no delivery record has no delivery detail.

One self-managed app per module, over its own throwaway HOME, with two PRIVATE mocks:
`mock` and `mock2` (the per-server mock URL, `hermetic.mock_url`), and `down`, pointed
at a closed port. The server decides what a user may see; the app shows what it sent.

`SHED_VIEW_SHOTS=<dir>` keeps the screenshots (Linux; the capture is TCC-gated on
macOS, where the cells still run and only the capture is skipped).
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pytest

import hermetic
import ui
from client import TauriClient
from mockserver import DELIVERED_RECORD, MockShedServer

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
SHOTS = os.environ.get("SHED_VIEW_SHOTS")

#: hello-world's first incarnation on `mock`, and the one created after it was deleted.
FIRST = "2026-11-20T09:00:00Z"
SECOND = "2026-11-23T11:00:00Z"

#: The contract's `records/accept/not-delivered-source-offline.json` record: the second
#: incarnation's, so its detail can be told from the first's.
NOT_DELIVERED_RECORD = {
    "state": "not_delivered",
    "steps": {"stage1": {"state": "failed", "reason": "source_offline"},
              "clone": {"state": "failed", "reason": "clone_failed"},
              "stage2": {"state": "owed"}, "install": {"state": "owed"}},
    "last": {"at": "2026-11-23T10:00:00Z", "reason": "create", "outcome": "no_answer",
             "source": {"kind": "machine", "machine_id": "5f0c6e2a9b8d4c1e7a3f2b6d8e9c0a1b",
                        "machine_name": "ada-laptop"},
             "failure": {"reason": "source_offline"}},
}

MOCK_SHEDS = [
    {"name": "hello-world", "id": "q6c3g4ymb5m2dkxwe7kyz5hhzu", "status": "running",
     "backend": "firecracker", "cpus": 2, "memory_mb": 4096, "image": "full",
     "created_at": FIRST, "delivery": DELIVERED_RECORD},
    {"name": "callbell", "status": "stopped", "backend": "vz", "created_at": "2026-11-19T08:00:00Z"},
]
MOCK2_SHEDS = [
    {"name": "api-box", "status": "running", "backend": "vz", "cpus": 4, "memory_mb": 8192,
     "created_at": "2026-11-21T12:00:00Z"},
]


def _ev(prefix: str, n: int, minute: int, kind: str, shed: str, **extra) -> dict:
    return {"id": f"{prefix}{n}", "at": f"2026-11-23T10:{minute:02d}:00Z", "kind": kind,
            "shed": {"name": shed}, "actor": {"kind": "user", "user": "ada"}, **extra}


#: Newest first on each server; the two interleave by time.
MOCK_ACTIVITY = [
    _ev("m", 3, 50, "shed.provision.end", "hello-world", result="ok"),
    _ev("m", 2, 30, "delivery", "hello-world", actor={"kind": "system"},
        delivery={"state": "partial", "outcome": "accepted"}),
    _ev("m", 1, 10, "shed.create", "hello-world", result="ok"),
]
MOCK2_ACTIVITY = [
    _ev("n", 2, 40, "shed.stop", "api-box", result="ok"),
    _ev("n", 1, 20, "shed.create", "api-box", actor={"kind": "client", "client": "ci"},
        result="error"),
]


def _config(path: Path) -> Path:
    path.write_text(
        "servers:\n"
        "    mock:\n        host: 127.0.0.1\n        http_port: 8080\n        ssh_port: 2222\n        auth_mode: open\n"
        "    mock2:\n        host: 127.0.0.1\n        http_port: 8081\n        ssh_port: 2222\n        auth_mode: open\n"
        "    down:\n        host: 127.0.0.1\n        http_port: 8082\n        ssh_port: 2222\n        auth_mode: open\n"
        "default_server: mock\nsheds: {}\n")
    return path


@dataclass
class Rig:
    c: TauriClient
    mock: MockShedServer
    mock2: MockShedServer

    def reset(self) -> None:
        self.mock.set_sheds([dict(s) for s in MOCK_SHEDS])
        self.mock2.set_sheds([dict(s) for s in MOCK2_SHEDS])
        with self.mock._lock:
            self.mock.activity_events = [dict(e) for e in MOCK_ACTIVITY]
            self.mock.activity_hidden = set()
            self.mock.activity_scan_budget = None
        with self.mock2._lock:
            self.mock2.activity_events = [dict(e) for e in MOCK2_ACTIVITY]
        self.c.call("ui.close_shed_delivery")
        self.c.sheds_refresh()


@pytest.fixture(scope="module")
def rig():
    cfg = ui._SUBPROC["tauri"]
    if not cfg.binary.exists():
        raise RuntimeError(f"tauri binary not found at {cfg.binary}; build it first (make tauri-build).")
    mock, mock2 = MockShedServer(), MockShedServer()
    mock.set_sheds([dict(s) for s in MOCK_SHEDS])
    mock2.set_sheds([dict(s) for s in MOCK2_SHEDS])
    mock.start()
    mock2.start()
    home = Path(tempfile.mkdtemp(prefix="shed-views-"))
    proc = log_fh = None
    try:
        url = hermetic.mock_url(mock.base_url, {"mock2": mock2.base_url})
        env = ui.subproc_env(cfg, runtime_dir=home, mock_base_url=url,
                             config_path=_config(home / "views-config.yaml"),
                             unreachable_hosts=("down",))
        sock = home / cfg.sock_rel
        log = home / "views-ui.log"
        log_fh = open(log, "wb")
        proc = subprocess.Popen([str(cfg.binary)], env=env, stdout=log_fh, stderr=subprocess.STDOUT)
        ui.await_hermetic("tauri", sock=sock, mock_base_url=url, proc=proc, log=log)
        client = TauriClient(sock)
        try:
            client.wait_until(lambda: client.current_pane() is not None, timeout=30,
                              what="frontend ready")
            client.set_appearance("light")
            yield Rig(client, mock, mock2)
        finally:
            client.close()
    finally:
        ui.terminate(proc)
        if log_fh:
            log_fh.close()
        mock.stop()
        mock2.stop()
        shutil.rmtree(home, ignore_errors=True)


@pytest.fixture
def r(rig: Rig) -> Rig:
    rig.reset()
    return rig


def _shot(c: TauriClient, name: str) -> None:
    if platform.system() == "Darwin":
        return
    png, w, h = c.screenshot(scale=1)
    assert png[:8] == PNG_MAGIC and w > 0 and h > 0
    if SHOTS:
        out = Path(SHOTS).expanduser()
        out.mkdir(parents=True, exist_ok=True)
        (out / name).write_bytes(png)


def _scroll(c: TauriClient, anchor: str) -> None:
    """Scroll the dashboard to `anchor` and wait until it says it did, with no CSS
    animation (a card's fade-in) still running — what a screenshot should wait for."""
    def settled() -> bool:
        token = c.call("ui.scroll_to", {"anchor": anchor})["token"]
        c.wait_until(lambda: (c.call("ui.scrolled").get("scrolled") or {}).get("token") == token,
                     timeout=10, what=f"scrolled to {anchor}")
        done = c.call("ui.scrolled")["scrolled"]
        assert done["found"] is True, anchor
        return done["animations"] == 0
    c.wait_until(settled, timeout=10, what=f"{anchor} in view, animations done")


def _go(c: TauriClient, pane: str) -> None:
    c.navigate(pane)
    c.wait_until(lambda: c.current_pane() == pane, timeout=15, what=f"pane={pane}")


# ---------------------------------------------------------------------------
# The sidebar
# ---------------------------------------------------------------------------

def test_the_sidebar_has_four_entries_and_lists_every_server(r: Rig):
    """Sheds, Agents, Activity, System: each navigates; the Sheds pane lists both
    servers' sheds; the sidebar's status foot names the three servers, `down` as
    unreachable."""
    c = r.c
    for pane in ("agents", "activity", "system", "sheds"):
        _go(c, pane)
    c.wait_until(lambda: {(x["host"], x["name"]) for x in c.dashboard_rows()} ==
                 {("mock", "hello-world"), ("mock", "callbell"), ("mock2", "api-box")},
                 timeout=20, what="both servers' sheds")
    c.wait_until(lambda: len((c.sidebar_dump() or {}).get("servers") or []) == 3,
                 timeout=20, what="three servers in the sidebar")
    servers = {s["name"]: s["reachable"] for s in c.sidebar_dump()["servers"]}
    assert servers == {"mock": True, "mock2": True, "down": False}, servers
    assert set(c.badges()) == {"sheds", "agents", "hosts"}
    _scroll(c, "shed:mock/hello-world")
    _shot(c, "b4-sidebar-sheds.png")


# ---------------------------------------------------------------------------
# Activity
# ---------------------------------------------------------------------------

def _activity(c: TauriClient) -> dict:
    return c.activity_dump() or {}


def test_activity_lists_every_servers_events_newest_first(r: Rig):
    """The pane shows both servers' events in one list, newest first, each with its
    server, kind, shed, actor and outcome (a delivery's state in words), and names
    the server it could not read; that server has no events in the list."""
    c = r.c
    _go(c, "activity")
    c.wait_until(lambda: _activity(c).get("state") == "ready" and len(_activity(c)["events"]) == 5,
                 timeout=20, what="five events")
    d = _activity(c)
    assert [e["id"] for e in d["events"]] == ["mock/m3", "mock2/n2", "mock/m2", "mock2/n1", "mock/m1"], d
    first = d["events"][0]
    assert first["server"] == "mock" and first["kind"] == "shed.provision.end", first
    assert first["shed"] == "hello-world" and first["actor"] == "ada" and first["outcome"] == "ok"
    by_id = {e["id"]: e for e in d["events"]}
    assert by_id["mock/m2"]["actor"] == "the server"
    assert by_id["mock/m2"]["outcome"] == "partial · accepted"
    assert by_id["mock2/n1"]["actor"] == "client ci"
    assert by_id["mock2/n1"]["outcome"] == "error"
    assert len(d["errors"]) == 1 and d["errors"][0].startswith("down: "), d["errors"]
    # `down` keeps its place (its events come with a later page), so the page after
    # is still offered.
    assert d["older"] == {"disabled": False, "text": "Load older"}, d["older"]
    _scroll(c, "activity")
    _shot(c, "b4-activity-two-servers.png")


def test_activity_pages_with_load_older(r: Rig):
    """Eighty events across the two servers: the first page shows the newest fifty,
    merged; "Load older" (the pane's own button, pressed through its door) brings the
    other thirty after them, newest first."""
    c = r.c
    with r.mock._lock:
        r.mock.activity_events = [_ev("m", n, 0, "shed.start", "hello-world", result="ok",
                                      at=f"2026-11-23T{10 + n // 60:02d}:{n % 60:02d}:00Z")
                                  for n in range(39, -1, -1)]
    with r.mock2._lock:
        r.mock2.activity_events = [_ev("n", n, 0, "shed.stop", "api-box", result="ok",
                                       at=f"2026-11-23T{10 + n // 60:02d}:{n % 60:02d}:30Z")
                                   for n in range(39, -1, -1)]
    _go(c, "sheds")
    _go(c, "activity")
    c.wait_until(lambda: _activity(c).get("state") == "ready" and len(_activity(c)["events"]) == 50,
                 timeout=20, what="the first page of fifty")
    assert _activity(c)["older"] == {"disabled": False, "text": "Load older"}
    c.press_activity_older()
    c.wait_until(lambda: len(_activity(c)["events"]) == 80, timeout=20, what="all eighty")
    d = _activity(c)
    want = [f"{srv}/{p}{n}" for n in range(39, -1, -1)
            for srv, p in (("mock2", "n"), ("mock", "m"))]
    assert [e["id"] for e in d["events"]] == want
    # Only `down` is left to read, so the page after is still offered.
    assert d["older"] == {"disabled": False, "text": "Load older"}, d["older"]
    assert len(d["errors"]) == 1, d["errors"]


def test_an_empty_page_with_a_cursor_still_offers_load_older(r: Rig):
    """A server's page can be empty and still have older events (its scan budget ran
    out among events this user may not see): the pane says so and offers "Load older",
    which reaches them."""
    c = r.c
    with r.mock._lock:
        r.mock.activity_events = [_ev("m", n, n, "shed.start", "hello-world", result="ok")
                                  for n in range(9, -1, -1)]
        r.mock.activity_hidden = {"m9", "m8", "m7"}
        r.mock.activity_scan_budget = 3
    with r.mock2._lock:
        r.mock2.activity_events = []
    _go(c, "sheds")
    _go(c, "activity")
    c.wait_until(lambda: _activity(c).get("state") == "ready", timeout=20, what="the first page")
    d = _activity(c)
    assert d["events"] == [], d
    assert d["empty"] and "No activity on this page" in d["empty"], d["empty"]
    assert d["older"] == {"disabled": False, "text": "Load older"}, d["older"]
    c.press_activity_older()
    c.wait_until(lambda: [e["id"] for e in _activity(c)["events"]] == ["mock/m6", "mock/m5", "mock/m4"],
                 timeout=20, what="the events past the scan budget")


# ---------------------------------------------------------------------------
# A shed's detail: its delivery
# ---------------------------------------------------------------------------

def _delivery(c: TauriClient) -> dict:
    return c.call("shed_delivery.dump").get("detail") or {}


def test_shed_detail_shows_the_sheds_delivery(r: Rig):
    """`ui.show_shed_delivery` opens hello-world's detail on the Sheds pane: the
    delivery record `mock` sent for it, every item, for that server and shed."""
    c = r.c
    c.call("ui.show_shed_delivery", {"server": "mock", "shed": "hello-world"})
    c.wait_until(lambda: c.current_pane() == "sheds", timeout=15, what="pane=sheds")
    c.wait_until(lambda: _delivery(c).get("state") == "delivered", timeout=20,
                 what="hello-world's delivery detail")
    d = _delivery(c)
    assert (d["server"], d["shed"]) == ("mock", "hello-world"), d
    assert len(d["items"]) == len(DELIVERED_RECORD["items"]), d
    _scroll(c, "shed:mock/hello-world")
    _shot(c, "b4-shed-detail-delivery.png")


def test_a_reused_shed_name_shows_none_of_the_old_delivery(r: Rig):
    """hello-world deleted and created again (a new `created_at`, its own record) is
    another shed: its detail shows the new record, none of the old incarnation's
    delivered items."""
    c = r.c
    c.call("ui.show_shed_delivery", {"server": "mock", "shed": "hello-world"})
    c.wait_until(lambda: _delivery(c).get("state") == "delivered", timeout=20,
                 what="the first incarnation's delivery")
    c.call("ui.close_shed_delivery")
    c.wait_until(lambda: not _delivery(c), timeout=10, what="the detail closed")
    sheds = [dict(s) for s in MOCK_SHEDS]
    sheds[0]["created_at"] = SECOND
    sheds[0]["delivery"] = NOT_DELIVERED_RECORD
    r.mock.set_sheds(sheds)
    c.sheds_refresh()
    c.call("ui.show_shed_delivery", {"server": "mock", "shed": "hello-world"})
    c.wait_until(lambda: _delivery(c).get("state") == "not_delivered", timeout=20,
                 what="the new incarnation's delivery")
    d = _delivery(c)
    assert d["items"] == [], d
    assert "ssh-key" not in d["rendered"], d


def test_a_shed_without_a_delivery_record_has_no_delivery_detail(r: Rig):
    """api-box (on mock2, no delivery record) has no delivery badge, and opening its
    row's detail closes another shed's and shows no delivery."""
    c = r.c
    c.call("ui.show_shed_delivery", {"server": "mock", "shed": "hello-world"})
    c.wait_until(lambda: _delivery(c).get("shed") == "hello-world", timeout=20,
                 what="hello-world's delivery detail")
    c.call("ui.show_shed_delivery", {"server": "mock2", "shed": "api-box"})
    c.wait_until(lambda: not _delivery(c), timeout=10, what="no delivery detail")
    rows = {(x["host"], x["name"]): x for x in c.dashboard_dump()["rows"]}
    assert rows[("mock2", "api-box")]["delivery_badge"] is None
