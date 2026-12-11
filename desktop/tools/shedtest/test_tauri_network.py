"""A shed's Network section (plan 043 §3.9, B6), driven through the real app.

The section sits in a shed's detail, where the egress pane was, for every shed (a
row's details button is back on every row). It is read-only: the mode and what it
means; for a running shed that is not open, a closed fence (the host's rules keep it
with no network for now) as a warning; for a gated shed its rule sets (built in or
defined on the server, with their entries and ports), the warnings (a set the server no
longer has, audit on, the gate refused or down) and its recent refusals, read from the server's
`GET /api/sheds/{name}/network/log` for the incarnation the status names, when the
section opens and every five seconds (the status first, then the refusals with that
status's audit filter; one refresh at a time; none after `gone` or while the window is
closed to the tray), newest first, repeats folded into one row with a count, at most
fifty read, audit rows labelled "would have been refused", an incomplete scan said.
Every read is pinned to the row's `created_at`, and an answer naming another
incarnation is `gone`.

One self-managed app over its own throwaway HOME with two PRIVATE mocks: `mock`, a
server with the network routes (`network_rules`), and `old`, one without them, whose
section shows the mode from the shed record and nothing else. Every cell reads the
section back with `shed_network.dump` (what it rendered, off its own nodes) and checks
it offers no control.

`SHED_VIEW_SHOTS=<dir>` keeps the screenshots (Linux; on macOS the capture is
TCC-gated, and only the capture is skipped).
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

import hermetic
import ui
from client import TauriClient
from mockserver import MockShedServer

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
SHOTS = os.environ.get("SHED_VIEW_SHOTS")

CREATED = "2026-11-14T09:00:00Z"
AGAIN = "2026-11-24T09:00:00Z"


def _shed(name: str, mode: str, rules: list[str] | None = None, status: str = "running") -> dict:
    s = {"name": name, "status": status, "backend": "firecracker", "cpus": 2,
         "memory_mb": 4096, "created_at": CREATED, "network_profile": mode}
    if rules:
        s["network_rules"] = rules
    return s


MOCK_SHEDS = [
    _shed("open-box", "open"),
    _shed("iso-box", "isolated"),
    _shed("gated-box", "gated", ["models", "staging"]),
    _shed("none-box", "none"),
    _shed("missing-box", "gated", ["github", "old"]),
]
OLD_SHEDS = [
    {"name": "old-box", "status": "running", "backend": "firecracker", "created_at": CREATED,
     "network_profile": "isolated", "network_rules": ["models"]},
]

MODE_WORDS = {
    "open": "No restrictions",
    "isolated": "Internet only: cannot reach the host, the local network or other sheds",
    "gated": "Only the hosts in its rule sets",
    "none": "No outbound network",
}


def _line(host: str | None, ts: str, *, verdict: str = "deny", reason: str = "not_in_rules",
          port: int = 443, protocol: str = "tls", **extra) -> dict:
    line = {"ts": ts, "event": "decision", "protocol": protocol, "verdict": verdict,
            "reason": reason, "port": port, **extra}
    if host:
        line["host"] = host
    return line


def _config(path: Path) -> Path:
    path.write_text(
        "servers:\n"
        "    mock:\n        host: 127.0.0.1\n        http_port: 8080\n        ssh_port: 2222\n        auth_mode: open\n"
        "    old:\n        host: 127.0.0.1\n        http_port: 8081\n        ssh_port: 2222\n        auth_mode: open\n"
        "default_server: mock\nsheds: {}\n")
    return path


@dataclass
class Rig:
    c: TauriClient
    mock: MockShedServer
    old: MockShedServer

    def reset(self) -> None:
        self.c.call("ui.show_window")
        self.c.call("ui.window_size", {"width": 1180, "height": 760})
        self.c.call("ui.close_shed_delivery")
        self.c.wait_until(lambda: self.detail() is None, timeout=10, what="the detail closed")
        for m, sheds, feature in ((self.mock, MOCK_SHEDS, True), (self.old, OLD_SHEDS, False)):
            with m._lock:
                m._network_init()
            m.set_sheds([dict(s) for s in sheds])
            m.set_network_feature(feature)
        self.c.sheds_refresh()

    def detail(self) -> dict | None:
        return self.c.call("shed_network.dump").get("detail")

    def open(self, shed: str, server: str = "mock") -> dict:
        """Open `shed`'s detail afresh and wait until its section has read what it
        reads: the status, and for a gated shed its first refusals."""
        self.c.call("ui.close_shed_delivery")
        self.c.wait_until(lambda: self.detail() is None, timeout=10, what="the detail closed")
        self.c.call("ui.show_shed_delivery", {"server": server, "shed": shed})

        def ready() -> bool:
            d = self.detail() or {}
            if d.get("shed") != shed or d.get("server") != server:
                return False
            if d.get("gone") or d.get("error") or d.get("unpinned"):
                return True
            if d.get("mode") is None:
                return False
            r = d.get("refusals")
            return r is None or bool(r.get("rows") or r.get("empty") or r.get("error") or r.get("gone"))
        self.c.wait_until(ready, timeout=20, what=f"{server}/{shed}'s network section")
        d = self.detail()
        assert d["controls"] == 0, f"the section offers a control: {d}"
        return d


@pytest.fixture(scope="module")
def rig():
    cfg = ui._SUBPROC["tauri"]
    if not cfg.binary.exists():
        raise RuntimeError(f"tauri binary not found at {cfg.binary}; build it first (make tauri-build).")
    mock, old = MockShedServer(), MockShedServer()
    mock.set_sheds([dict(s) for s in MOCK_SHEDS])
    mock.set_network_feature(True)
    old.set_sheds([dict(s) for s in OLD_SHEDS])
    mock.start()
    old.start()
    home = Path(tempfile.mkdtemp(prefix="shed-network-"))
    proc = log_fh = None
    try:
        url = hermetic.mock_url(mock.base_url, {"old": old.base_url})
        env = ui.subproc_env(cfg, runtime_dir=home, mock_base_url=url,
                             config_path=_config(home / "network-config.yaml"))
        sock = home / cfg.sock_rel
        log = home / "network-ui.log"
        log_fh = open(log, "wb")
        proc = subprocess.Popen([str(cfg.binary)], env=env, stdout=log_fh, stderr=subprocess.STDOUT)
        ui.await_hermetic("tauri", sock=sock, mock_base_url=url, proc=proc, log=log)
        client = TauriClient(sock)
        try:
            client.wait_until(lambda: client.current_pane() is not None, timeout=30,
                              what="frontend ready")
            client.set_appearance("light")
            yield Rig(client, mock, old)
        finally:
            client.close()
    finally:
        ui.terminate(proc)
        if log_fh:
            log_fh.close()
        mock.stop()
        old.stop()
        shutil.rmtree(home, ignore_errors=True)


@pytest.fixture
def r(rig: Rig) -> Rig:
    rig.reset()
    return rig


def _shot(r: Rig, name: str, shed: str, server: str = "mock") -> None:
    if platform.system() == "Darwin":
        return
    c = r.c

    def settled() -> bool:
        token = c.call("ui.scroll_to", {"anchor": f"shed:{server}/{shed}"})["token"]
        c.wait_until(lambda: (c.call("ui.scrolled").get("scrolled") or {}).get("token") == token,
                     timeout=10, what="scrolled")
        done = c.call("ui.scrolled")["scrolled"]
        return done["found"] is True and done["animations"] == 0
    c.wait_until(settled, timeout=10, what=f"{shed} in view")
    png, w, h = c.screenshot(scale=1)
    assert png[:8] == PNG_MAGIC and w > 0 and h > 0
    if SHOTS:
        out = Path(SHOTS).expanduser()
        out.mkdir(parents=True, exist_ok=True)
        (out / name).write_bytes(png)


def _rows(d: dict) -> list[dict]:
    return (d.get("refusals") or {}).get("rows") or []


# ---------------------------------------------------------------------------
# The status
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("shed,mode", [("open-box", "open"), ("iso-box", "isolated"),
                                       ("gated-box", "gated"), ("none-box", "none")])
def test_each_mode_shows_its_one_line_meaning(r: Rig, shed: str, mode: str):
    d = r.open(shed)
    assert (d["mode"], d["mode_words"], d["supported"]) == (mode, MODE_WORDS[mode], True)
    if mode == "gated":
        assert d["refusals"] is not None
        assert [s["name"] for s in d["rule_sets"]] == ["models", "staging"]
    else:
        # Not gated: no rule sets, no warnings, and no refusals list or read.
        assert d["rule_sets"] == [] and d["warnings"] == [] and d["refusals"] is None, d
        assert r.mock.network_log_reads(shed) == []
    assert r.mock.network_status_reads(shed)[-1]["query"] == {"created_at": CREATED}
    _shot(r, f"b6-network-{mode}.png", shed)


def _linked(r: Rig, rules: list[str]) -> None:
    """The mock answers as a server linked to an account service, with one gated shed."""
    r.mock.set_network_linked()
    r.mock.set_sheds([dict(s) for s in MOCK_SHEDS] + [_shed("org-box", "gated", rules)])
    r.c.sheds_refresh()


def test_an_organisation_set_says_it_is_published_by_the_account_service(r: Rig):
    _linked(r, ["corp", "models", "staging"])
    d = r.open("org-box")
    assert {s["name"]: s["origin"] for s in d["rule_sets"]} == {
        "corp": "published by the account service", "models": "built in",
        "staging": "defined on the server"}, d["rule_sets"]
    assert d["warnings"] == [], d["warnings"]


def test_outside_the_settings_and_a_missing_ca_are_warnings(r: Rig):
    _linked(r, ["corp"])
    with r.mock._lock:
        r.mock.network_outside_settings.add("org-box")
        r.mock.network_ca_missing.add("org-box")
        r.mock.network_fence["org-box"] = {"state": "closed", "reason": "rules_not_applied"}
    d = r.open("org-box")
    assert [w["kind"] for w in d["warnings"]] == ["fence", "outside_settings", "ca_missing"], d["warnings"]
    assert d["warnings"][0]["text"] == (
        "This shed has no network for now: the account service's published rules are not "
        "applied to this shed yet.")
    assert d["warnings"][1]["text"] == (
        "This shed is outside the organisation's settings now in force: recreate it.")


def test_a_standalone_server_shows_none_of_the_linked_words(r: Rig):
    # The flags are ignored by a mock that is not linked, as a standalone server never
    # sends them; the sets keep their plain words.
    with r.mock._lock:
        r.mock.network_outside_settings.add("gated-box")
    d = r.open("gated-box")
    assert d["warnings"] == [] and "published" not in str(d["rule_sets"]), d


def test_a_gated_shed_shows_built_in_and_server_sets_with_their_entries(r: Rig):
    d = r.open("gated-box")
    sets = {s["name"]: s for s in d["rule_sets"]}
    assert sets["models"]["origin"] == "built in"
    assert sets["staging"]["origin"] == "defined on the server"
    assert [e["host"] for e in sets["models"]["entries"]] == [
        "api.anthropic.com", "platform.claude.com", "api.openai.com", "auth.openai.com",
        "api2.cursor.sh", "models.opencode.ai"]
    assert sets["staging"]["entries"] == [
        {"host": "api.staging.example.test", "ports": None},
        {"host": "*.cdn.example.test", "ports": None},
        {"host": "db.staging.example.test", "ports": "port 5432"},
    ]
    assert d["warnings"] == [], d["warnings"]


def test_a_missing_set_is_a_warning(r: Rig):
    d = r.open("missing-box")
    assert [s["name"] for s in d["rule_sets"]] == ["github"]
    assert d["warnings"] == [{
        "kind": "missing_set",
        "text": "The server no longer has the rule set old: it gives this shed nothing."}]


def test_audit_on_is_a_warning(r: Rig):
    with r.mock._lock:
        r.mock.network_audit = True
    d = r.open("gated-box")
    assert {"kind": "audit", "text": "Audit is on: every public host is allowed and recorded."} \
        in d["warnings"], d["warnings"]


@pytest.mark.parametrize("state,reason,lead", [
    ("refused", 'policy: an entry with paths or methods must name an exact host, not a wildcard',
     "The gate refused this shed's rules, so the shed is closed"),
    ("down", "the gate does not hold this server's current state",
     "The gate is not running for this shed, so the shed is closed"),
])
def test_a_gate_that_is_not_loaded_says_the_shed_is_closed(r: Rig, state, reason, lead):
    with r.mock._lock:
        r.mock.network_gate["gated-box"] = {"state": state, "reason": reason}
    d = r.open("gated-box")
    assert {"kind": "gate", "text": f"{lead}: {reason}"} in d["warnings"], d["warnings"]
    _shot(r, f"b6-network-gate-{state}.png", "gated-box")


@pytest.mark.parametrize("shed", ["gated-box", "iso-box"])
def test_a_closed_fence_says_the_shed_has_no_network(r: Rig, shed: str):
    # The host's rules keep the shed closed (its TAP held down) while the gate, for a
    # gated shed, still holds its policy: the fence's warning leads, its reason code
    # in words.
    with r.mock._lock:
        r.mock.network_fence[shed] = {"state": "closed", "reason": "rules_held"}
    d = r.open(shed)
    assert d["warnings"][0] == {
        "kind": "fence",
        "text": "This shed has no network for now: the server's network rules are held, "
                "and this shed's are not vouched for."}, d["warnings"]
    _shot(r, f"b6-network-fence-{shed}.png", shed)


def test_an_older_server_shows_the_mode_alone(r: Rig):
    d = r.open("old-box", server="old")
    assert (d["mode"], d["mode_words"], d["supported"]) == \
        ("isolated", MODE_WORDS["isolated"], False)
    assert d["rule_sets"] == [] and d["warnings"] == [] and d["refusals"] is None, d
    assert r.old.network_status_reads() == [] and r.old.network_log_reads() == []


def test_every_row_has_a_details_button_that_opens_its_network(r: Rig):
    # The row's details button is back on every shed (PR A left it on cloud rows only).
    c = r.c
    c.call("ui.press_shed_details", {"server": "mock", "shed": "iso-box"})
    c.wait_until(lambda: (r.detail() or {}).get("mode") == "isolated", timeout=15,
                 what="iso-box's network, opened by its row's button")
    assert r.detail()["controls"] == 0


# ---------------------------------------------------------------------------
# Recent refusals
# ---------------------------------------------------------------------------

def test_no_refusals_says_nothing_refused(r: Rig):
    d = r.open("gated-box")
    assert d["refusals"]["rows"] == [] and d["refusals"]["empty"] == "Nothing refused", d
    q = r.mock.network_log_reads("gated-box")[-1]["query"]
    assert q == {"verdict": "deny", "limit": "50", "created_at": CREATED}, q


def test_several_refusals_are_newest_first_in_plain_words(r: Rig):
    m = r.mock
    m.push_network_line("gated-box", CREATED, _line("metadata.example.test", "2026-12-03T10:00:49Z",
                                                    reason="blocked_address"))
    m.push_network_line("gated-box", CREATED, _line(None, "2026-12-03T10:00:52Z",
                                                    reason="no_server_name"))
    m.push_network_line("gated-box", CREATED, _line("telemetry.example.test", "2026-12-03T10:00:54Z",
                                                    port=53, protocol="dns", qtype="A",
                                                    rcode="REFUSED"))
    m.push_network_line("gated-box", CREATED, _line("evil.example.test", "2026-12-03T10:00:56Z"))
    m.push_network_line("gated-box", CREATED, _line("ok.example.test", "2026-12-03T10:00:57Z",
                                                    verdict="allow", reason="in_rules"))
    d = r.open("gated-box")
    rows = _rows(d)
    assert [(x["target"], x["absent"], x["port"], x["reason"]) for x in rows] == [
        ("evil.example.test", None, "443", "not in a rule set"),
        ("telemetry.example.test", None, "DNS lookup", "not in a rule set"),
        (None, "no name given", "443", "no server name"),
        ("metadata.example.test", None, "443", "private address"),
    ], rows
    assert all(x["count"] is None and x["label"] is None for x in rows), rows
    _shot(r, "b6-network-refusals.png", "gated-box")


def test_repeats_fold_into_one_row_with_a_count(r: Rig):
    m = r.mock
    for i in range(3):
        m.push_network_line("gated-box", CREATED, _line("evil.example.test", f"2026-12-03T10:00:1{i}Z"))
    m.push_network_line("gated-box", CREATED, _line("other.example.test", "2026-12-03T10:00:15Z"))
    m.push_network_line("gated-box", CREATED, _line("evil.example.test", "2026-12-03T10:00:20Z"))
    d = r.open("gated-box")
    rows = _rows(d)
    assert [(x["target"], x["count"]) for x in rows] == [
        ("evil.example.test", "×4"), ("other.example.test", None)], rows


def test_only_the_newest_fifty_are_read(r: Rig):
    for i in range(60):
        r.mock.push_network_line("gated-box", CREATED,
                                 _line(f"h{i:02d}.example.test", f"2026-12-03T09:{i:02d}:00Z"))
    d = r.open("gated-box")
    rows = _rows(d)
    assert len(rows) == 50, len(rows)
    assert rows[0]["target"] == "h59.example.test" and rows[-1]["target"] == "h10.example.test"
    assert d["refusals"]["note"] == "The newest 50 refusals."
    assert r.mock.network_log_reads("gated-box")[-1]["query"]["limit"] == "50"


def test_audit_rows_are_labelled_would_have_been_refused(r: Rig):
    with r.mock._lock:
        r.mock.network_audit = True
    m = r.mock
    m.push_network_line("gated-box", CREATED, _line("metadata.example.test", "2026-12-03T10:00:49Z",
                                                    reason="blocked_address"))
    m.push_network_line("gated-box", CREATED, _line("cdn.other.example.test", "2026-12-03T10:01:03Z",
                                                    verdict="would_deny", address="198.51.100.20"))
    d = r.open("gated-box")
    rows = _rows(d)
    assert [(x["target"], x["label"]) for x in rows] == [
        ("cdn.other.example.test", "would have been refused"),
        ("metadata.example.test", None),
    ], rows
    assert r.mock.network_log_reads("gated-box")[-1]["query"]["verdict"] == "deny,would_deny"
    _shot(r, "b6-network-audit.png", "gated-box")


def test_a_new_refusal_appears_on_the_next_refresh(r: Rig):
    r.mock.push_network_line("gated-box", CREATED, _line("first.example.test", "2026-12-03T10:00:00Z"))
    d = r.open("gated-box")
    assert [x["target"] for x in _rows(d)] == ["first.example.test"]
    reads = d["reads"]
    r.mock.push_network_line("gated-box", CREATED, _line("second.example.test", "2026-12-03T10:00:05Z"))
    # Read again within the five-second refresh, with nothing pressed.
    r.c.wait_until(lambda: [x["target"] for x in _rows(r.detail() or {})] ==
                   ["second.example.test", "first.example.test"],
                   timeout=12, what="the new refusal on the next refresh")
    assert r.detail()["reads"] > reads
    # Each refresh read the status first: at least as many status reads as log reads.
    assert len(r.mock.network_status_reads("gated-box")) >= len(r.mock.network_log_reads("gated-box")) >= 2


def test_a_busy_log_keeps_what_is_shown_quietly(r: Rig):
    r.mock.push_network_line("gated-box", CREATED, _line("kept.example.test", "2026-12-03T10:00:00Z"))
    d = r.open("gated-box")
    reads = d["reads"]
    with r.mock._lock:
        r.mock.network_log_busy = 1
    r.c.wait_until(lambda: (r.detail() or {}).get("reads", 0) >= reads + 2, timeout=15,
                   what="a busy read, then a good one")
    d = r.detail()
    assert [x["target"] for x in _rows(d)] == ["kept.example.test"]
    assert d["refusals"]["error"] is None, d


def test_a_name_taken_again_shows_none_of_the_old_sheds_refusals(r: Rig):
    r.mock.push_network_line("gated-box", CREATED, _line("old-owner.example.test", "2026-12-03T10:00:00Z"))
    d = r.open("gated-box")
    assert [x["target"] for x in _rows(d)] == ["old-owner.example.test"]
    sheds = [dict(s) for s in MOCK_SHEDS]
    sheds[2]["created_at"] = AGAIN
    r.mock.set_sheds(sheds)
    r.c.sheds_refresh()
    # The open section's next read names the old incarnation: it is gone, not another's.
    r.c.wait_until(lambda: ((r.detail() or {}).get("refusals") or {}).get("gone")
                   or (r.detail() or {}).get("created_at") == AGAIN,
                   timeout=15, what="the old incarnation gone, or the new one shown")
    d = r.open("gated-box")
    assert d["created_at"] == AGAIN
    assert _rows(d) == [] and d["refusals"]["empty"] == "Nothing refused", d
    assert r.mock.network_log_reads("gated-box")[-1]["query"]["created_at"] == AGAIN


# ---------------------------------------------------------------------------
# The refresh (B6 review)
# ---------------------------------------------------------------------------

def test_a_gate_that_goes_down_while_the_shed_runs_shows_at_the_next_refresh(r: Rig):
    d = r.open("gated-box")
    assert d["warnings"] == []
    with r.mock._lock:
        r.mock.network_gate["gated-box"] = {"state": "down", "reason": "the gate stopped"}
    r.c.wait_until(lambda: any(w["kind"] == "gate" for w in (r.detail() or {}).get("warnings", [])),
                   timeout=12, what="the gate's warning on the next refresh")
    assert r.detail()["warnings"] == [{
        "kind": "gate",
        "text": "The gate is not running for this shed, so the shed is closed: the gate stopped"}]


def test_audit_turned_on_while_open_changes_the_warning_and_the_filter(r: Rig):
    r.open("gated-box")
    assert r.mock.network_log_reads("gated-box")[-1]["query"]["verdict"] == "deny"
    with r.mock._lock:
        r.mock.network_audit = True
    r.mock.push_network_line("gated-box", CREATED, _line("audited.example.test", "2026-12-03T10:00:00Z",
                                                         verdict="would_deny"))
    r.c.wait_until(lambda: [x["target"] for x in _rows(r.detail() or {})] == ["audited.example.test"],
                   timeout=12, what="the audited refusal on the next refresh")
    d = r.detail()
    assert any(w["kind"] == "audit" for w in d["warnings"]), d["warnings"]
    assert _rows(d)[0]["label"] == "would have been refused"
    assert r.mock.network_log_reads("gated-box")[-1]["query"]["verdict"] == "deny,would_deny"


def test_a_slow_read_is_never_overlapped_by_the_next_refresh(r: Rig):
    r.open("gated-box")
    before = len(r.mock.network_log_reads("gated-box"))
    with r.mock._lock:
        r.mock.network_log_delay = (1, 7.0)
    # The next refresh's log read takes seven seconds; the tick five seconds after it
    # finds it in flight and sends nothing.
    r.c.wait_until(lambda: len(r.mock.network_log_reads("gated-box")) == before + 1, timeout=10,
                   what="the slow read sent")
    statuses = len(r.mock.network_status_reads("gated-box"))
    slow_at = time.monotonic()
    while time.monotonic() - slow_at < 6.5:
        assert len(r.mock.network_log_reads("gated-box")) == before + 1, "a read overlapped the slow one"
        assert len(r.mock.network_status_reads("gated-box")) == statuses, "a refresh began during the slow one"
        time.sleep(0.25)
    r.c.wait_until(lambda: len(r.mock.network_log_reads("gated-box")) >= before + 2, timeout=15,
                   what="reads go on once the slow one answered")


def test_gone_sticks_and_nothing_is_read_after_it(r: Rig):
    r.mock.push_network_line("gated-box", CREATED, _line("before.example.test", "2026-12-03T10:00:00Z"))
    d = r.open("gated-box")
    assert [x["target"] for x in _rows(d)] == ["before.example.test"]
    # The server's log now answers for another incarnation (the name taken again
    # between two reads) while the row stays: the section says gone.
    with r.mock._lock:
        r.mock.network_answer_as = {"log": {"created_at": AGAIN}}
    r.c.wait_until(lambda: ((r.detail() or {}).get("refusals") or {}).get("gone") == "This shed is gone.",
                   timeout=12, what="the refusals say gone")
    assert "before.example.test" not in r.detail()["rendered"]
    reads = (len(r.mock.network_status_reads("gated-box")), len(r.mock.network_log_reads("gated-box")))
    # The server answers rightly again: gone sticks, and nothing more is read.
    with r.mock._lock:
        r.mock.network_answer_as = {}
    time.sleep(11)
    assert (len(r.mock.network_status_reads("gated-box")), len(r.mock.network_log_reads("gated-box"))) == reads
    assert r.detail()["refusals"]["gone"] == "This shed is gone."


@pytest.mark.parametrize("route", ["status", "log"])
def test_an_answer_naming_another_incarnation_is_gone(r: Rig, route: str):
    r.mock.push_network_line("gated-box", CREATED, _line("mine.example.test", "2026-12-03T10:00:00Z"))
    with r.mock._lock:
        r.mock.network_answer_as[route] = {"created_at": AGAIN}
    d = r.open("gated-box")
    if route == "status":
        assert d["gone"] == "This shed is gone." and d["mode"] is None, d
    else:
        assert d["refusals"]["gone"] == "This shed is gone." and d["refusals"]["rows"] == [], d
    assert "mine.example.test" not in d["rendered"]
    with r.mock._lock:
        r.mock.network_answer_as = {"log": {"name": "other-box"}}
    d = r.open("gated-box")
    assert d["refusals"]["gone"] == "This shed is gone.", d


def test_a_row_without_its_creation_time_reads_nothing(r: Rig):
    sheds = [dict(s) for s in MOCK_SHEDS]
    del sheds[2]["created_at"]
    r.mock.set_sheds(sheds)
    r.c.sheds_refresh()
    d = r.open("gated-box")
    assert d["unpinned"] == "This shed's creation time is not known yet, so its network is not read."
    assert d["mode"] is None and d["refusals"] is None
    assert r.mock.network_status_reads("gated-box") == [] and r.mock.network_log_reads("gated-box") == []


def test_an_incomplete_scan_is_said(r: Rig):
    with r.mock._lock:
        r.mock.network_log_truncated = True
    d = r.open("gated-box")
    assert d["refusals"]["empty"] == "No refusals in what was read", d
    assert d["refusals"]["incomplete"] == "Older refusals were not read."
    r.mock.push_network_line("gated-box", CREATED, _line("seen.example.test", "2026-12-03T10:00:00Z"))
    r.c.wait_until(lambda: [x["target"] for x in _rows(r.detail() or {})] == ["seen.example.test"],
                   timeout=12, what="a row on the next refresh")
    assert r.detail()["refusals"]["incomplete"] == "Older refusals were not read."
    with r.mock._lock:
        r.mock.network_log_truncated = False
    r.c.wait_until(lambda: ((r.detail() or {}).get("refusals") or {}).get("incomplete") is None,
                   timeout=12, what="a complete scan, not labelled")


def test_a_name_a_shed_asks_for_cannot_pass_for_the_absent_marker(r: Rig):
    m = r.mock
    m.push_network_line("gated-box", CREATED, _line(None, "2026-12-03T10:00:01Z", reason="no_server_name"))
    m.push_network_line("gated-box", CREATED, _line("no name given", "2026-12-03T10:00:02Z", reason="bad_name"))
    m.push_network_line("gated-box", CREATED, _line("‮gnp.example.test", "2026-12-03T10:00:03Z",
                                                    reason="bad_name"))
    d = r.open("gated-box")
    rows = _rows(d)
    assert [(x["target"], x["absent"]) for x in rows] == [
        ("gnp.example.test", None), ("no name given", None), (None, "no name given")], rows
    # A name is drawn quoted; the marker is not.
    assert all(x["quoted"] for x in rows if x["target"] is not None)
    assert not rows[2]["quoted"]


def test_a_hidden_window_pauses_the_reads(r: Rig):
    r.open("gated-box")
    r.c.call("ui.hide_window")
    time.sleep(1)
    reads = len(r.mock.network_status_reads("gated-box"))
    time.sleep(11)
    assert len(r.mock.network_status_reads("gated-box")) == reads, "a window closed to the tray reads nothing"
    r.c.call("ui.show_window")
    r.c.wait_until(lambda: len(r.mock.network_status_reads("gated-box")) > reads, timeout=12,
                   what="reads resume when the window is shown")


def test_refusal_rows_wrap_at_the_minimum_window_width(r: Rig):
    r.c.call("ui.window_size", {"width": 860, "height": 600})
    long_host = "a-rather-long-subdomain-name-for-the-wrap-check.service.region.example.test"
    with r.mock._lock:
        r.mock.network_audit = True
    for i in range(3):
        r.mock.push_network_line("gated-box", CREATED, _line(long_host, f"2026-12-03T10:00:0{i}Z",
                                                             verdict="would_deny", port=8443))
    d = r.open("gated-box")
    # The resize is asynchronous on GTK (a loaded host can apply it after the
    # section has drawn), so wait for the webview to report the new width and
    # read the section again at that width.
    r.c.wait_until(lambda: (r.detail() or {}).get("viewport", 10_000) <= 870,
                   timeout=10, what="the window at its minimum width")
    d = r.detail()
    assert d["viewport"] <= 870, d["viewport"]
    row = _rows(d)[0]
    assert (row["target"], row["port"], row["count"], row["label"]) == \
        (long_host, "8443", "×3", "would have been refused"), row
    # Nothing cut off: the target and the port lie whole inside the row.
    assert row["fits"] is True, row
    _shot(r, "b6-network-min-width.png", "gated-box")
