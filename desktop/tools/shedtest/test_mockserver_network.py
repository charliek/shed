"""The mock shed-server's network routes (plan 043 B6), checked on their own wire.

`test_tauri_network.py` drives the app against these routes; here the mock is read
over HTTP with no app, and held to the server's own documents in
`crates/fixtures/network/` (written from `internal/api/network.go`'s shapes), so a mock
that drifted from the server fails here and not as a confusing app cell:

* the status of a gated shed with a built-in set, a server-defined set and a set the
  server no longer has equals `shed-gated.json`; with audit on and the gate refused or
  down, `shed-gated-audit-refused.json` and `shed-gated-down.json`; with the fence
  closed, `shed-gated-fence-closed.json`; an open shed's,
  `shed-open.json`;
* the log, newest first, filtered by verdict and limit, equals `log-refusals.json`,
  `log-all.json` and `log-empty.json`; another incarnation's `created_at` is
  `log-other-incarnation.json` with `404`;
* with a `verdict`, `close` lines are left out before the limit, as the server's
  matcher does, so a burst of them cannot crowd the decisions out;
* a server without `network_rules` has neither route.
"""

from __future__ import annotations

import http.client
import json
from urllib.parse import urlsplit

import pytest

from mockserver import NETWORK_FIXTURES, MockShedServer

CREATED = "2026-11-14T09:00:00Z"
BOX = {"name": "box", "status": "running", "backend": "firecracker", "created_at": CREATED,
       "network_profile": "gated", "network_rules": ["models", "old", "staging"]}
PLAIN = {"name": "plain", "status": "running", "backend": "firecracker",
         "created_at": CREATED, "network_profile": "open"}


def _fixture(name: str) -> dict:
    return json.loads((NETWORK_FIXTURES / name).read_text())


@pytest.fixture
def nmock():
    m = MockShedServer()
    m.set_sheds([dict(BOX), dict(PLAIN)])
    m.set_network_feature(True)
    m.start()
    try:
        yield m
    finally:
        m.stop()


def _get(mock: MockShedServer, path: str) -> tuple[int, object]:
    u = urlsplit(mock.base_url)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
    try:
        c.request("GET", path)
        r = c.getresponse()
        raw = r.read()
        try:
            return r.status, json.loads(raw)
        except ValueError:
            return r.status, raw.decode()
    finally:
        c.close()


def _push_fixture_lines(mock: MockShedServer, doc: str) -> None:
    for line in reversed(_fixture(doc)["lines"]):  # the fixture is newest first
        mock.push_network_line("box", CREATED, line)


def test_the_status_matches_the_servers_documents(nmock):
    assert _get(nmock, "/api/sheds/box/network") == (200, _fixture("shed-gated.json"))
    assert _get(nmock, f"/api/sheds/box/network?created_at={CREATED}") == \
        (200, _fixture("shed-gated.json"))
    assert _get(nmock, "/api/sheds/plain/network") == (200, _fixture("shed-open.json"))
    with nmock._lock:
        nmock.network_audit = True
        nmock.network_gate["box"] = {"state": "refused",
                                     "reason": 'policy: an entry with paths or methods must name an exact host, not a wildcard'}
    assert _get(nmock, "/api/sheds/box/network") == (200, _fixture("shed-gated-audit-refused.json"))
    with nmock._lock:
        nmock.network_gate["box"] = {"state": "down",
                                     "reason": "the gate does not hold this server's current state"}
    assert _get(nmock, "/api/sheds/box/network") == (200, _fixture("shed-gated-down.json"))
    with nmock._lock:
        nmock.network_audit = False
        nmock.network_gate.pop("box")
        nmock.network_fence["box"] = {"state": "closed", "reason": "rules_held"}
    assert _get(nmock, "/api/sheds/box/network") == (200, _fixture("shed-gated-fence-closed.json"))


def test_the_log_matches_the_servers_documents(nmock):
    _push_fixture_lines(nmock, "log-all.json")
    assert _get(nmock, "/api/sheds/box/network/log?limit=3") == (200, _fixture("log-all.json"))
    nmock.push_network_line("box", CREATED, {"ts": "2026-12-03T10:02:00Z", "event": "decision",
                                             "protocol": "tls", "verdict": "allow",
                                             "reason": "in_rules", "host": "api.openai.com",
                                             "port": 443})
    status, doc = _get(nmock, "/api/sheds/box/network/log?verdict=deny,would_deny&limit=2")
    assert status == 200
    assert [x["verdict"] for x in doc["lines"]] == ["would_deny", "deny"]
    assert _get(nmock, "/api/sheds/plain/network/log?verdict=deny") == (200, _fixture("log-empty.json"))
    reads = nmock.network_log_reads("box")
    assert reads[-1]["query"] == {"verdict": "deny,would_deny", "limit": "2"}


def test_the_refusals_fixture_round_trips(nmock):
    _push_fixture_lines(nmock, "log-refusals.json")
    assert _get(nmock, f"/api/sheds/box/network/log?verdict=deny,would_deny&limit=50&created_at={CREATED}") == \
        (200, _fixture("log-refusals.json"))


def test_another_incarnation_is_not_found(nmock):
    other = "2026-11-14T08:00:00Z"
    assert _get(nmock, f"/api/sheds/box/network/log?created_at={other}") == \
        (404, _fixture("log-other-incarnation.json"))
    status, body = _get(nmock, f"/api/sheds/box/network?created_at={other}")
    assert status == 404 and body["error"]["code"] == "SHED_NOT_FOUND"
    status, body = _get(nmock, "/api/sheds/gone/network")
    assert status == 404 and body["error"]["code"] == "SHED_NOT_FOUND"


def test_a_busy_log_answers_429_once(nmock):
    nmock.network_log_busy = 1
    status, body = _get(nmock, "/api/sheds/box/network/log")
    assert status == 429 and body["error"]["code"] == "NETWORK_LOG_BUSY"
    assert _get(nmock, "/api/sheds/box/network/log")[0] == 200


def test_an_older_server_has_neither_route(nmock):
    nmock.set_network_feature(False)
    assert _get(nmock, "/api/sheds/box/network")[0] == 404
    assert _get(nmock, "/api/sheds/box/network/log")[0] == 404
    assert nmock.network_status_reads() == []


def test_close_lines_never_take_a_place_under_the_limit(nmock):
    # Oldest first: 3 decisions, then 60 close lines for refused connections (would_deny
    # and deny), then 2 more decisions. With a verdict, the 5 decisions are the answer.
    t = 0

    def push(event: str, verdict: str, host: str) -> None:
        nonlocal t
        t += 1
        nmock.push_network_line("box", CREATED, {
            "ts": f"2026-12-03T10:{t // 60:02d}:{t % 60:02d}Z", "event": event, "protocol": "tls",
            "verdict": verdict, "reason": "not_in_rules", "host": host, "port": 443})
    for i in range(3):
        push("decision", "deny", f"old{i}.example.test")
    for i in range(60):
        push("close", "would_deny" if i % 2 else "deny", f"c{i}.example.test")
    for i in range(2):
        push("decision", "would_deny", f"new{i}.example.test")
    status, doc = _get(nmock, "/api/sheds/box/network/log?verdict=deny,would_deny&limit=5")
    assert status == 200
    assert [x["host"] for x in doc["lines"]] == [
        "new1.example.test", "new0.example.test",
        "old2.example.test", "old1.example.test", "old0.example.test"]
    assert all(x["event"] == "decision" for x in doc["lines"])
    # Without a verdict every event matches, close lines included, newest first.
    status, doc = _get(nmock, "/api/sheds/box/network/log?limit=5")
    assert [x["event"] for x in doc["lines"]] == ["decision", "decision", "close", "close", "close"]


def test_a_linked_server_answers_with_origins_and_the_new_flags(nmock):
    # Plan 047: a linked server's sets carry their origin; `outside_settings` and
    # `ca_missing` appear only when set.
    nmock.set_network_linked()
    nmock.set_sheds([{**BOX, "network_rules": ["corp", "models", "staging"]}, dict(PLAIN)])
    assert _get(nmock, "/api/sheds/box/network") == (200, _fixture("shed-gated-linked.json"))
    nmock.set_sheds([{**BOX, "network_rules": ["corp"]}, dict(PLAIN)])
    with nmock._lock:
        nmock.network_outside_settings.add("box")
        nmock.network_ca_missing.add("box")
        nmock.network_fence["box"] = {"state": "closed", "reason": "rules_not_applied"}
    assert _get(nmock, "/api/sheds/box/network") == \
        (200, _fixture("shed-gated-outside-settings.json"))


def test_a_standalone_mock_sends_no_linked_member(nmock):
    with nmock._lock:
        nmock.network_outside_settings.add("box")
        nmock.network_ca_missing.add("box")
    status, doc = _get(nmock, "/api/sheds/box/network")
    assert status == 200
    assert "outside_settings" not in doc and "ca_missing" not in doc
    assert all("origin" not in s for s in doc["rule_sets"])
