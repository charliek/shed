"""Rules from the account service, live (plan 047 §5.3, rulings L18 and A20).

A server linked to the in-tree reference account service on its own host's
loopback (`fixtures/pubrules.py`), parameterised over the bypass suites'
servers:

- `[fc]`: the gated suite's third Firecracker server (`SHED_GATED_*`,
  `SHED_NETPOL_*`; `fixtures/gated.py`, `fixtures/serverid.py`), the
  reference service on that host's loopback, driven over SSH;
- `[vz]`: the Mac scratch server (`SHED_VZGATED_*`; `fixtures/vzgated.py`,
  `fixtures/serverid_mac.py`), the reference service on the Mac's loopback,
  on the Mac only.

Each skips unless `SHED_PUBRULES_CONTROL`, `SHED_PUBRULES_ISSUER`,
`SHED_PUBRULES_SERVER_NAME` and its suite's variables are set, saying which.
Before anything is written into the service's control directory, the server
is verified as its suite verifies it and with its link to this service
(`auth.directory.url`), and the one process on the issuer's port is verified
to be `shed-directory-ref` serving this control directory.

Cases:

- `test_pubrules_smoke`: with nothing published (neither `rules.json` nor
  `rules-member.json`), `shed users refresh` makes a pull whose three rules
  headers, as the service logged them, are the build's stated version
  (`pubrules.STATED_VERSION`, 0 before plan 047's last commit), accepted 0
  and in force 0; `shed users status` shows the server linked to this
  service under the client id the service enrolled for its name, trusted,
  the itest people as the service's users, and no rules.

The bypass cases V1-V14 and the controls K1, K2 come with the build's
stated version 1 (plan 047 S12).

    make test-integration-published
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

import pytest

from fixtures import pubrules as P

MISSING = P.missing_settings()
pytestmark = pytest.mark.skipif(bool(MISSING), reason=(
    "rules from the account service run against a gated suite's server linked to the reference service; set "
    + ", ".join(MISSING) + " (see fixtures/pubrules.py)"))

BACKENDS = [pytest.param(b, marks=getattr(pytest.mark, b)) for b in P.BACKENDS]


@dataclass
class Linked:
    """A verified server, the verified service and the server's client id
    there."""

    settings: P.Settings
    server: P.Server
    service: P.Service
    client_id: str

    def cli(self, *args: str, timeout: float = 120):
        return self.server.cli(*args, timeout=timeout)


@pytest.fixture(scope="module", params=BACKENDS)
def linked(request) -> Linked:
    backend = request.param
    why = P.unavailable(backend)
    if why:
        pytest.skip(why)
    try:
        s = P.settings_from_env()
    except ValueError as e:
        pytest.fail(f"the settings are refused: {e}")
    try:
        server = P.verify_server(backend, s)
    except (ValueError, OSError) as e:
        pytest.fail(f"the server under test cannot be verified, so nothing is written or touched: {e}")
    try:
        svc = P.verify_service(server, s)
        cid = svc.client_id()
    except P.ServiceError as e:
        pytest.fail(str(e))
    if cid is None:
        pytest.fail(f"the reference service has not enrolled {s.server_name}: enrol the server first "
                    f"(python -m fixtures.pubrules enrol --backend {backend})")
    print(f"server under test: pid {server.identity.pid}, {server.identity.exe}, config {server.identity.config}; "
          f"service {s.issuer} ({s.control}), client id {cid}")
    return Linked(settings=s, server=server, service=svc, client_id=cid)


def test_pubrules_smoke(linked):
    L = linked
    L.service.clear()
    offset = L.service.log_size()
    r = L.cli("users", "refresh")
    assert r.returncode == 0, f"`shed users refresh` (exit {r.returncode}): {(r.stdout + r.stderr).strip()[-800:]}"
    pulls = L.service.wait_pull(offset, L.client_id)
    problem = P.headers_problem(pulls, (P.STATED_VERSION, 0, 0))
    assert problem is None, problem

    js = L.cli("--json", "users", "status")
    assert js.returncode == 0, f"`shed --json users status` (exit {js.returncode}): {(js.stdout + js.stderr).strip()[-800:]}"
    status = json.loads(js.stdout)
    text = L.cli("users", "status")
    assert text.returncode == 0, f"`shed users status` (exit {text.returncode}): {text.stderr.strip()[-800:]}"
    try:
        people = P.itest_people()
    except ValueError as e:
        pytest.fail(str(e))
    served = json.loads(L.service.read(L.settings.file(P.USERS_FILE)))
    assert served == people, (
        f"the service does not serve the itest people of {os.environ.get('SHED_ITEST_USERS_DIR') or 'the default keys'}: "
        f"run `python -m fixtures.pubrules people --backend {L.server.backend}`")
    problems = (P.linked_problems(status, L.settings, L.client_id) + P.people_problems(status, people)
                + P.rules_shown_problems(status, text.stdout))
    assert not problems, "; ".join(problems)
