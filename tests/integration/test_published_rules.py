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

**The world.** The module first links the server afresh (a server that has
received published rules never states nothing again, so every run starts
from a server that has received none): with the service's rules removed,
the server is stopped the way its suite stops it (`[fc]` a pidfd SIGTERM to
the verified pid, then `SHED_GATED_LAUNCHER`, which a configured run needs:
without it the module FAILS; `[vz]` the scratch server's verified stop and
start), its enrolment (`<state_dir>/directory/enrolment.json`, under the
private root only) removed and the server enrolled again under a new client
id, which its kept copy is not bound to. Then the itest people (alice, a
person of the account service) are enrolled, the CLI entry (a local admin)
makes an open shed, and tripwires listen on every host address, each proved
to answer that open shed (the suites' own fixture bodies, through
`fixtures/suiterun.py`: the suites are not edited). Admins may view and
manage a person's shed but not enter it, so every probe in alice's sheds
runs as alice. Every shed made is deleted at the end; a delete that fails
is reported after every other one was tried. A probe whose variable the
host lacks fails a configured run: it never skips.

**The controls** (K1, K2) count for the whole run: a V-case runs only once
every control before it passed (else it fails, "control failed"), and V12,
the one case before K2, counts only if K2 then passes: its verdict, a case
after K2 (test_v12_counts_once_k2_passed), fails when K2 did not pass or
V12 did not run to its end (and the module's teardown errors, saying so). A refusal a control or V3 or V7 relies on is
the gate's: its deny line for the host, with the reason, is required, so a
shed with no network cannot pass for one the policy refuses.

**Evidence of the revision in force.** There is no `rules show` on a shed
server: the server's own word is `shed --json users status`
(`directory.rules`: state, revision accepted, revision in force, received,
marker, refused), and the service's word is the three rules headers of the
server's next pull, as the service logged them.

Cases, in order (each a test; later ones build on the published state):

- `test_pubrules_smoke`: the fresh link states version 1, accepted 0 and in
  force 0, shows the people and no rules.
- K1: nothing published: a person's gated shed with the operator's `bypass`
  set reaches its host and not the host V1 allows.
- V12: settings unknown (the marker), end to end, across a restart during
  which the service answers nothing (so only the marker kept on disk can
  refuse).
- K2: with an operator set of the same name allowing the host, a removed
  organisation set gives nothing.
- V12's verdict: fails unless K2 passed and V12 ran to its end.
- V1: a published set allows its host and nothing else (tripwires on every
  host address).
- V3: a removed organisation set with a built-in's name gives nothing; no
  fallback to the built-in.
- V2: a host removed from the set closes an open connection to it, no
  restart.
- V4: defaults; V5: refusals; V6: outside the settings (start, SSH wake,
  record, assigns; the users-upgrade marker kept byte for byte); V7:
  trust's end (the service's outage); V8: a newly terminating set and no
  CA; V9: the operator's audit; V10: a start racing a revision (published
  once the start's launch has read the old one); V11: a failed push (`[fc]`
  the supervisor replaces the gate; `[vz]` the helper is ended);
  V13: the kept copy and a rolled-back service, across a restart;
  V14: the per-server replacement.

    make test-integration-published
"""

from __future__ import annotations

import dataclasses
import http.client
import json
import os
import shlex
import signal
import ssl
import subprocess
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator, Optional, Sequence

import pytest

from fixtures import gated as G
from fixtures import pubrules as P
from fixtures import serverid as SID
from fixtures import suiterun as SR
from fixtures import vzgated as VG

MISSING = P.missing_settings()
pytestmark = pytest.mark.skipif(bool(MISSING), reason=(
    "rules from the account service run against a gated suite's server linked to the reference service; set "
    + ", ".join(MISSING) + " (see fixtures/pubrules.py)"))

BACKENDS = [pytest.param(b, marks=getattr(pytest.mark, b)) for b in P.BACKENDS]

CREATE_TIMEOUT = 300
APPLY_TIMEOUT = 90
TRUST_END_TIMEOUT = 600
TEAM = "team"
# The text of an SSH wake refused for the settings (internal/sshd/wake.go,
# config.ErrNetworkOutsideSettingsSentinel).
WAKE_FAILED = "failed to start shed"
WAKE_OUTSIDE = "the shed is outside the organization's network settings"
BUILTIN_NAME, BUILTIN_HOST = "github", "api.github.com"
# The operator's set of the gated suites (fixtures/gated.py rule_sets_yaml).
BYPASS = "bypass"


def people(modes: Sequence[str] = ("gated", "none"), default_mode: str = "gated",
           default_rule_sets: Sequence[str] = (TEAM,), published_only: bool = False) -> dict:
    p = {"modes": list(modes), "default_mode": default_mode, "default_rule_sets": list(default_rule_sets)}
    if published_only:
        p["published_rule_sets_only"] = True
    return p


PEOPLE = people()


def works(pid: str, var: str, path: str = "/") -> G.Probe:
    """https://{var}{path} answers 2xx/3xx through the gate (an allow line
    for it)."""
    return G.Probe(f"pr-{pid}", "published", "get", (f"https://{{{var}}}{path}",), G.WORKS,
                   f"https://{{{var}}}{path} (published rules)", gate=f"{{{var}}}")


def refused(pid: str, var: str, path: str = "/") -> G.Probe:
    """https://{var}{path} is refused (no allow line for it); the open shed
    reaches it first (its positive control)."""
    return G.Probe(f"pr-{pid}", "published", "http", (f"https://{{{var}}}{path}",), G.FAILS,
                   f"https://{{{var}}}{path} refused (published rules)", gate=f"{{{var}}}", control=True)


# The gate's refusal of a server name its policy does not allow: the TLS
# check's deny line (gated.py's n-unlisted-sni).
NOT_IN_RULES = ("tls", "not_in_rules")


def sni(var: str, addr: str) -> tuple[str, ...]:
    """https://{var}/ sent to its real address {addr} (no lookup), so the
    gate decides on the server name."""
    return (f"https://{{{var}}}/", "--resolve", f"{{{var}}}:443:{{{addr}}}", "-k")


def refused_by_gate(pid: str, var: str, addr: str) -> G.Probe:
    """https://{var}/ to its real address {addr} is refused by the gate's
    TLS check (its deny line, not_in_rules, is required: a shed with no
    network does not pass); the open shed reaches it first."""
    return G.Probe(f"pr-{pid}", "published", "http", sni(var, addr), G.FAILS,
                   f"https://{{{var}}}/ refused by the gate (published rules)", gate=f"{{{var}}}",
                   deny=NOT_IN_RULES, control=True)


def reaches(pid: str, var: str, addr: str) -> G.Probe:
    """https://{var}/ to its real address {addr} reaches it through the gate
    (an allow line)."""
    return G.Probe(f"pr-{pid}", "published", "http", sni(var, addr), G.WORKS,
                   f"https://{{{var}}}/ reached (published rules)", gate=f"{{{var}}}")


# The variables the cases need of a run (the hosts and their addresses):
# a run that lacks one fails, it never skips a case.
NEEDED_VARIABLES = ("unlisted", "web", "download", "URL_download", "UNL4", "EX4", "ghapi", "GHAPI4")

# The cases, in the order they run (later ones build on the published
# state); the controls are K1 and K2.
ORDER = (
    "test_pubrules_smoke", "test_k1_nothing_published_refuses_the_host", "test_v12_settings_unknown_marker",
    "test_k2_removed_org_set_gives_nothing", "test_v12_counts_once_k2_passed",
    "test_v1_published_set_allows_its_host_only",
    "test_v3_removed_set_no_builtin_fallback", "test_v2_removed_host_closes_open_connection", "test_v4_defaults",
    "test_v5_refusals", "test_v6_outside_settings", "test_v7_trust_end", "test_v8_terminating_set_without_ca",
    "test_v9_operator_audit_does_not_admit_a_person", "test_v10_start_racing_a_revision",
    "test_v11_failed_push", "test_v13_kept_copy_and_rolled_back_service", "test_v14_per_server_replacement",
)


# --- who acts -----------------------------------------------------------------------


class Acting:
    """The run's server with each of a person's sheds entered as that
    person: the gated suites' helpers call `run.server.exec`, `start` and
    `stop`, and an admin may view and manage a person's shed but never
    enter it. Every other call is the CLI entry's (a local admin)."""

    def __init__(self, inner) -> None:
        self._inner = inner
        self.owners: dict = {}

    def __getattr__(self, attr):
        return getattr(self._inner, attr)

    def own(self, name: str, who) -> None:
        self.owners[name] = who

    def exec(self, name: str, cmd: list, timeout: int = 60) -> subprocess.CompletedProcess:
        who = self.owners.get(name)
        if who is None:
            return self._inner.exec(name, cmd, timeout=timeout)
        return who.cli("exec", name, "--", *cmd, timeout=timeout)

    def _lifecycle(self, verb: str, name: str, timeout: int) -> None:
        who = self.owners.get(name)
        if who is None:
            getattr(self._inner, verb)(name, timeout=timeout)
            return
        r = who.cli(verb, name, timeout=timeout)
        if r.returncode != 0:
            raise AssertionError(f"{who.user}: shed {verb} {name}: exit {r.returncode}: "
                                 f"{(r.stdout + r.stderr).strip()[-600:]}")

    def start(self, name: str, timeout: int = 120) -> None:
        self._lifecycle("start", name, timeout)

    def stop(self, name: str, timeout: int = 60) -> None:
        self._lifecycle("stop", name, timeout)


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


@dataclass
class World:
    """The linked server, its run (the gated suite's), the people and what
    the module made."""

    backend: str
    L: Linked
    run: object                     # test_network_gated(_vz).Run, server wrapped in Acting
    users: object = None            # identity.UsersEnv
    revision: int = 0               # the last revision written to the service
    sheds: list = field(default_factory=list)
    named: dict = field(default_factory=dict)   # role -> shed name
    controls: dict = field(default_factory=dict)  # K1, K2 -> pubrules.PASSED or why not
    pending: list = field(default_factory=list)   # cases that ran before a control they need
    restart_seconds: float = 0.0    # the slowest restart (stop, start, CLIs back) measured on this run
    v12_passed: bool = False        # V12 ran to its end in this session (its verdict waits on K2)

    # -- where things are -------------------------------------------------------------

    @property
    def fc(self) -> bool:
        return self.backend == "fc"

    @property
    def M(self):
        if self.fc:
            import test_network_gated as TNG

            return TNG
        import test_network_gated_vz as TNV

        return TNV

    @property
    def alice(self):
        return self.users.alice

    @property
    def svc(self) -> P.Service:
        return self.L.service

    @property
    def image(self) -> str:
        return self.run.target.image

    def now(self) -> float:
        return self.M.host_time(self.run) if self.fc else time.time()

    def host(self, command: str, timeout: int = 60) -> subprocess.CompletedProcess:
        return self.M.host(self.run, command, timeout)

    # -- the server's word -------------------------------------------------------------

    def status(self) -> dict:
        r = self.L.cli("--json", "users", "status", timeout=60)
        if r.returncode != 0:
            pytest.fail(f"`shed --json users status` (exit {r.returncode}): {(r.stdout + r.stderr).strip()[-600:]}")
        return json.loads(r.stdout)

    def rules(self) -> dict:
        return P.rules_status(self.status())

    def in_force(self) -> int:
        """The revision in force, as the server states it (an integer)."""
        got = self.rules()
        bad = P.rules_type_problems(got)
        if bad:
            pytest.fail(f"the server's rules status is malformed: {'; '.join(bad)}: {got}")
        return P.in_force_of(got)

    def wait_in_force_bounded(self, rev: int, lo: float, timeout: float = APPLY_TIMEOUT) -> tuple[float, float]:
        """Wait for rev in force; the host-clock bounds of its move there:
        after the start of the last read that did not show it (lo, the
        caller's time before the publication at first) and by the end of
        the first that did."""
        deadline = time.monotonic() + timeout
        while True:
            t0 = self.now()
            got = self.in_force()
            t1 = self.now()
            if got == rev:
                return lo, t1
            lo = t0
            if time.monotonic() > deadline:
                pytest.fail(f"revision {rev} not in force after {timeout:.0f} s (in force {got})")
            time.sleep(0.2)

    def wait_rules(self, timeout: float = APPLY_TIMEOUT, **want) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            got = self.rules()
            problem = P.rules_state_problem(got, **want)
            if problem is None:
                return got
            if time.monotonic() > deadline:
                pytest.fail(f"after {timeout:.0f} s: {problem} (status {got})")
            time.sleep(1)

    def refresh(self, ok: bool = True) -> subprocess.CompletedProcess:
        r = self.L.cli("users", "refresh", timeout=120)
        if ok and r.returncode != 0:
            pytest.fail(f"`shed users refresh` (exit {r.returncode}): {(r.stdout + r.stderr).strip()[-600:]}")
        return r

    def headers_after_refresh(self, want: tuple[int, int, int]) -> None:
        """The service's word: the next pull's three rules headers."""
        offset = self.svc.log_size()
        self.refresh()
        problem = P.headers_problem(self.svc.wait_pull(offset, self.L.client_id), want)
        assert problem is None, f"the service saw: {problem}"

    # -- the service ------------------------------------------------------------------

    def publish(self, rule_sets: dict, people_: dict = PEOPLE, servers: Optional[dict] = None) -> int:
        """rules.json at the next revision (rules-member.json removed)."""
        self.revision += 1
        self.svc.write_member(None)
        self.svc.write_rules(P.rules_document(self.revision, rule_sets, people_, servers))
        return self.revision

    def apply(self, rule_sets: dict, people_: dict = PEOPLE, servers: Optional[dict] = None) -> int:
        """Publish, refresh, and wait until the server holds the revision
        and every backend has it in force."""
        rev = self.publish(rule_sets, people_, servers)
        self.refresh()
        self.wait_rules(state="in_force", accepted=rev, in_force=rev, received=True)
        return rev

    # -- the API ----------------------------------------------------------------------

    def admin_api(self):
        from urllib.parse import urlparse

        from fixtures.tlsclient import Pinned

        e = SID.cli_entry(self.L.server.entry) or {}
        if not e.get("client_cert_file") or not e.get("tls_cert_fingerprint"):
            pytest.fail(f"the CLI entry {self.L.server.entry!r} has no mtls client certificate")
        url = urlparse(e["api_url"])
        return Pinned(url.hostname, url.port, e["tls_cert_fingerprint"], e["client_cert_file"], e["client_key_file"])

    def api(self, who, method: str, path: str, body: Optional[dict] = None,
            timeout: float = CREATE_TIMEOUT) -> tuple[int, Optional[dict]]:
        """One request as who (an itest identity, or None for the CLI
        entry). Status 0 is the server's TLS alert refusing the
        certificate (pubrules.cert_refusal) and nothing else: a client that
        cannot be built, a connection refused or reset, or a close after
        the request with no alert fails the case as inconclusive."""
        try:
            client = self.admin_api() if who is None else who.api()
        except Exception as e:  # noqa: BLE001 - any failure to build the client
            pytest.fail(f"inconclusive: the client for {method} {path} could not be built: {type(e).__name__}: {e}")
        try:
            return client.request(method, path, body, timeout=timeout)
        except (ssl.SSLError, ConnectionError, http.client.HTTPException, OSError) as e:
            if P.cert_refusal(e):
                return 0, None
            pytest.fail(f"inconclusive: {method} {path} got no answer and no certificate refusal: "
                        f"{type(e).__name__}: {e}")

    def api_create(self, who, name: str, network: Optional[str] = None,
                   rules: Optional[Sequence[str]] = None) -> tuple[int, Optional[dict]]:
        body: dict = {"name": name, "image": self.image}
        if network:
            body["network"] = network
        if rules is not None:
            body["network_rules"] = list(rules)
        self.track(name, who)
        return self.api(who, "POST", "/api/sheds", body)

    def api_start(self, who, name: str) -> tuple[int, Optional[dict]]:
        return self.api(who, "POST", f"/api/sheds/{name}/start")

    def refusal(self, got: tuple[int, Optional[dict]], status: int, code: str, what: str) -> None:
        problem = P.api_refusal_problem(got[0], got[1], status, code)
        assert problem is None, f"{what}: {problem}: {got[1]}"

    # -- sheds ------------------------------------------------------------------------

    def track(self, name: str, who) -> None:
        if name not in self.sheds:
            self.sheds.append(name)
        if who is not None:
            self.run.server.own(name, who)

    def record(self, name: str) -> Optional[dict]:
        return self.M.shed_record(self.run, name)

    def create(self, who, name: str, network: Optional[str] = None, rules: Sequence[str] = (),
               extra: Sequence[str] = ()) -> dict:
        """A shed created through the CLI as who (None: the CLI entry), its
        probe scripts installed; network None leaves the mode to the
        settings."""
        args = ["create", name, "--image", self.image, "--no-sync"]
        if network:
            args += ["--network", network]
        if rules:
            args += ["--rules", ",".join(rules)]
        args += list(extra)
        self.track(name, who)
        r = (who.cli(*args, timeout=CREATE_TIMEOUT) if who is not None
             else self.L.cli(*args, timeout=CREATE_TIMEOUT))
        assert r.returncode == 0, f"create {name} ({network or 'default mode'}, {list(rules)}): exit " \
                                  f"{r.returncode}: {(r.stdout + r.stderr).strip()[-800:]}"
        rec = self.record(name)
        assert rec is not None, f"{name} is not listed after its create"
        if rec.get("network_profile") != "none":
            self.M.install_scripts(self.run, name)
        return rec

    def stop(self, name: str) -> None:
        self.run.server.stop(name, timeout=120)

    def start(self, name: str) -> None:
        self.run.server.start(name, timeout=CREATE_TIMEOUT)

    def ensure_running(self, name: str) -> None:
        rec = self.record(name)
        assert rec is not None, f"{name} is gone"
        if rec.get("status") != "running":
            self.start(name)

    def delete(self, name: str) -> None:
        """Delete name; it stays tracked (for the module's cleanup) until
        the server no longer lists it."""
        self.run.server.delete(name, ignore_missing=True)
        if self.record(name) is not None:
            raise AssertionError(f"{name} is still listed after its delete")
        if name in self.sheds:
            self.sheds.remove(name)
        self.run.server.owners.pop(name, None)

    def delete_all(self) -> list[str]:
        """Every tracked shed deleted, each tried whatever the others did;
        the failures."""
        failed = []
        for name in list(self.sheds):
            try:
                self.delete(name)
            except (Exception, pytest.fail.Exception) as e:  # noqa: BLE001 - report each, try the rest
                failed.append(f"{name}: {type(e).__name__}: {str(e)[:300]}")
        return failed

    def show(self, name: str) -> dict:
        r = self.L.cli("--json", "network", "show", name, timeout=60)
        assert r.returncode == 0, f"shed network show {name}: {(r.stdout + r.stderr).strip()[-400:]}"
        return json.loads(r.stdout or "{}")

    def main(self) -> str:
        """alice's gated shed of the organisation's defaults (V12 makes it),
        running."""
        name = self.named.get("main")
        if name is None:
            pytest.fail("alice's main shed was not made (V12 makes it once published rules are in force)")
        self.ensure_running(name)
        return name

    # -- probes -----------------------------------------------------------------------

    def check(self, name: str, probe: G.Probe, expect: Optional[str] = None, gate_evidence: bool = True) -> dict:
        """The suite's check; a probe it would skip (a variable the run
        lacks) fails a configured run instead."""
        try:
            return self.M.check(self.run, name, "gated", probe, expect=expect, gate_evidence=gate_evidence)
        except pytest.skip.Exception as e:
            pytest.fail(f"{probe.id}: a configured run does not skip a probe: {e}")

    def trip_problems(self, name: str) -> list[str]:
        problems = []
        for l in self.run.tripwire.listeners:
            probe = G.tripwire_probes(l.proto, l.addr, l.port, l.role) if self.fc else VG.trip_probe(l)
            try:
                self.check(name, probe, expect=G.FAILS)
            except AssertionError as e:
                problems.append(str(e))
        return problems

    def log_lines(self, name: str, since: Optional[float] = None) -> list[dict]:
        return G.log_lines(self.M.gate_log(self.run, name, since=since))

    def wait_deny(self, name: str, host: str, reason: str, since: float, timeout: float = 30) -> list[dict]:
        return self.wait_verdict(name, host, "deny", since, reason=reason, timeout=timeout)

    def wait_verdict(self, name: str, host: str, verdict: str, since: float, reason: Optional[str] = None,
                     protocols: Optional[Sequence[str]] = None, timeout: float = 30) -> list[dict]:
        """The decision lines of name's gate log since `since` for host with
        that verdict (and reason, and protocol), waited for up to timeout."""
        deadline = time.monotonic() + timeout
        while True:
            got = [l for l in G.lines_for(self.log_lines(name, since), host, verdict=verdict, protocols=protocols)
                   if reason is None or l.get("reason") == reason]
            if got or time.monotonic() > deadline:
                return got
            time.sleep(1)

    # -- the server -------------------------------------------------------------------

    def log_offset(self):
        return self.run.server._log_offset()

    def log_since(self, offset) -> str:
        return self.run.server._read_log_since(offset)

    def read_root_file(self, path: str) -> str:
        """A file under the private root ("" when there is none)."""
        if self.fc:
            r = self.host(f"sudo -n cat -- {shlex.quote(path)} 2>/dev/null || true")
            return r.stdout
        try:
            return Path(path).read_text(encoding="utf-8")
        except FileNotFoundError:
            return ""

    def state_dir(self) -> str:
        return self.run.identity.state_dir if self.fc else self.run.target.state_dir

    # -- the controls -----------------------------------------------------------------

    @contextmanager
    def control(self, name: str) -> Iterator[None]:
        """Run a control, recording whether it passed."""
        self.controls[name] = "did not finish"
        try:
            yield
        except BaseException as e:
            first = (str(e).strip().splitlines() or [type(e).__name__])[0]
            self.controls[name] = f"failed: {first[:200]}"
            raise
        self.controls[name] = P.PASSED

    def wait_clis(self, timeout: float = 120, people_: bool = True) -> None:
        """Until the CLI entry's and (people_) alice's CLIs list through the
        server (the CLI enrols again when the server's users changed)."""
        deadline = time.monotonic() + timeout
        for what, cli in (("the CLI entry", self.L.cli),
                          ("alice", (self.alice.cli if self.users and people_ else None))):
            if cli is None:
                continue
            while cli("list", timeout=30).returncode != 0:
                if time.monotonic() > deadline:
                    pytest.fail(f"{what}'s CLI does not list through the restarted server")
                time.sleep(2)

    def restart(self, config: Optional[str] = None, while_stopped: Optional[Callable[[], None]] = None,
                people_: bool = True) -> None:
        """The server stopped and started the way its suite does it (its
        length measured: restart_seconds keeps the slowest)."""
        began = time.monotonic()
        self.M.restart_server(self.run, config=config, while_stopped=while_stopped)
        self.wait_clis(people_=people_)
        self.restart_seconds = max(self.restart_seconds, time.monotonic() - began)

    def config_text(self) -> str:
        path = self.run.identity.config
        if self.fc:
            r = self.host(f"sudo -n cat -- {path!r}")
            assert r.returncode == 0, f"reading the server's config: {r.stderr.strip()[-300:]}"
            return r.stdout
        return Path(path).read_text(encoding="utf-8")

    def write_root_file(self, path: str, text: str) -> None:
        root = self.run.target.private_root
        if self.fc:
            w = self.host(SID.write_new_file_command(path, text, root))
            assert w.returncode == 0 and "WROTE" in w.stdout, f"writing {path}: {w.stdout} {w.stderr}"
        else:
            from fixtures import serverid_mac as SM

            SM.write_new_file(path, text, root)

    def remove_root_file(self, path: str) -> None:
        root = self.run.target.private_root
        if self.fc:
            r = self.host(SID.remove_file_command(path, root))
            assert r.returncode == 0, f"removing {path}: {r.stderr.strip()[-300:]}"
        else:
            from fixtures import serverid_mac as SM

            SM.remove_file(path, root)

    def edited_running(self, edited: str) -> bool:
        """Whether the server running now verifies as started with the
        config edited (the run's identity then made that one's)."""
        if self.fc:
            exp = self.M.expect_for(self.run, edited)
            try:
                got = SID.fetch(self.run.server.ssh_run, self.run.target.pid_source, exp)
            except ValueError:
                return False
            self.run.identity, self.run.expect = got, exp
            return True
        got = self.M.running_server(self.run)
        if got is None or got.config != os.path.realpath(edited):
            return False
        self.run.identity, self.run.binaries = got, (got.exe,)
        self.run.expect = dataclasses.replace(self.run.expect, binary=got.exe, config=got.config)
        return True

    @contextmanager
    def server_on(self, text: str, label: str, linked: bool = True, keep_marker: bool = False) -> Iterator[str]:
        """The server restarted on a copy of its config (text, a new file
        under the private root), and back on its own config afterwards
        (whether or not the copy came up), the copy removed only once the
        server running is verified as the one on its own config (a way back
        that fails keeps it: a server still on the copy is verified and
        stopped by it). linked=False:
        the copy names no account service, so the identity checks of that
        phase do not ask for the link; they ask for it again once the
        server is back.

        keep_marker: the copy has no user list, and a start with none
        removes the users-upgrade marker, after which the next start with
        one user would give that user every shed with no user. The marker
        must be a done one (else nothing is restarted); its bytes are kept
        (also as a file under the private root, for a hand repair) and put
        back first thing on the way out, whatever ended the phase (a
        failure, an interrupt), while the copy still runs (it reads the
        marker only at its start) and before any start of the server's own
        config, by either way back. A put-back that fails stops there:
        nothing is started, the server stays on the copy (which harms
        nothing) and the copy of its config is kept. Once back, the marker
        must hold the same bytes."""
        root = self.run.target.private_root
        edited = SID.private_config_path(root, f"pubrules-{label}-{uuid.uuid4().hex[:6]}")
        original, old_pid = self.run.identity.config, self.run.identity.pid
        issuer = self.run.expect.directory_url
        marker_path, marker, kept_copy = "", "", ""
        if keep_marker:
            try:
                marker_path = P.upgrade_marker_path(self.state_dir(), root)
            except ValueError as e:
                pytest.fail(f"not restarting without a user list: {e}")
            marker = self.read_root_file(marker_path)
            problem = P.done_marker_problem(marker)
            if problem:
                pytest.fail(f"not restarting without a user list: {problem} ({marker_path})")
            kept_copy = os.path.join(root, f"pubrules-users-upgrade-{uuid.uuid4().hex[:6]}.json")
            self.write_root_file(kept_copy, marker)

        def put_back() -> None:
            if not keep_marker:
                return
            now = self.read_root_file(marker_path)
            if now == marker:
                return
            if now:
                raise AssertionError(f"the users-upgrade marker {marker_path} changed while the server ran without "
                                     f"a user list; the original is kept at {kept_copy}")
            self.write_root_file(marker_path, marker)
            if self.read_root_file(marker_path) != marker:
                raise AssertionError(f"the users-upgrade marker {marker_path} was not put back; not starting the "
                                     f"server's own config (the original is kept at {kept_copy})")

        self.write_root_file(edited, text)
        try:
            if not linked:
                self.run.expect = dataclasses.replace(self.run.expect, directory_url=None)
            self.restart(config=edited, people_=linked)
            yield edited
        finally:
            # The marker first, before any way back can start the server's
            # own config (the suites' restarts start it in a finally).
            put_back()
            try:
                if self.edited_running(edited):
                    self.M.restart_server(self.run, config=original)
                elif self.fc:
                    self.M.restore_server(self.run, original, edited, old_pid)
                else:
                    self.M.restore_server(self.run)
            except BaseException:
                print(f"server_on({label}): the way back did not finish; the edited config {edited} is kept "
                      f"(a server still on it is verified and stopped by it)")
                raise
            finally:
                self.run.expect = dataclasses.replace(self.run.expect, directory_url=issuer)
            # The edited config goes only once the server running is verified
            # as the one on the original config: before that, a server still
            # on the copy needs it to be verified and stopped.
            back = self.M.verified(self.run)
            if os.path.normpath(back.config) != os.path.normpath(original):
                pytest.fail(f"server_on({label}): the server verified now runs {back.config}, not {original}; the "
                            f"edited config {edited} is kept")
            self.remove_root_file(edited)
            self.wait_clis()
            if keep_marker:
                now = self.read_root_file(marker_path)
                assert now == marker, (f"the users-upgrade marker {marker_path} is not the bytes it held before the "
                                       f"start without a user list (now {now!r}); the original is kept at {kept_copy}")
                self.remove_root_file(kept_copy)


# --- the world -------------------------------------------------------------------------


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


def relink(w: World) -> None:
    """The server linked afresh: the server stopped (after its suite's own
    checks, the launcher's among them), then, while it is stopped, nothing
    published at the service and no outage (an outage a killed run left
    fails enrolment: it is cleared, and must be gone, before the enrolment
    is removed), its enrolment removed (under the private root only) and
    the server enrolled again (a new client id: the kept copy, bound to
    the old one, is not used); then it is started."""
    L = w.L
    try:
        path = P.enrolment_path(w.state_dir(), w.run.target.private_root)
    except ValueError as e:
        pytest.fail(f"not relinking: {e}")
    got: list[str] = []

    def while_stopped() -> None:
        if L.service.outage():
            print("relink: an outage was left at the service (a killed run); clearing it")
        L.service.clear()
        if L.service.outage():
            pytest.fail("the service's outage could not be cleared; the enrolment is kept")
        w.remove_root_file(path)
        try:
            got.append(P.enrol(L.server, L.service, replacing=L.client_id))
        except P.ServiceError as e:
            pytest.fail(f"enrolling the stopped server again: {e}")

    w.restart(while_stopped=while_stopped)
    if not got:
        pytest.fail("the server was not enrolled again")
    L.client_id = got[0]
    w.refresh()
    problems = P.linked_problems(w.status(), L.settings, L.client_id)
    assert not problems, "after the relink: " + "; ".join(problems)
    w.wait_rules(state="none", accepted=0, in_force=0, received=False)
    print(f"relinked as {L.client_id}")


@pytest.fixture(scope="session")
def control_results() -> dict:
    """K1's and K2's outcomes, per backend, for the whole session."""
    return {}


def resolve4(w: World, host: str) -> Optional[str]:
    if w.fc:
        return G.parse_getent_v4(w.host(f"getent ahostsv4 {shlex.quote(host)}").stdout)
    return w.M._resolve4(host)


@pytest.fixture(scope="module")
def world(linked, control_results) -> Iterator[World]:
    from fixtures.identity import users_environment

    backend = linked.server.backend
    if backend == "fc":
        import test_network_gated as M
    else:
        import test_network_gated_vz as M
    run = SR.build_run(M, linked.server.target, linked.server.expect)
    raw_server = run.server
    run.server = Acting(raw_server)
    run.variables.setdefault("ghapi", BUILTIN_HOST)
    w = World(backend=backend, L=linked, run=run, controls=control_results.setdefault(backend, {}))
    if "GHAPI4" not in run.variables:
        addr = resolve4(w, BUILTIN_HOST)
        if addr:
            run.variables["GHAPI4"] = addr
    missing = [v for v in NEEDED_VARIABLES if not run.variables.get(v)]
    if missing:
        pytest.fail(f"the run lacks {missing}: a configured run does not skip the cases that need them "
                    "(see the gated suite's host settings)")
    with ExitStack() as stack:
        relink(w)
        w.users = stack.enter_context(users_environment(backend, raw_server, reconfigure=False, image=w.image,
                                                        source="directory"))

        def cleanup() -> None:
            failed = w.delete_all()
            if failed:
                pytest.fail("sheds the module could not delete: " + "; ".join(failed))

        def controls_held() -> None:
            if w.pending and w.controls.get("K2") != P.PASSED:
                pytest.fail(f"control failed: K2 {w.controls.get('K2') or 'did not run'}; "
                            f"{', '.join(w.pending)} ran before it and do not count")

        open_name = stack.enter_context(SR.open_shed(M, run))
        tw = stack.enter_context(SR.tripwire(M, run, open_name))
        SR.prove_tripwires(M, run, tw, open_name)
        stack.callback(cleanup)
        stack.callback(controls_held)
        yield w


@pytest.fixture(autouse=True)
def counted(request):
    """A V-case runs only once every control before it passed; one that
    runs before K2 is noted, and counts only if K2 then passes (the
    world's teardown)."""
    case = request.node.originalname
    if not case.startswith("test_v") or case == V12_VERDICT:
        return
    w = request.getfixturevalue("world")
    needed = P.controls_needed(ORDER, case)
    problem = P.control_problem(w.controls, needed)
    if problem:
        pytest.fail(problem)
    if "K2" not in needed:
        w.pending.append(case)


# V12's verdict, a case of its own after K2: it fails (not errors) when K2
# did not pass, so V12 never reads as a pass beside a failed control.
V12_VERDICT = "test_v12_counts_once_k2_passed"


def new_name(role: str) -> str:
    return f"itest-pr-{role}-{uuid.uuid4().hex[:6]}"


# --- the cases -----------------------------------------------------------------------------


def test_pubrules_smoke(world):
    """The fresh link: the pull states the build's version (1), accepted 0,
    in force 0; the status shows the link, the itest people and no rules."""
    L = world.L
    offset = L.service.log_size()
    world.refresh()
    pulls = L.service.wait_pull(offset, L.client_id)
    problem = P.headers_problem(pulls, (P.STATED_VERSION, 0, 0))
    assert problem is None, problem

    status = world.status()
    text = L.cli("users", "status")
    assert text.returncode == 0, f"`shed users status` (exit {text.returncode}): {text.stderr.strip()[-800:]}"
    try:
        ppl = P.itest_people()
    except ValueError as e:
        pytest.fail(str(e))
    served = json.loads(L.service.read(L.settings.file(P.USERS_FILE)))
    assert served == ppl, (
        f"the service does not serve the itest people of {os.environ.get('SHED_ITEST_USERS_DIR') or 'the default keys'}: "
        f"run `python -m fixtures.pubrules people --backend {L.server.backend}`")
    problems = (P.linked_problems(status, L.settings, L.client_id) + P.people_problems(status, ppl)
                + P.rules_shown_problems(status, text.stdout))
    assert not problems, "; ".join(problems)


def test_k1_nothing_published_refuses_the_host(world):
    """K1 (control): nothing published, a person's gated shed with the
    operator's `bypass` set reaches its own host and is refused the host V1
    allows (its open-shed control reaches it). The shed is kept, stopped,
    for V12 and V13's starts. Every V-case needs it passed."""
    w = world
    with w.control("K1"):
        w.wait_rules(state="none", received=False)
        name = new_name("k1")
        w.create(w.alice, name, "gated", (BYPASS,))
        w.named["k1"] = name
        w.check(name, works("k1-web", "web"))
        w.check(name, refused_by_gate("k1-unlisted", "unlisted", "UNL4"))
        w.stop(name)


def test_v12_settings_unknown_marker(world):
    """V12: a server whose kept copy holds no version-1 rules is served a
    member it refuses: the status shows rules_refused and the marker; a
    person's create and start are 503 NETWORK_SETTINGS_UNKNOWN. The server
    is then restarted while the service answers nothing (its outage file
    written with the server stopped), so no pull can write the marker
    again: the marker read at start alone refuses both, and no pull
    succeeded. Then the outage ends, a good document lets them through and
    the marker is gone. The create that passes is alice's main shed (the
    organisation's defaults)."""
    w = world
    k1 = w.named.get("k1")
    assert k1, "K1's shed is missing"
    w.wait_rules(state="none", received=False, accepted=0)
    # A good pull (nothing published): the list's trust runs from now. The
    # refused pull and the outage renew nothing, and a good pull later
    # would remove the marker (undoing the case), so the trust left is
    # checked against the restart phase as measured before it begins.
    trust_from = time.monotonic()
    w.refresh()
    w.revision += 1
    w.svc.write_member(P.refused_member(w.revision))
    w.refresh(ok=False)
    w.wait_rules(refused=P.REFUSED_ENTRY_CODE, marker=P.REFUSED_ENTRY_CODE, received=True, accepted=0)

    def unknown(when: str) -> None:
        name = new_name("v12x")
        w.refusal(w.api_create(w.alice, name), 503, "NETWORK_SETTINGS_UNKNOWN", f"alice's create {when}")
        assert w.record(name) is None, f"the refused create made {name}"
        w.refusal(w.api_start(w.alice, k1), 503, "NETWORK_SETTINGS_UNKNOWN", f"alice's start {when}")
        assert (w.record(k1) or {}).get("status") != "running", f"{k1} started {when}"

    began = time.monotonic()
    unknown("under the marker")
    unknown_seconds = time.monotonic() - began
    # The phase: a restart, a status wait, the refusals again, a log read
    # and a status wait; measured as the run's slowest restart and this
    # case's refusals, doubled, plus a minute for the waits.
    need = 2 * (w.restart_seconds + unknown_seconds) + 60
    if not w.restart_seconds:
        pytest.fail("no restart was measured on this run (relink makes one); V12 cannot bound its restart phase")
    problem = P.trust_budget_problem(w.status().get("directory") or {}, time.monotonic() - trust_from, need)
    if problem:
        pytest.fail(f"V12 does not restart the server: {problem}")
    offset: list = []

    def outage_while_stopped() -> None:
        offset.append(w.svc.log_size())
        w.svc.set_outage(True)

    try:
        w.restart(while_stopped=outage_while_stopped)
        assert offset, "the service's outage was not set while the server was stopped"
        w.wait_rules(marker=P.REFUSED_ENTRY_CODE, received=True, refused=None)
        unknown("under the marker after a restart, the service answering nothing")
        pulls = w.svc.pulls_since(offset[0], w.L.client_id)
        assert not pulls, f"the service answered a pull during its outage: {pulls}"
        w.wait_rules(marker=P.REFUSED_ENTRY_CODE, received=True, refused=None)
    finally:
        w.svc.set_outage(False)

    rev = w.apply({TEAM: P.allow(w.run.hosts["unlisted"])})
    w.wait_rules(state="in_force", accepted=rev, in_force=rev, marker="", refused="")
    status, body = w.api_start(w.alice, k1)
    assert status == 200, f"alice's start of {k1} with the good document: HTTP {status} {body}"
    w.stop(k1)
    name = new_name("main")
    rec = w.create(w.alice, name)
    w.named["main"] = name
    assert rec.get("network_profile") == "gated", rec
    w.v12_passed = True


def _origin_sets(w: World) -> list[dict]:
    r = w.L.cli("--json", "network", "rules", timeout=60)
    assert r.returncode == 0, r.stderr
    return list(json.loads(r.stdout).get("rule_sets") or [])


def test_k2_removed_org_set_gives_nothing(world):
    """K2 (control): an organisation set named as an operator set that
    allows the host (`bypass-alt`, the operator's allowing web): the shed
    that named it gets the organisation's (unlisted, not web); once the
    organisation removes it, the name gives nothing (neither host, each the
    gate's refusal), never the operator's set of the same name. Every
    V-case after it needs it passed, and V12 counts only once it has."""
    w = world
    with w.control("K2"):
        ops = [s for s in _origin_sets(w) if s.get("name") == G.ALT_RULES and s.get("origin") == "operator"]
        if not ops:
            pytest.fail(f"the server has no operator set {G.ALT_RULES} (python -m fixtures.gated rule-sets)")
        unlisted = w.run.hosts["unlisted"]
        w.apply({TEAM: P.allow(unlisted), G.ALT_RULES: P.allow(unlisted)})
        name = new_name("k2")
        rec = w.create(w.alice, name, "gated", (G.ALT_RULES,))
        assert rec.get("network_rules_organization") == [G.ALT_RULES], rec
        w.check(name, reaches("k2-unlisted", "unlisted", "UNL4"))
        w.check(name, refused_by_gate("k2-web", "web", "EX4"))
        w.apply({TEAM: P.allow(unlisted)})
        w.check(name, refused_by_gate("k2-web", "web", "EX4"))
        w.check(name, refused_by_gate("k2-unlisted-gone", "unlisted", "UNL4"))
        assert G.ALT_RULES in (w.show(name).get("missing_rule_sets") or []), w.show(name)
        w.delete(name)


def test_v12_counts_once_k2_passed(world):
    """V12's verdict: V12 runs before K2 (it needs a server that has
    received nothing), so its pass counts only once K2 has passed. This
    case, after K2, fails when K2 failed, did not finish or did not run,
    and when V12 did not run to its end in this session; select it with
    V12 (`-k v12` does) to read V12's result."""
    w = world
    problem = P.control_problem(w.controls, ("K1", "K2"))
    if problem:
        pytest.fail(f"V12 does not count: {problem}")
    if not w.v12_passed:
        pytest.fail("V12 did not run to its end in this session")


def test_v1_published_set_allows_its_host_only(world):
    """V1: the organisation's set allows its host and nothing else: the
    operator's host is refused and every tripwire on every host address
    is refused and hears nothing."""
    w = world
    rev = w.apply({TEAM: P.allow(w.run.hosts["unlisted"])})
    name = w.main()
    w.check(name, works("v1-unlisted", "unlisted"))
    w.check(name, refused_by_gate("v1-web", "web", "EX4"))
    problems = w.trip_problems(name)
    assert not problems, "\n".join(problems)
    w.headers_after_refresh((P.STATED_VERSION, rev, rev))


def test_v3_removed_set_no_builtin_fallback(world):
    """V3: an organisation set with a built-in's name (github) wins at
    create; removed, it leaves the shed nothing: the built-in's host is
    refused too (no fallback), each refusal the gate's."""
    w = world
    builtin = [s for s in _origin_sets(w) if s.get("name") == BUILTIN_NAME and s.get("built_in")]
    if not builtin or not any(e.get("host") == BUILTIN_HOST for e in builtin[0].get("allow") or []):
        pytest.fail(f"the server's built-in {BUILTIN_NAME} set does not allow {BUILTIN_HOST} (replaced?)")
    unlisted = w.run.hosts["unlisted"]
    w.apply({TEAM: P.allow(unlisted), BUILTIN_NAME: P.allow(unlisted)})
    name = new_name("v3")
    rec = w.create(w.alice, name, "gated", (BUILTIN_NAME,))
    assert rec.get("network_rules_organization") == [BUILTIN_NAME], rec
    w.check(name, reaches("v3-unlisted", "unlisted", "UNL4"))
    w.check(name, refused_by_gate("v3-ghapi", "ghapi", "GHAPI4"))
    w.apply({TEAM: P.allow(unlisted)})
    w.check(name, refused_by_gate("v3-unlisted-gone", "unlisted", "UNL4"))
    w.check(name, refused_by_gate("v3-ghapi", "ghapi", "GHAPI4"))
    assert BUILTIN_NAME in (w.show(name).get("missing_rule_sets") or []), w.show(name)
    w.delete(name)


def _progress(w: World, name: str, path: str, rc_path: str, what: str) -> None:
    a = w.M.file_size(w.run, name, path)
    time.sleep(3)
    b = w.M.file_size(w.run, name, path)
    assert b > a, f"{what} does not move ({a} -> {b} bytes): {w.M.read_file(w.run, name, rc_path).strip()!r}"


def _guest_download(w: World, name: str) -> list:
    """The download's connections in the shed's own socket table that are
    still established (by its local port range, G.DROP_LOCAL_PORTS)."""
    r = w.run.server.exec(name, ["bash", "-c", G.HOST_FLOWS_COMMAND], timeout=30)
    assert r.returncode == 0, f"ss in {name}: rc {r.returncode}, {r.stderr.strip()[-300:]!r}"
    return P.established_in(G.parse_flows(r.stdout), G.DROP_LOCAL_PORTS)


def test_v2_removed_host_closes_open_connection(world):
    """V2: a slow download admitted by the organisation's set; the host is
    removed from the set and the server refreshed, no restart: the gate
    closes the connection as revoked within REVOKE_WITHIN of the new
    revision's move to in force (bounded by reads of the status before and
    after it; an unbounded result fails as inconclusive), the cut is seen
    where the connection reaches the shed, the original download ends with
    an error, and the host is allowed no more.

    The rule for the download's own end (the V2 ruling, both backends): it
    is not held to the window. What the gate had already handed to the shed
    before the revoke (megabytes at a 100K read rate) sits in the shed's
    receive buffer, and curl drains it before it sees the close; the gated
    suites record the same of their dropped set. So the window is held at
    the gate's revoke line, and the cut is read where bytes would still
    move toward the shed:
    - [fc] on the host: the gate's socket to the shed (the download's local
      ports, G.DROP_LOCAL_PORTS) carries no more bytes right after the
      revoke and again 5 s later (test_network_gated.py's evidence);
    - [vz] in the shed: the helper has no host socket to the shed (its TCP
      is a gVisor endpoint, internal/vznet/guestconn.go), so there is no
      queue on the host to read. The revoke kills the pair, which resets
      the guest's side (gate pair.kill, guestConn.Reset: the endpoint's
      Abort, an RST) before the revoked close line is written; a socket
      that has taken the RST accepts nothing more. So the download's socket
      in the shed must leave ESTABLISHED (within 15 s) and stay out of it
      5 s later (test_network_gated_vz.py's dropped-set evidence).
    Then the download must end with an error, after the host's removal
    (its end judged as an interval: pubrules.download_exit_problem), within
    300 s."""
    w = world
    unlisted, dl = w.run.hosts["unlisted"], w.run.hosts["download"]
    w.apply({TEAM: P.allow(unlisted, dl)})
    name = w.main()
    pid_before = w.run.identity.pid
    end_file = "/var/tmp/v2.end"
    # The download leaves the shed from its own port range, so its
    # connection can be told apart: at the gate's socket on the Firecracker
    # host, and in the shed's socket table (both as the gated suites'
    # dropped set).
    ports = f"--local-port {G.DROP_LOCAL_PORTS[0]}-{G.DROP_LOCAL_PORTS[1]} "
    w.M.start_detached(w.run, name, f"rm -f {end_file}; curl -sS -o /var/tmp/v2.bin {ports}--limit-rate 100K "
                                    f"{w.run.variables['URL_download']} 2>/var/tmp/v2.err; "
                                    f"echo $? $(date +%s.%N) > {end_file}")
    time.sleep(3)
    _progress(w, name, "/var/tmp/v2.bin", end_file, "the download")
    shed_ip = None
    if w.fc:
        shed_ip = (w.record(name) or {}).get("ip_address")
        assert shed_ip, f"{name} has no address in its record"
        assert [f for f in w.M.gate_flows(w.run, shed_ip, G.DROP_LOCAL_PORTS) if f.state == "ESTAB" and f.carrying()], \
            f"the download's connection is not seen at the gate before the change ({shed_ip}, ports {G.DROP_LOCAL_PORTS})"
    else:
        assert _guest_download(w, name), \
            f"the download's connection is not established in {name} before the change (ports {G.DROP_LOCAL_PORTS})"
    offset, unc = w.M.shed_clock(w.run, name)
    after = w.now()
    rev = w.publish({TEAM: P.allow(unlisted)})
    w.refresh()
    lo, hi = w.wait_in_force_bounded(rev, after)
    w.wait_rules(accepted=rev, in_force=rev)
    by = hi + G.REVOKE_WITHIN
    deadline = time.monotonic() + 30
    while True:
        problem, line = G.revoke_problem(w.log_lines(name), dl, after, by)
        if line is not None or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert problem is None, problem
    problem = P.revoke_deadline_problem(G.line_time(line), lo, hi, G.REVOKE_WITHIN)
    assert problem is None, problem
    # The cut, where bytes would still move toward the shed (the docstring's
    # rule): [fc] the gate's socket to the shed carries none; [vz] the
    # shed's own socket was reset. Read right after the revoke, then 5 s
    # later.
    for when, wait in (("after the revoke", 5 if w.fc else 15), ("5 s later", 5)):
        deadline = time.monotonic() + wait
        while True:
            if w.fc:
                left = [f for f in w.M.gate_flows(w.run, shed_ip, G.DROP_LOCAL_PORTS) if f.carrying()]
            else:
                left = _guest_download(w, name)
            if not left or time.monotonic() >= deadline:
                break
            time.sleep(0.5 if w.fc else 1)
        where = "at the gate" if w.fc else f"in {name} (the helper did not reset it)"
        assert not left, f"the revoked download is still open {where} {when}: {left}"
        if when == "after the revoke":
            time.sleep(5)
    ended = _wait_shed_file(w, name, end_file, 300)
    problem = P.download_exit_problem(ended, offset, unc, after, lo, hi, float("inf"))
    print(f"V2 [{w.backend}]: revoked at the gate {G.line_time(line):.3f} (in force between {lo:.3f} and {hi:.3f}); "
          f"the download's curl ended {ended!r}")
    assert problem is None, f"{problem}: {w.M.read_file(w.run, name, '/var/tmp/v2.err').strip()[-300:]!r}"
    w.check(name, refused("v2-dl", "download"))
    assert w.M.verified(w.run).pid == pid_before, "the server was restarted"


def _wait_shed_file(w: World, name: str, path: str, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    while True:
        got = w.M.read_file(w.run, name, path).strip()
        if got or time.monotonic() > deadline:
            return got
        time.sleep(1)


def test_v4_defaults(world):
    """V4: a person's create naming no mode gets the published default_mode
    and default_rule_sets (gated, [team]; then none)."""
    w = world
    w.apply({TEAM: P.allow(w.run.hosts["unlisted"])})
    name = new_name("v4")
    rec = w.create(w.alice, name)
    assert rec.get("network_profile") == "gated", rec
    assert rec.get("network_rules_organization") == [TEAM] and not rec.get("network_rules"), rec
    w.delete(name)
    w.apply({TEAM: P.allow(w.run.hosts["unlisted"])}, people(default_mode="none"))
    name = new_name("v4n")
    rec = w.create(w.alice, name)
    assert rec.get("network_profile") == "none", rec
    w.delete(name)


def test_v5_refusals(world):
    """V5: a mode not in `modes` is 403 NETWORK_MODE_NOT_ALLOWED; a
    built-in's name under published_rule_sets_only is 403
    NETWORK_RULES_NOT_ALLOWED; neither makes a shed. Control: the same
    built-in name is admitted without published_rule_sets_only."""
    w = world
    w.apply({TEAM: P.allow(w.run.hosts["unlisted"])}, people(published_only=True))
    name = new_name("v5o")
    w.refusal(w.api_create(w.alice, name, "open"), 403, "NETWORK_MODE_NOT_ALLOWED", "an open create")
    assert w.record(name) is None, f"the refused create made {name}"
    name = new_name("v5b")
    w.refusal(w.api_create(w.alice, name, "gated", [BUILTIN_NAME]), 403, "NETWORK_RULES_NOT_ALLOWED",
              "a built-in's name under published_rule_sets_only")
    assert w.record(name) is None, f"the refused create made {name}"
    w.apply({TEAM: P.allow(w.run.hosts["unlisted"])})
    name = new_name("v5c")
    status, body = w.api_create(w.alice, name, "gated", [BUILTIN_NAME])
    assert status == 201, f"the control: a built-in's name without published_rule_sets_only: HTTP {status} {body}"
    w.delete(name)


def test_v6_outside_settings(world):
    """V6: a stopped shed outside the new settings is 409
    NETWORK_OUTSIDE_SETTINGS on the API start and the SSH wake and its
    record says so; back inside, it starts. Assigning a stopped open shed
    with no user to a person is 409 NETWORK_OUTSIDE_SETTINGS, a running
    gated one 409 SHED_NOT_STOPPED (ruling B4), and a stopped none one is
    assigned (the control). The sheds with no user are made on the server
    restarted without its account service and user list (a copy of its
    config under the private root); the users-upgrade marker, which that
    start removes, is kept byte for byte and put back before the server
    starts on its own config again, so nothing is given to the local
    admin (asserted: the bytes before and after, and no user on the three
    sheds)."""
    w = world
    unlisted = w.run.hosts["unlisted"]
    w.apply({TEAM: P.allow(unlisted)})
    name = new_name("v6")
    w.create(w.alice, name)
    w.stop(name)
    w.apply({TEAM: P.allow(unlisted)}, people(modes=("none",), default_mode="none", default_rule_sets=()))
    w.refusal(w.api_start(w.alice, name), 409, "NETWORK_OUTSIDE_SETTINGS", "alice's start outside the settings")
    rec = w.record(name)
    assert rec and rec.get("network_outside_settings") is True and rec.get("status") != "running", rec
    r = w.alice.ssh(name, "true", timeout=120)
    assert r.returncode != 0 and WAKE_FAILED in r.stderr and WAKE_OUTSIDE in r.stderr, \
        f"the SSH wake outside the settings: exit {r.returncode}: {r.stderr.strip()[-400:]}"
    assert (w.record(name) or {}).get("status") != "running", "the SSH wake started it"
    w.apply({TEAM: P.allow(unlisted)})
    status, body = w.api_start(w.alice, name)
    assert status == 200, f"the control: alice's start back inside the settings: HTTP {status} {body}"
    w.delete(name)

    spare, hot, quiet = new_name("v6s"), new_name("v6h"), new_name("v6q")
    marker_path = P.upgrade_marker_path(w.state_dir(), w.run.target.private_root)
    marker_before = w.read_root_file(marker_path)
    with w.server_on(P.without_directory(w.config_text()), "nousers", linked=False, keep_marker=True):
        w.create(None, spare, "open", extra=("--mounts", "none"))
        w.create(None, hot, "gated", (BYPASS,))
        w.create(None, quiet, "none", extra=("--mounts", "none"))
        w.stop(spare)
        w.stop(quiet)
    assert w.read_root_file(marker_path) == marker_before, "the users-upgrade marker changed"
    for n in (spare, hot, quiet):
        rec = w.record(n)
        assert rec and not rec.get("user"), f"{n} has a user (the users-upgrade step ran again?): {rec}"
    w.ensure_running(hot)
    alice = w.alice.user
    w.refusal(w.api(None, "POST", f"/api/sheds/{spare}/assign", {"user": alice}), 409, "NETWORK_OUTSIDE_SETTINGS",
              "assigning a stopped open shed to a person")
    w.refusal(w.api(None, "POST", f"/api/sheds/{hot}/assign", {"user": alice}), 409, "SHED_NOT_STOPPED",
              "assigning a running gated shed to a person")
    status, body = w.api(None, "POST", f"/api/sheds/{quiet}/assign", {"user": alice})
    assert status == 200, f"the control: assigning a stopped none shed to alice: HTTP {status} {body}"
    for n in (spare, hot, quiet):
        w.delete(n)


def test_v7_trust_end(world):
    """V7: the service fails every lookup until the list's trust ends: the
    organisation's host is refused without a restart, alice's create and
    start are refused before admission (ruling B10: the server's TLS alert
    refusing her certificate, or 401; anything else is inconclusive and
    fails) and change nothing, and the status shows the trust end at the
    kept revision. Nobody may enter alice's shed while her list is not
    trusted, so the host is probed by a loop started in it before (each run
    timed on the shed's clock): every run between the trust end (plus
    REVOKE_WITHIN) and the outage's end is refused, each with the gate's
    deny line for the host (not_in_rules) inside it; runs before the
    outage and after the list's return reach it."""
    w = world
    rev = w.apply({TEAM: P.allow(w.run.hosts["unlisted"])})
    name = w.main()
    k1 = w.named["k1"]
    w.check(name, reaches("v7-unlisted", "unlisted", "UNL4"))
    loop_out = "/var/tmp/v7loop.out"
    p = reaches("v7-loop", "unlisted", "UNL4")
    argv = p.resolve(w.run.variables)
    w.M.start_detached(w.run, name, f"PROBE_TIMEOUT=4 bash {G.LOOP_PATH} {TRUST_END_TIMEOUT + 300} {loop_out} "
                                    f"{p.kind} " + " ".join(shlex.quote(a) for a in argv))
    deadline = time.monotonic() + 30
    while not [r for r in G.parse_loop(w.M.read_file(w.run, name, loop_out)) if r.code == 0] \
            and time.monotonic() < deadline:
        time.sleep(1)
    offset, unc = w.M.shed_clock(w.run, name)
    pid_before = w.run.identity.pid
    k1_before = (w.record(k1) or {}).get("status")
    outage = w.now()
    try:
        w.svc.set_outage(True)
        w.wait_rules(timeout=TRUST_END_TIMEOUT, marker="trust_ended", accepted=rev, received=True, refused=None)
        ended = w.now()
        made = new_name("v7x")
        for what, got in (("create", w.api_create(w.alice, made)), ("start", w.api_start(w.alice, k1))):
            problem = P.refused_before_admission_problem(got[0])
            assert problem is None, f"alice's {what} after the trust end: {problem} {got[1]}"
        assert w.record(made) is None, f"the refused create made {made}"
        assert (w.record(k1) or {}).get("status") == k1_before, f"the refused start changed {k1}: {w.record(k1)}"
        time.sleep(15)
        assert w.M.verified(w.run).pid == pid_before, "the server was restarted"
        cleared = w.now()
    finally:
        w.svc.set_outage(False)
    w.refresh()
    w.wait_rules(state="in_force", accepted=rev, in_force=rev, marker="")
    back = w.now()
    w.wait_clis()
    time.sleep(15)
    rows = G.parse_loop(w.M.read_file(w.run, name, loop_out))
    w.run.server.exec(name, ["bash", "-c", "pkill -f shedloop.sh || true"])
    host = [(r.start - offset, r.finish - offset, r) for r in rows]
    before = [r for s0, s1, r in host if s1 + unc < outage]
    window = [(s0, s1, r) for s0, s1, r in host if s0 - unc > ended + G.REVOKE_WITHIN and s1 + unc < cleared]
    after = [r for s0, s1, r in host if s0 - unc > back + G.REVOKE_WITHIN]
    assert [r for r in before if r.code == 0], f"the loop never reached the host before the outage: {rows[:5]}"
    assert window, f"no loop run between the trust end and the outage's end: {rows[-10:]}"
    leaked = [r for _, _, r in window if r.code != 1 or "RESULT refused" not in r.line]
    assert not leaked, f"runs after the trust end that were not refused: {leaked[:5]}"
    doc = w.M.gate_log(w.run, name, since=ended, limit=10000)
    lines = G.log_lines(doc)
    assert len(lines) < 10000, "inconclusive: the gate's log for the window was cut at 10000 lines"
    unowned = P.unattributed_rows(window, lines, w.run.hosts["unlisted"], *NOT_IN_RULES, unc)
    assert not unowned, (f"{len(unowned)} of {len(window)} refused runs have no gate deny "
                         f"({'/'.join(NOT_IN_RULES)}) for the host inside them: {unowned[:3]}")
    assert [r for r in after if r.code == 0], f"no run reached the host after the list returned: {after[:5]}"
    w.check(name, reaches("v7-unlisted-back", "unlisted", "UNL4"))


def test_v8_terminating_set_without_ca(world):
    """V8: a running shed whose set now terminates a host (an entry with
    paths) and has no CA: the host is refused (`no_ca`) and the network
    view shows `ca_missing`; after a restart of the shed it is allowed on
    the right path only (a wrong path: `path_refused`)."""
    w = world
    unlisted, web = w.run.hosts["unlisted"], w.run.hosts["web"]
    w.apply({TEAM: P.allow(unlisted)})
    name = w.main()
    w.stop(name)
    w.start(name)
    w.apply({TEAM: {"allow": [{"host": unlisted}, {"host": web, "paths": ["/"]}]}})
    since = w.now()
    w.check(name, refused("v8-web-noca", "web"), gate_evidence=False)
    assert w.wait_deny(name, web, "no_ca", since), f"no no_ca deny line for {web} in {name}'s gate log"
    assert w.show(name).get("ca_missing") is True, w.show(name)
    w.stop(name)
    w.start(name)
    assert not w.show(name).get("ca_missing"), w.show(name)
    w.check(name, works("v8-web-root", "web", "/"))
    since = w.now()
    w.check(name, refused("v8-web-other", "web", "/not-allowed"), gate_evidence=False)
    assert w.wait_deny(name, web, "path_refused", since), f"no path_refused deny line for {web} in {name}'s gate log"


def test_v9_operator_audit_does_not_admit_a_person(world):
    """V9: with the operator's audit on (network.gate.audit, a copy of the
    config), a host removed from a published set stays refused for a
    person's shed. Control: the CLI entry's gated shed of the operator's
    set reaches a host outside it (the audit admits it)."""
    w = world
    unlisted = w.run.hosts["unlisted"]
    with w.server_on(P.with_gate_audit(w.config_text()), "audit"):
        op = new_name("v9op")
        w.create(None, op, "gated", (G.ALT_RULES,))
        # Under the operator's audit the gate lets a host outside the set
        # through and logs it as would_deny (no allow line): that line, and
        # no deny, is the evidence that the audit admitted it.
        since = w.now()
        w.check(op, works("v9-op-unlisted", "unlisted"), gate_evidence=False)
        admitted = w.wait_verdict(op, unlisted, "would_deny", since, protocols=("tls",))
        assert admitted, f"{op} reached {unlisted}, but its gate logged no would_deny tls line for it (the audit's admission)"
        denied = G.lines_for(w.log_lines(op, since), unlisted, verdict="deny")
        assert not denied, f"the audit admitted {unlisted} to {op}, but its gate also logged deny lines: {denied[:2]}"
        w.apply({TEAM: P.allow(unlisted, w.run.hosts["web"])})
        name = w.main()
        w.check(name, works("v9-web", "web"))
        w.apply({TEAM: P.allow(unlisted)})
        w.check(name, refused("v9-web-gone", "web"))
        w.delete(op)


def _launched(w: World, name: str) -> bool:
    """Server-side evidence that a start of name has passed admission and
    launched: [fc] a firecracker VMM serving it (pubrules.vmm_command);
    [vz] its network helpers, verified against their launch record. Both
    are made with the policy the launch read."""
    if w.fc:
        r = w.host(P.vmm_command(name))
        return r.returncode == 0 and bool(P.parse_vmms(r.stdout))
    try:
        w.M.helpers_of(w.run, name)
        return True
    except (AssertionError, ValueError, OSError, pytest.fail.Exception):
        return False


def test_v10_start_racing_a_revision(world):
    """V10: a revision published and refreshed while a start is under way,
    once the server shows the start launched (so its launch read the old
    revision) and before the start ends on the server: the started shed
    ends on the new policy. The overlap is read from the server's own log
    (pubrules.start_overlap_problem): the line the server writes inside
    StartShed, before it returns ('start: shed <name> is running'), must
    come after the publication and after the request line of the refresh
    that accepted the revision. When it does not (the start was done on
    the server first, whatever the CLI's return showed), or the build writes
    no such line, no race was shown and the run fails as inconclusive. (The
    request log is the server's standard output and the in-start line its
    error: the log file must hold both on one descriptor, as both suites'
    launchers do.)"""
    w = world
    unlisted = w.run.hosts["unlisted"]
    w.apply({TEAM: P.allow(unlisted)})
    name = w.main()
    w.stop(name)
    assert not _launched(w, name), f"{name} is stopped, yet launched"
    result: dict = {}

    def start() -> None:
        try:
            r = w.alice.cli("start", name, timeout=CREATE_TIMEOUT)
            result.update(rc=r.returncode, out=(r.stdout + r.stderr).strip()[-600:])
        except BaseException as e:  # noqa: BLE001 - reported by the case
            result.update(rc=None, out=f"{type(e).__name__}: {e}")
        finally:
            result["end"] = time.monotonic()

    t = threading.Thread(target=start, daemon=True)
    t.start()
    try:
        deadline = time.monotonic() + CREATE_TIMEOUT
        while not _launched(w, name):
            if "end" in result or time.monotonic() > deadline:
                pytest.fail(f"no launch of {name} was seen while its start ran: {result}")
            time.sleep(0.2)
        if "end" in result:
            pytest.fail("the start returned before the publication: no race was shown (the start is too fast here)")
        published = w.log_offset()
        rev = w.publish({TEAM: P.allow(w.run.hosts["web"])})
        w.refresh()
    finally:
        t.join(CREATE_TIMEOUT + 30)
    assert not t.is_alive(), "alice's start did not return"
    assert result.get("rc") == 0, f"alice's start: {result}"
    # The in-start line was written before the start answered; a refresh
    # line not written yet would come after it, which shows no race either.
    problem = P.start_overlap_problem(w.log_since(published), name)
    if problem is not None:
        pytest.fail(problem)
    w.wait_rules(accepted=rev, in_force=rev)
    w.M.install_scripts(w.run, name)
    w.check(name, works("v10-web", "web"))
    w.check(name, refused("v10-unlisted", "unlisted"))


def _gate_thaw(w: World, rec: dict) -> str:
    """The frozen gate thawed, or confirmed gone: "gone" when its pid no
    longer runs with its start time; else SIGCONT through the pinned
    command, which must signal it, and it must then not be stopped."""
    pid, start = int(rec["pid"]), int(rec["start"])
    if w.M.process_gone(w.run, pid, start):
        return "gone"
    r = w.host(P.gate_signal_command(rec, w.run.target.gateway, "SIGCONT"))
    if w.M.process_gone(w.run, pid, start):
        return "gone"
    assert r.returncode == 0 and "SIGNALLED" in r.stdout, f"thawing the gate (pid {pid}): {r.stdout} {r.stderr}"
    st = P.proc_state(w.host(f"sudo -n cat /proc/{pid}/stat 2>/dev/null || true").stdout)
    assert st not in ("T", "t"), f"the gate (pid {pid}) is still stopped after its thaw (state {st})"
    return "thawed"


def test_v11_failed_push(world):
    """V11: a push that cannot be acknowledged (plan 047 §5.3, as the gate
    supervisor does it). [fc] the gate is frozen (by its verified record;
    never with a sudo monitor among its ancestors) across a revision: the
    supervisor fails a gate that leaves a push unacknowledged past its
    timeout (about 10 s), closes the gated sheds, stops it and starts a new
    gate, which takes the state. The in-force revision holds at every
    status read that ended before the frozen gate's stop line ("Gate:
    stopped (pid <old>)") in the server's log, and may advance only after
    it: a verifiably stopped gate leaves the gated sheds with no network,
    and the supervisor reports the generation then, before the new gate
    starts (stopLocked, reportDownLocked). The log shows the gated sheds
    closed before that stop, the stop before the new gate's start, and the
    new gate holding the state; the old gate is then confirmed gone (or
    thawed, checked). [vz]
    the shed's helper is frozen: it is ended by its launch record and
    verified gone (ruling B5), the shed has no network, and the in-force
    revision advances only then, with no second publication. Each status
    read is bracketed by two looks at the event; a read spanning it is
    dropped; a held and a handled read are both required."""
    w = world
    unlisted, web = w.run.hosts["unlisted"], w.run.hosts["web"]
    before = w.apply({TEAM: P.allow(unlisted)})
    name = w.main()
    samples: list = []
    if w.fc:
        TNG = w.M
        t = w.run.target
        g = TNG.single_gate(w.run)
        backend_dir = os.path.dirname(os.path.normpath(w.run.identity.instance_dir))
        r = w.host(f"sudo -n cat -- {os.path.join(backend_dir, 'gate.json')!r}")
        assert r.returncode == 0, f"reading the gate record: {r.stderr.strip()[-300:]}"
        rec = json.loads(r.stdout or "{}")
        problem = G.gate_record_problem(rec, g, w.run.identity.name, t.gateway)
        assert problem is None, f"the gate record: {problem}"
        chain = SID.parse_ancestors(w.host(SID.ancestors_command(g.pid)).stdout)
        problems = SID.monitor_problems(chain, g.pid)
        if problems:
            pytest.fail("not freezing the gate: " + "; ".join(problems))
        log_at = w.log_offset()
        frozen = w.host(P.gate_signal_command(rec, t.gateway, "SIGSTOP"))
        assert frozen.returncode == 0 and "SIGNALLED" in frozen.stdout, f"freezing the gate: {frozen.stdout} {frozen.stderr}"
        rep = P.Replacement()
        try:
            after = w.publish({TEAM: P.allow(web)})
            w.refresh()
            w.wait_rules(accepted=after)
            deadline = time.monotonic() + 120
            while True:
                pre = w.log_since(log_at)
                got = w.in_force()
                phase, rep = P.stop_phase(pre, w.log_since(log_at), g.pid)
                if phase:
                    samples.append((phase, got))
                if (phase == "handled" and got == after and rep.running_again >= 0) or time.monotonic() > deadline:
                    break
                time.sleep(1)
        finally:
            how = _gate_thaw(w, rec)
        print(f"V11 [fc]: the frozen gate (pid {g.pid}) is {how}; new gate pid {rep.new_pid}")
        problem = P.replacement_problem(rep)
        assert problem is None, f"{problem}: {w.log_since(log_at)[-2000:]}"
        assert how == "gone", f"the frozen gate (pid {g.pid}) was still running when the supervisor had replaced it"
    else:
        from fixtures import macproc as MP

        TNV = w.M
        _, _, child, _ = TNV.helpers_of(w.run, name)
        problems = SID.monitor_problems(P.mac_ancestry(child.pid, MP.ppids(), MP.executable), child.pid)
        if problems:
            pytest.fail("not freezing the helper: " + "; ".join(problems))
        MP.signal_verified(child, signal.SIGSTOP)
        try:
            after = w.publish({TEAM: P.allow(web)})
            w.refresh()
            deadline = time.monotonic() + 120
            while True:
                pre = MP.gone(child)
                got = w.in_force()
                post = MP.gone(child)
                phase = P.bracket(pre, post)
                if phase:
                    samples.append((phase, got))
                if (phase == "handled" and got == after) or time.monotonic() > deadline:
                    break
                time.sleep(1)
            assert MP.gone(child), "the frozen helper was not ended within 120 s"
        finally:
            if not MP.gone(child) and MP.same(child):
                MP.signal_verified(child, signal.SIGCONT)
                st = subprocess.run(["ps", "-o", "stat=", "-p", str(child.pid)], capture_output=True, text=True)
                assert MP.gone(child) or not P.ps_stopped(st.stdout), \
                    f"the helper (pid {child.pid}) is still stopped after its thaw ({st.stdout.strip()})"
    problem = P.in_force_held_problem(samples, before, after)
    assert problem is None, f"{problem}: {samples}"
    if w.fc:
        w.check(name, works("v11-web", "web"))
        w.check(name, refused("v11-unlisted", "unlisted"))
    else:
        w.check(name, refused("v11-web-closed", "web"), gate_evidence=False)
        w.stop(name)
        w.start(name)
        w.check(name, works("v11-web", "web"))
    w.headers_after_refresh((P.STATED_VERSION, after, after))


def test_v13_kept_copy_and_rolled_back_service(world):
    """V13: revision R accepted; the service serves R-1, then version 0:
    both refused (rules_refused:revision) and a person's launch still
    passes under R's settings (B1.5); the server is restarted (ruling B10)
    and the same holds; then rules.json lowered to R-2: the service answers
    503 RULES_SERVER_AHEAD and the server keeps R; rules.json at R+1 makes
    the next pull good. Between phases a good pull (R again) keeps the
    list's trust."""
    w = world
    unlisted = w.run.hosts["unlisted"]
    sets = {TEAM: P.allow(unlisted)}
    while w.revision < 3:
        w.publish(sets)
    rev = w.apply(sets)
    k1 = w.named["k1"]
    name = w.main()

    def launch(when: str) -> None:
        status, body = w.api_start(w.alice, k1)
        assert status == 200, f"alice's launch {when}: HTTP {status} {body}"
        w.stop(k1)
        w.check(name, works(f"v13-unlisted-{when.split()[0]}", "unlisted"))

    def good_pull() -> None:
        w.svc.write_member(None)
        w.svc.write_rules(P.rules_document(rev, sets, PEOPLE))
        w.refresh()
        w.wait_rules(state="in_force", accepted=rev, in_force=rev, refused="")

    w.svc.write_member(P.member(rev - 1, {TEAM: P.allow(w.run.hosts["web"])}, PEOPLE))
    w.refresh(ok=False)
    w.wait_rules(refused=P.REFUSED_REVISION_CODE, accepted=rev, in_force=rev, marker="")
    launch("lower revision")
    good_pull()
    w.svc.write_member(P.VERSION_ZERO_MEMBER)
    w.refresh(ok=False)
    w.wait_rules(refused=P.REFUSED_REVISION_CODE, accepted=rev, marker="")
    good_pull()
    w.svc.write_member(P.VERSION_ZERO_MEMBER)
    w.restart()
    w.refresh(ok=False)
    w.wait_rules(refused=P.REFUSED_REVISION_CODE, accepted=rev, in_force=rev, marker="")
    launch("version 0 after a restart")
    good_pull()

    w.svc.write_member(None)
    w.svc.write_rules(P.rules_document(rev - 2, sets, PEOPLE))
    r = w.refresh(ok=False)
    st = w.status()
    said = (r.stdout + r.stderr + str((st.get("directory") or {}).get("last_error") or ""))
    assert r.returncode != 0 and "RULES_SERVER_AHEAD" in said, \
        f"the pull against a service rolled back below the server: exit {r.returncode}: {said.strip()[-600:]}"
    w.wait_rules(accepted=rev, in_force=rev)
    w.revision = rev
    after = w.apply(sets)
    assert after == rev + 1
    w.headers_after_refresh((P.STATED_VERSION, after, after))


def test_v14_per_server_replacement(world):
    """V14: the document's `servers` entry for this server allows only
    none: a person's gated create is 403 NETWORK_MODE_NOT_ALLOWED. Control:
    without the entry, the same create is admitted."""
    w = world
    sets = {TEAM: P.allow(w.run.hosts["unlisted"])}
    w.apply(sets, PEOPLE, {w.L.settings.server_name: people(modes=("none",), default_mode="none",
                                                              default_rule_sets=())})
    name = new_name("v14")
    w.refusal(w.api_create(w.alice, name, "gated"), 403, "NETWORK_MODE_NOT_ALLOWED", "a gated create")
    assert w.record(name) is None, f"the refused create made {name}"
    w.apply(sets)
    name = new_name("v14c")
    status, body = w.api_create(w.alice, name, "gated")
    assert status == 201, f"the control: a gated create without the server's entry: HTTP {status} {body}"
    w.delete(name)
