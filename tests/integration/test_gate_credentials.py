"""Credentials at the gate, live (plan 045 C5: criteria 1, 5, 6, 7, 10, 11
and 13, and M12's negative control).

The itest user alice's delivery machine is the reference source (`make
provision-ref`), answering v3 with two gate credentials (`--gate-*`, P-E): a
GitHub token (`github`: gh's `hosts.yml` and the git config, Basic on the git
hosts, `token` on the API) and a model key (`anthropic-api-key`, the
`ANTHROPIC_API_KEY` variable). Every real host is mapped to `*.example.test`
(`--gate-host-map`), which the server's `network.gate.test` block sends to the
fake upstream (`make fake-upstream`): git smart HTTP, the API's `/user` and a
streamed model endpoint, each answering 401 to anything but the real value,
and logging every value it is sent (the positive control). The values are
fresh per run (`GC.new_values`), written 0600 where the source and the fake
read them, and never printed: every failure message is built from counts,
states, codes and paths, and anything else is redacted first.

Parameterised over a server of the suite's own, a `gatetest` build (a build
without the tag refuses the config's `network.gate.test`):

- `[fc]`: the gated suite's third Firecracker server (`fixtures/gated.py`:
  its target, its identity checks before anything is created and before
  every stop, its launcher for every start; shed-gate built beside it);
- `[vz]`: the Mac scratch server (`fixtures/vzgated.py`,
  `fixtures/serverid_mac.py`), on the Mac only.

Each skips unless its `SHED_GATECRED_<FC|VZ>_*` variables are set (a
configured backend then FAILS, never skips, a selected case whose
prerequisite is missing: the [fc] launcher), and those
are checked by the gated suites' own code (a dev server's table, the shared
bridge, a shared root and the real home are refused). Setup, the variables
and the config block: `fixtures/gatecred.py`. The server needs the itest
users (`auth.users`). Before any value file is written, the process on the
fake's port is verified (`GC.fake_identity_problem`: shed-fake-upstream
serve, this suite's directory, address and value files), and on [fc] the
scratch gate's user is the server's own (`GC.gate_user_problem`; checked
again once the gated shed's gate runs).

Cases:

1. The roadmap's flow in a gated shed: `git clone`, commit and `git push` to
   the fake repository over HTTPS, the API with the placeholder, a streamed
   model call; the fake received both real values; the network log names
   both credentials; the guest search (`fixtures/guestsearch.py`, as root,
   the needles on standard input) finds neither value in any form, and finds
   the placeholders in `hosts.yml` and the env file.
2. Host sweeps: the gate's audit, the server's audit, the server's log and
   the state directories hold no form of any value (after the flow, and
   again at the end over every value the run delivered); each gated shed's
   gate audit is also swept just before the shed is deleted (on [vz] it
   goes with the shed), and must exist.
3. G10: a server restart with the gate alive keeps the values and a gate
   restarted while the server runs is replayed, neither with a source
   answer in the window (`GC.answers_since`); stop and start asks the
   source with `start`; both restarted asks with `refresh` on [fc], and on
   [vz] (the holder killed with its child, the store shown empty) the
   shed's next start asks with `start`; with the source offline the shed
   says `missing (source_offline)` and the upstream sees the placeholder;
   `shed provision` replaces a value with no restart; a start by alice's
   script key asks for nothing (`missing (not_asked)`, the placeholder
   upstream, no request), after a server restart too, until her `shed
   provision` loads the values (sent once the source holds a new stream;
   skipped under the directory source, which has no script key). The gate
   restart runs before the server restart: after a server restart the
   values are `unknown` (P2), and a gate restart then is answered by a
   `refresh` request, not replayed.
4. O2: an open, an isolated and a none shed get placeholders and the notice
   naming each credential and the mode; the guest holds no value. An
   unreadable `/api/info` or a mode not offered fails.
5. Criterion 10 (A13): a shed app that sends no versions header is refused
   `426 DELIVERY_VERSION_UNSUPPORTED` (a direct GET with the machine
   headers), and `GET /api/sources` remembers no such machine.
6. M12 (only with `SHED_GATECRED_NEGATIVE_CONTROL=substitution`): the
   full flow working and the search in a gated shed (no value, each
   placeholder at its delivery path), then a gated shed on the server
   restarted with `network.gate.test.no_substitution: true` (a copy of its
   config under the private root): each value raw, as literal bytes (not
   only in a decoded view), at that same path. Judged by the transition (0
   hits, then more than 0); it always FAILS, its first line `NEGATIVE
   CONTROL: LEAK SHOWN` or `NEGATIVE CONTROL: INVALID`: the backend not set
   up here, the run's setup failing (judged by the control, not left to the
   fixture), a missing launcher, a baseline, control or restore failure,
   or a verdict file that cannot be written are each INVALID, never a skip
   or a pass.
7. P6 and criterion 11: the server on a copy of its config with an
   `env_file` holding a server-only token and a sentinel; an admin's open
   shed's clone records both in the guest (the positive control); the
   admin's gated shed with `--repo shed-ref/fake` (the shorthand: HTTPS to
   github.com, which the fake serves) clones through the gate and runs the
   seeded install hook, and the guest search finds neither sentinel; made
   without `--mounts`, it stores no server mount and none is mounted in
   its guest. A second admin gated shed with `--mounts <a configured
   mount>` stores and gets that one (skipped when the server has none).
   Criterion 13: a gated shed made on the server with no user list, back on
   the list has no user and holds no value; an admin assigns it to alice,
   whose `shed network show` holds none and whose next request carries the
   placeholder.
8. Plan 048 §5.3 (the plan's section 7): the account service as alice's
   source, run only under the directory source (marker
   `directory_source_only`: SHED_ITEST_SOURCE=directory,
   SHED_ITEST_DIRECTORY_CONTROL and SHED_ITEST_DIRECTORY_LOG, the reference
   service's control directory and log on the server's host; the server a
   gatetest build with `delivery.refresh_interval: 1m`). Its own fixture
   (`hosted_sut`, Z11) binds no machine of alice's and starts none: her
   entry in the service's `deliveries.json` carries the run's synthetic
   values (`GC.hosted_answer`), written whole into the private control
   directory (0700, outside every swept directory) and removed at the end;
   each request is matched to its shed by the shed's id in the service's
   log, and the record names the service as the source. Cases: the flow,
   the sweeps, a restart, the timer's ticks (a shed never stopped is asked
   again, an open one is not), a credential deleted at the service, nothing
   for this person (`gate: []`, NO_SOURCE), a changed binding, the service
   unreachable, an open shed, a bind and an unbind (the only case that
   binds a machine), the end sweep, and the hosted negative control
   (`SHED_GATECRED_NEGATIVE_CONTROL=hosted-substitution`, INVALID without
   the directory source's variables, never a skip). The timer cases skip
   when the interval is above 2m. Setup: tests/integration/README.md,
   "The account service as the source".

    uv run pytest -v -rA test_gate_credentials.py
    # the hosted cases, under the directory source:
    uv run pytest -v -rA test_gate_credentials.py -k "hosted and fc"
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
import uuid
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Sequence

import pytest

from fixtures import busclient
from fixtures import gatecred as GC

from fixtures import delivery as dl
from fixtures import gated as G
from fixtures import guestsearch as GS
from fixtures import serverid as SID
from fixtures.identity import ALICE, DEV_USER, users_environment
from fixtures.server import LocalServer, RemoteServer

import test_network_gated as TNG  # the [fc] suite's identity checks, launcher and gate helpers
import test_network_gated_vz as TNV  # the [vz] suite's

CONFIGURED = GC.configured()
# A negative control, when requested, is judged even with nothing
# configured (that is NEGATIVE CONTROL: INVALID, never a skip), so the
# module runs: M12's (substitution) and the hosted one (hosted-substitution).
CONTROLS_REQUESTED = GC.requested_controls()
CONTROL_REQUESTED = "substitution" in CONTROLS_REQUESTED
HOSTED_CONTROL_REQUESTED = "hosted-substitution" in CONTROLS_REQUESTED
pytestmark = pytest.mark.skipif(not CONFIGURED and not CONTROLS_REQUESTED, reason=(
    "credentials at the gate run against a gatetest server of their own: set the SHED_GATECRED_FC_* or "
    "SHED_GATECRED_VZ_* variables (python -m fixtures.gatecred variables; fixtures/gatecred.py)"))

CREATE_TIMEOUT = 600
STATE_TIMEOUT = 120
SEARCH_TIMEOUT = 1800


def _unavailable(backend: str) -> Optional[str]:
    """Why backend's cases cannot run here (None: they can)."""
    if backend == "vz" and sys.platform != "darwin":
        return "the [vz] case runs on the Mac"
    missing = GC.missing_settings(backend)
    return f"set {', '.join(missing)} (fixtures/gatecred.py)" if missing else None


# No skip marks: an unconfigured backend's cases are skipped by `sut`, and
# its requested negative control judged INVALID by the control itself.
BACKENDS = [pytest.param(b, marks=getattr(pytest.mark, b)) for b in GC.BACKENDS]


# --- the run's state ---------------------------------------------------------------


@dataclass
class Sut:
    """The server under test, alice, her source and what the run delivered."""

    backend: str
    target: GC.Target
    run: object                  # TNG.Run or TNV.Run
    work: Path
    users: object = None         # identity.UsersEnv
    setup: Optional[GC.SourceSetup] = None
    source: Optional[dl.RefSource] = None
    # Never in the repr: pytest prints a failing frame's arguments (sut, self).
    values: dict = field(default_factory=dict, repr=False)
    used: list = field(default_factory=list, repr=False)   # (name, value): every value delivered
    sheds: list = field(default_factory=list)      # every shed made
    gated: list = field(default_factory=list)      # the gated ones
    extra: list = field(default_factory=list, repr=False)  # (name, value): the server's own env sentinels (P6)
    created: set = field(default_factory=set)      # the sheds whose create succeeded
    audit_problems: list = field(default_factory=list)  # each gated shed's audit sweep before its delete

    # -- where things are ------------------------------------------------------

    @property
    def fc(self) -> bool:
        return self.backend == "fc"

    @property
    def alice(self):
        return self.users.alice

    @property
    def ssh_host(self) -> Optional[str]:
        return self.target.fc.host if self.fc else None

    @property
    def up(self) -> GC.Upstream:
        return self.target.upstream

    @property
    def identity(self):
        return self.run.identity

    @property
    def backend_dir(self) -> str:
        return os.path.dirname(os.path.normpath(self.identity.instance_dir))

    def server_audit(self) -> str:
        return os.path.join(self.backend_dir, "audit.jsonl")

    def server_log(self) -> str:
        return self.target.fc.log_path if self.fc else self.target.vz.log_path

    def gate_audits(self, names: Optional[Sequence[str]] = None) -> list[str]:
        """The gate audit files holding names' connections (default every
        gated shed made): [fc] the server's one gate's, [vz] each shed's
        own (deleted with it)."""
        if self.fc:
            return [os.path.join(self.backend_dir, "gate", "audit.jsonl")]
        from fixtures import vzgated as VG

        return [VG.audit_path(self.identity.instance_dir, n) for n in (self.gated if names is None else names)]

    def state_dirs(self) -> list[str]:
        state = self.identity.state_dir if self.fc else self.target.vz.state_dir
        return [d for d in dict.fromkeys((os.path.normpath(state), self.backend_dir)) if d and d != "."]

    # -- the server's host -----------------------------------------------------

    def host(self, command: str, *, input: Optional[str] = None, timeout: float = 120) -> subprocess.CompletedProcess:
        """A command on the server's host (over ssh for [fc]); standard
        input carries anything secret."""
        argv = (["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", self.ssh_host, command] if self.fc
                else ["bash", "-c", command])
        return subprocess.run(argv, input=input, capture_output=True, text=True, errors="replace", timeout=timeout)

    def read(self, path: str, sudo: bool = True) -> str:
        r = self.host(("sudo -n " if sudo and self.fc else "") + f"cat -- {shlex.quote(path)}")
        if r.returncode != 0:
            pytest.fail(f"cannot read {path} on the server's host: {r.stderr.strip()[-300:]}")
        return r.stdout

    def write_upstream_value(self, path: str, value: str) -> None:
        """One value for the fake upstream (it reads the file at every
        request), 0600, into the fake's directory resolved and pinned
        (`fixtures/pinstage.py write`: an exclusive O_NOFOLLOW temporary
        file renamed relative to the pinned directory, so no link or
        swapped directory redirects it); the value on standard input."""
        from fixtures import pinstage

        d, name = os.path.split(path)
        if os.path.normpath(d) != os.path.normpath(self.up.dir):
            pytest.fail(f"{path} is not a file directly in the fake upstream's directory {self.up.dir}")
        if self.fc:
            r = self.host(pinstage.remote_command("write", self.up.dir, name), input=value + "\n")
            if r.returncode != 0 or "WROTE" not in r.stdout.split():
                pytest.fail(f"writing the fake upstream's value file {path}: {r.stdout.strip()[-300:]} "
                            f"{r.stderr.strip()[-300:]}")
            return
        try:
            pinstage.write(self.up.dir, name, (value + "\n").encode())
        except (OSError, ValueError) as e:
            pytest.fail(f"writing the fake upstream's value file {path}: {e}")

    def upstream(self, which: str) -> list[dict]:
        """The fake upstream's received (values) or requests file."""
        path = self.up.received_file if which == "received" else self.up.requests_file
        r = self.host(f"cat -- {shlex.quote(path)} 2>/dev/null || true")
        return GC.parse_jsonl(r.stdout)

    def counts(self, files: Sequence[str], needles: Sequence[str]) -> dict[str, Optional[int]]:
        """Lines holding any needle, per file (None: absent or unreadable);
        the needles go on standard input, never in an argument."""
        if not self.fc:
            out: dict[str, Optional[int]] = {}
            bs = [n.encode() for n in needles]
            for f in files:
                try:
                    data = Path(f).read_bytes()
                except OSError:
                    out[f] = None
                    continue
                out[f] = sum(1 for line in data.splitlines() if any(b in line for b in bs))
            return out
        r = self.host(GC.count_command(files), input=GC.count_input(needles))
        got = GC.parse_counts(r.stdout, files)
        if got is None:
            pytest.fail(f"the host count did not finish (exit {r.returncode}): {r.stderr.strip()[-300:]}")
        return got

    # -- values ----------------------------------------------------------------

    def needles(self) -> list[str]:
        """Every form of every value delivered (the guest search's forms
        and delivery.py's)."""
        out: dict[str, None] = {}
        for _, v in self.used:
            for _, n in GS.forms(v):
                out[n] = None
            for n in dl.sentinel_forms(v):
                out[n] = None
        return list(out)

    def safe(self, text: str) -> str:
        extra = [n for _, v in self.extra for _, n in GS.forms(v)] + [v for _, v in self.extra]
        return GS.redact(text or "", self.needles() + [v for _, v in self.used] + extra)[0]

    def set_values(self, values: dict) -> None:
        """The values the source answers and the fake accepts from now on."""
        self.values = dict(values)
        for n, v in values.items():
            if (n, v) not in self.used:
                self.used.append((n, v))
        self.write_upstream_value(self.up.token_file, values[GC.GITHUB])
        self.write_upstream_value(self.up.model_key_file, values[GC.MODEL])
        if self.setup is not None:
            GC.write_private(self.setup.token_file, values[GC.GITHUB])
            GC.write_private(self.setup.model_key_file, values[GC.MODEL])

    # -- the source ------------------------------------------------------------

    def start_source(self, *, label: str = "source") -> dl.RefSource:
        self.stop_source()
        try:
            self.source = self.setup.start(gate=True, label=label)
        except AssertionError as e:
            pytest.fail(self.safe(str(e)))
        return self.source

    def stop_source(self) -> None:
        if self.source is not None:
            self.source.stop()
            self.source = None

    def reasons(self, name: str) -> list[str]:
        return GC.request_reasons(self.source.events, name) if self.source else []

    # -- sheds -----------------------------------------------------------------

    def cli(self, *args: str, timeout: float = 120, who=None) -> subprocess.CompletedProcess:
        """`shed -s <entry> <args>` as who (default alice; anything with
        cli(*args, timeout): an itest identity or _Developer)."""
        return (who or self.alice).cli(*args, timeout=timeout)

    def create(self, name: str, network: str, *, who=None, repo: Optional[str] = None,
               extra: Sequence[str] = ()) -> subprocess.CompletedProcess:
        args = ["create", name, "--no-sync", "--image", self.target.image, "--network", network]
        if network == "gated":
            args += ["--rules", GC.RULE_SET]
        if repo:
            args += ["--repo", repo]
        args += list(extra)
        self.sheds.append(name)
        if network == "gated":
            self.gated.append(name)
        r = self.cli(*args, timeout=CREATE_TIMEOUT, who=who)
        if r.returncode != 0:
            pytest.fail(f"{getattr(who, 'user', None) or 'alice'}: create {name} --network {network}: exit "
                        f"{r.returncode}: {self.safe(r.stdout + r.stderr)[-1500:]}")
        self.created.add(name)
        return r

    def sweep_gate_audit(self, name: str) -> list[str]:
        """Every form of every value delivered, in name's gate audit, while
        it exists (paths and counts, never a value). A shed whose create
        succeeded must have one to sweep."""
        files = self.gate_audits([name])
        counts = self.counts(files, self.needles())
        out = []
        for f, n in counts.items():
            if n is None and name in self.created:
                out.append(f"{name}'s gate audit {f} is absent or unreadable (a gated shed's gate writes one in "
                           f"any mode)")
            elif n:
                out.append(f"{name}'s gate audit {f}: {n} line(s) hold a value")
        return out

    def delete(self, name: str) -> None:
        """Delete name; a gated shed's gate audit is swept first (on [vz]
        it goes with the shed), its problems kept in audit_problems and
        failing the case once the shed is gone."""
        problems = self.sweep_gate_audit(name) if name in self.gated else []
        self.audit_problems += problems
        r = self.cli("delete", name, "-f", timeout=300)
        if r.returncode != 0:
            self.run.server.delete(name, ignore_missing=True)
        for lst in (self.sheds, self.gated):
            if name in lst:
                lst.remove(name)
        self.created.discard(name)
        if problems:
            pytest.fail("the gate audit swept before the delete: " + "; ".join(problems))

    def show(self, name: str, who=None) -> dict:
        r = self.cli("--json", "network", "show", name, who=who)
        if r.returncode != 0:
            pytest.fail(f"shed network show {name}: exit {r.returncode}: {self.safe(r.stderr)[-500:]}")
        return json.loads(r.stdout or "{}")

    def wait_states(self, name: str, state: str, reason: Optional[str] = None,
                    timeout: float = STATE_TIMEOUT, who=None, names: Sequence[str] = GC.CREDENTIALS) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            got = GC.gate_states(self.show(name, who=who))
            problem = GC.states_problem(got, state, reason, names)
            if problem is None:
                return got
            if time.monotonic() > deadline:
                pytest.fail(f"{name}'s gate credentials after {timeout:.0f} s: {problem}")
            time.sleep(2)

    def wait_none_held(self, name: str, timeout: float = STATE_TIMEOUT, who=None) -> dict:
        """Until `shed network show` says no gate credential of name is held."""
        deadline = time.monotonic() + timeout
        while True:
            got = GC.gate_states(self.show(name, who=who))
            if not GC.held_names(got):
                return got
            if time.monotonic() > deadline:
                pytest.fail(f"{name} still holds {GC.held_names(got)} after {timeout:.0f} s")
            time.sleep(2)

    def wait_delivery(self, name: str, steps: Sequence[str], who=None, timeout: float = 600) -> dict:
        """The shed's delivery record once each of steps is settled (the
        delivery runs after the create returns)."""
        deadline = time.monotonic() + timeout
        last: object = None
        while True:
            status, body = (who or self.alice).api().request("GET", f"/api/sheds/{name}")
            rec = (body or {}).get("delivery") if status == 200 and isinstance(body, dict) else None
            if isinstance(rec, dict):
                got = GC.delivery_steps(rec)
                last = got
                if all(got.get(st) in GC.SETTLED_STEPS for st in steps):
                    return rec
            else:
                last = f"GET {status}"
            if time.monotonic() > deadline:
                pytest.fail(f"{name}'s delivery steps {list(steps)} not settled after {timeout:.0f} s: {last}")
            time.sleep(3)

    def flow(self, name: str, full: bool = True, who=None, insecure: bool = False) -> GC.Flow:
        tag = uuid.uuid4().hex[:10]
        argv = GC.flow_argv(tag) if full else GC.api_argv(tag, insecure=insecure)
        r = self.cli("exec", name, "--", *argv, timeout=600, who=who)
        f = GC.parse_flow(r.stdout, redact_values=self.needles())
        if r.returncode != 0 and not f.done:
            pytest.fail(f"the flow in {name} exited {r.returncode}: {self.safe(r.stderr)[-600:]}")
        return f

    def search(self, name: str, placeholders: Optional[dict] = None, *, who=None, extra: Sequence = (),
               checks: Sequence[str] = ()) -> GS.SearchResult:
        """The guest search (as root), for every value delivered (and
        extra: (name, value) pairs, every form) and, raw, the placeholders
        given (the positive control of the named files); checks are named
        files reported beside GS.DEFAULT_CHECKS. who is an itest identity
        (default alice). Before it, a fresh marker is planted outside every
        named path, as is and JSON-escaped, and in a process's environment
        only (GS.PLANT_SCRIPT): the walk and the process scan must each
        find it where it was planted, or the search is not a result."""
        who = who or self.alice
        marker = GC.new_marker()
        r = who.shed("-s", who.entry, "exec", name, "--", "bash", "-c", GS.PLANT_SCRIPT,
                     input=GS.plant_input(marker), timeout=120)
        plant = GS.parse_plant(r.stdout)
        if r.returncode != 0 or plant is None:
            pytest.fail(f"planting the search's positive controls in {name}: exit {r.returncode}: "
                        f"{self.safe(r.stderr)[-400:]}")
        try:
            raw = [(f"placeholder-{n}", ph) for n, ph in (placeholders or {}).items()
                   if GC.PLACEHOLDER_RE.fullmatch(ph)]
            ns = GS.needles(list(self.used) + list(extra), raw_only=raw + [(GS.PLANT_LABEL, marker)])
            r = who.shed("-s", who.entry, "exec", name, "--", *GS.exec_argv(), timeout=SEARCH_TIMEOUT,
                         input=GS.payload(ns, checks=tuple(GS.DEFAULT_CHECKS) + tuple(checks)))
            res = GS.parse(r.stdout, ns, r.stderr)
            bad = GS.rejection(res, r.returncode)
            if bad:
                pytest.fail(f"the guest search in {name} is not a result ({'; '.join(bad)}): "
                            f"{self.safe(r.stderr)[-400:] if not res.leaked else '[stderr withheld]'}")
            missed = GS.plant_problems(res, *plant)
            if missed:
                pytest.fail(f"the guest search in {name} missed its planted positive controls: {'; '.join(missed)}")
            return res
        finally:
            self.cli("exec", name, "--", "bash", "-c", GS.cleanup_plant_command(*plant), timeout=60, who=who)

    def value_hits(self, res: GS.SearchResult) -> int:
        return sum(len(res.found(n)) for n in GC.CREDENTIALS)

    # -- the gate and the server -----------------------------------------------

    def gate_pid(self, name: str) -> int:
        """[fc]: the server's gate; [vz]: the shed's stack child."""
        if self.fc:
            return TNG.single_gate(self.run).pid
        return TNV.helpers_of(self.run, name)[2].pid

    def kill_gate(self, name: str, *, wait_new: bool = True) -> int:
        """Kill the gate (verified: [fc] by its record, [vz] the shed's
        child by its launch record) and, with wait_new, wait for the new one
        the server (or the holder) starts. Returns the killed pid."""
        if self.fc:
            run, t = self.run, self.target.fc
            g = TNG.single_gate(run)
            rec = json.loads(self.read(os.path.join(self.backend_dir, "gate.json")) or "{}")
            problem = G.gate_record_problem(rec, g, run.identity.name, t.gateway)
            if problem:
                pytest.fail(f"the gate record: {problem}")
            r = TNG.host(run, G.kill_gate_command(rec, t.gateway))
            if r.returncode != 0 or "SIGNALLED" not in r.stdout:
                pytest.fail(f"killing the gate: {r.stdout.strip()} {r.stderr.strip()}")
            if wait_new:
                if not TNG.wait_gate(self.run, True, timeout=90, not_pid=g.pid):
                    pytest.fail("no new gate within 90 s of the kill")
            else:
                deadline = time.monotonic() + 30
                while [x for x in TNG.gate_processes(run) if x.pid == g.pid] and time.monotonic() < deadline:
                    time.sleep(0.5)
            return g.pid
        from fixtures import macproc as MP
        from fixtures import serverid_mac as SM

        rec, _, child, _ = TNV.helpers_of(self.run, name)
        MP.signal_verified(child, signal.SIGKILL)
        if wait_new:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                try:
                    if SM.verified_child(SM.verified_holder(rec)).pid != child.pid:
                        return child.pid
                except ValueError:
                    pass
                time.sleep(0.5)
            pytest.fail("no new stack child within 60 s of the kill")
        MP.wait_gone(child, 30)
        return child.pid

    def restart_server(self, config: Optional[str] = None, while_stopped: Optional[Callable[[], None]] = None,
                       who=None) -> None:
        if self.fc:
            TNG.restart_server(self.run, config=config, while_stopped=while_stopped)
        else:
            TNV.restart_server(self.run, config=config, while_stopped=while_stopped)
        self.wait_cli(who=who)

    def wait_cli(self, timeout: float = 90, who=None) -> None:
        """Until who's (default alice's) CLI lists through the server (the
        CLI enrols again when the server's users changed)."""
        deadline = time.monotonic() + timeout
        while self.cli("list", timeout=30, who=who).returncode != 0:
            if time.monotonic() > deadline:
                pytest.fail(f"{getattr(who, 'user', None) or 'alice'}'s CLI does not list through the restarted server")
            time.sleep(2)

    def server_config_text(self) -> str:
        path = self.identity.config
        return self.read(path) if self.fc else Path(path).read_text(encoding="utf-8")

    def roots_file_text(self, config_text: str) -> Optional[str]:
        import yaml

        roots = ((((yaml.safe_load(config_text) or {}).get("network") or {}).get("gate") or {}).get("test") or {}).get("roots")
        if isinstance(roots, str) and roots.startswith("/") and "BEGIN" not in roots:
            return self.read(roots) if self.fc else Path(roots).read_text(encoding="utf-8")
        return None


class _Developer:
    """The developer's own CLI entry for the server under test, with what
    Sut and GC.alice_source need of an identity (user, host, cli, api,
    enrol). P13's first phase acts as it: with no user list its keys are
    the implicit user's."""

    def __init__(self, s: Sut) -> None:
        self.server = s.run.server
        self.entry = self.server.name
        self.user = DEV_USER
        e = SID.cli_entry(self.entry) or {}
        self.host = SID.cli_endpoint(e)[0] or s.alice.host

    def cli(self, *args: str, timeout: float = 120) -> subprocess.CompletedProcess:
        return self.server.cli(*args, timeout=int(timeout))

    def api(self):
        """A pinned client with the entry's certificate as it is now (the
        CLI enrols again when the server's users change)."""
        from urllib.parse import urlparse

        from fixtures.tlsclient import Pinned

        e = SID.cli_entry(self.entry) or {}
        if not e.get("client_cert_file") or not e.get("tls_cert_fingerprint"):
            pytest.fail(f"the developer's entry {self.entry!r} has no mtls client certificate")
        url = urlparse(e["api_url"])
        return Pinned(url.hostname, url.port, e["tls_cert_fingerprint"], e["client_cert_file"], e["client_key_file"])

    def enrol(self, scope: str, directory: Path):
        from fixtures.devcontrol import bootstrap_cert

        return bootstrap_cert(self.entry, scope, directory)


def _write_root_file(s: Sut, path: str, text: str) -> None:
    """A new 0600 file directly under the private root on the server's host
    (serverid's and serverid_mac's guarded writers)."""
    root = s.target.private_root
    if s.fc:
        w = TNG.host(s.run, SID.write_new_file_command(path, text, root))
        if w.returncode != 0 or "WROTE" not in w.stdout:
            raise RuntimeError(f"writing {path}: exit {w.returncode}: {w.stderr.strip()[-300:]}")
    else:
        from fixtures import serverid_mac as SM

        SM.write_new_file(path, text, root)


def _remove_root_file(s: Sut, path: str) -> None:
    root = s.target.private_root
    if s.fc:
        r = TNG.host(s.run, SID.remove_file_command(path, root))
        if r.returncode != 0:
            raise RuntimeError(f"removing {path}: exit {r.returncode}: {r.stderr.strip()[-300:]}")
    else:
        from fixtures import serverid_mac as SM

        SM.remove_file(path, root)


@contextmanager
def _server_on(s: Sut, text: str, label: str, who=None):
    """The server restarted on a copy of its config (text, a new file under
    the private root; who's CLI waited for, default alice's), and back on
    its own config afterwards, the copy removed, alice's CLI waited for. A
    restore that fails raises (M12 records it)."""
    root = s.target.private_root
    edited = SID.private_config_path(root, f"gatecred-{label}-{uuid.uuid4().hex[:6]}")
    original, old_pid = s.identity.config, s.identity.pid
    _write_root_file(s, edited, text)
    try:
        s.restart_server(config=edited, who=who)
        yield edited
    finally:
        try:
            if s.fc:
                TNG.restore_server(s.run, original, edited, old_pid)
            else:
                TNV.restore_server(s.run)
        finally:
            _remove_root_file(s, edited)
        s.wait_cli()


# --- building the run ----------------------------------------------------------


def _fc_run(t: GC.Target):
    g = t.fc
    s = RemoteServer(ssh_host=g.host, name=g.server, backend="firecracker", remote_log_path=g.log_path)
    entry = SID.cli_entry(g.server)
    if entry is None:
        pytest.fail(f"~/.shed/config.yaml has no entry {g.server!r}")
    expect = SID.Expect(config=g.config, https_port=g.https_port, ssh_port=g.ssh_port, ssh_host=g.host,
                        table=g.table, bridge=g.bridge, gateway=g.gateway, cli_entry=entry,
                        resolved=SID.cli_resolved(entry), private_root=g.private_root)
    try:
        ident = SID.fetch(s.ssh_run, g.pid_source, expect)
    except ValueError as e:
        pytest.fail(f"the server under test cannot be verified, so nothing is created or touched: {e}")
    if not s.available():
        pytest.fail(f"the verified server ({g.server} on {g.host}) does not answer the CLI")
    if "network_rules" not in s.features():
        pytest.fail(f"{g.server} does not offer network rules: it is not a build with the gate")
    print(f"server under test: pid {ident.pid}, {ident.exe}, config {ident.config}")
    return TNG.Run(target=g, server=s, expect=expect, identity=ident, hosts={}, variables={}, addresses=[],
                   published=[])


def _vz_run(t: GC.Target):
    from fixtures import serverid_mac as SM

    v = t.vz
    bad = SM.cli_dir_problem(v.private_root)
    if bad:
        pytest.fail(f"not reading the CLI's config or running shed: {bad}")
    entry = SID.cli_entry(v.server) or {}
    expect = SM.Expect(private_root=v.private_root, pid_file=v.pid_file, binary=v.binary, config=v.config,
                       https_port=v.https_port, ssh_port=v.ssh_port, state_dir=v.state_dir, socket_dir=v.socket_dir,
                       log_path=v.log_path, cli_entry=entry)
    try:
        ident = SM.verify(expect)
    except (ValueError, OSError) as e:
        pytest.fail(f"the server under test cannot be verified, so nothing is created or touched: {e}")
    s = LocalServer(name=v.server, backend="vz", log_path=Path(v.log_path))
    if not s.available():
        pytest.fail(f"the verified server ({v.server}) does not answer the CLI")
    if "network_rules" not in (s.features() or []):
        pytest.fail(f"{v.server} does not offer network rules: it is not a build with the VZ fence")
    print(f"server under test: pid {ident.pid}, {ident.exe}, config {ident.config}")
    return TNV.Run(target=v, server=s, expect=expect, identity=ident, binaries=(v.binary,), hosts={}, variables={})


def _check_setup(s: Sut) -> None:
    """Before anything is created: the config carries the fake's CA, its
    host map, the rule set and the gate's audit; the fake's directory and
    the source's lie outside every swept directory; the fake answers."""
    text = s.server_config_text()
    ca = s.read(s.up.ca_file, sudo=False)
    problems = GC.config_problems(text, ca, s.up, s.roots_file_text(text))
    if problems:
        pytest.fail("the server's config is not this suite's: " + "; ".join(problems))
    swept = s.state_dirs()
    for d in (s.up.dir,) + ((str(s.work),) if not s.fc else ()):
        problem = GC.swept_dirs_problem(os.path.normpath(d), swept)
        if problem:
            pytest.fail(problem)
    r = s.host(f"test -e {shlex.quote(s.up.requests_file)}")
    if r.returncode != 0:
        pytest.fail(f"the fake upstream has no {s.up.requests_file}: start it first (fixtures/gatecred.py)")
    # The fake's running identity, before any value file is written: the
    # one process on its port runs shed-fake-upstream serve with this
    # suite's directory, address and value files.
    problem = GC.fake_identity_problem(_fake_listeners(s), s.up)
    if problem:
        pytest.fail(f"the fake upstream cannot be verified, so no value file is written: {problem}")
    if s.fc:
        _check_gate_user(s)


def _fake_listeners(s: Sut) -> list[dict]:
    """Every process listening on the fake's TCP port: pid, the real path
    of its executable, argv."""
    if s.fc:
        r = s.host(GC.fake_listeners_command(s.up.port))
        got, why = GC.parse_fake_listeners(r.stdout)
        if got is None:
            pytest.fail(f"reading the fake upstream's process on the host: {why} (exit {r.returncode}: "
                        f"{r.stderr.strip()[-200:]})")
        return got
    from fixtures import macproc as MP

    out = []
    for pid in sorted(MP.tcp_listeners(s.up.port)):
        try:
            p = MP.read(pid)
            out.append({"pid": pid, "exe": MP.executable(pid), "argv": list(p.argv)})
        except Exception as e:  # noqa: BLE001 - any failure to read it is a failure to verify it
            pytest.fail(f"reading pid {pid} on the fake's port: {e}")
    return out


def _check_gate_user(s: Sut, *, running: bool = False) -> None:
    """[fc] The scratch server's gate runs as a user of its own
    (GC.gate_user_problem: the fake's gate_egress exception is keyed on the
    gate's uid); with running, its gate must run now, as that user."""
    user = s.identity.gate_user
    r = s.host(f"id -u -- {shlex.quote(user)}")
    uid = int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip().isdigit() else None
    ps = s.host(G.GATE_PS_COMMAND)
    if ps.returncode != 0:
        pytest.fail(f"listing the host's gates: {ps.stderr.strip()[-300:]}")
    gates = G.parse_gate_processes(ps.stdout)
    problem = GC.gate_user_problem(user, uid, gates, s.target.fc.gateway)
    if problem:
        pytest.fail(problem)
    if running and not G.gates_on(gates, s.target.fc.gateway):
        pytest.fail(f"no gate runs on the scratch server's gateway {s.target.fc.gateway} to check its user")


# --- fixtures --------------------------------------------------------------------


# What a step of the setup or of the control may end in: recorded (the
# setup's for every case, the control's as NEGATIVE CONTROL: INVALID).
JUDGED = (Exception, pytest.fail.Exception, pytest.skip.Exception)


@dataclass
class Attempt:
    """The setup of one backend's run: the Sut, or why there is none
    (configured False: the backend is not set up here at all)."""

    backend: str
    sut: Optional[Sut] = None
    error: Optional[str] = None
    configured: bool = True


def _teardown(s: Sut) -> None:
    """Every shed made is deleted (each gated one's audit swept first),
    every one tried; then the source stopped. Raises the first delete's
    failure once all were tried."""
    failures = []
    try:
        for name in list(s.sheds):
            try:
                s.delete(name)
            except JUDGED as e:
                failures.append(f"{name}: {s.safe(str(e))[:300]}")
    finally:
        s.stop_source()
    if failures:
        pytest.fail("deleting the run's sheds: " + "; ".join(failures))


@pytest.fixture(scope="module", params=BACKENDS)
def sut_attempt(request, tmp_path_factory):
    """The backend's run, set up once per module; never raises from its
    setup (the error is kept, so `sut` fails each case with it and the
    negative control can judge it INVALID)."""
    backend = request.param
    why = _unavailable(backend)
    if why:
        yield Attempt(backend, error=why, configured=False)
        return
    with ExitStack() as stack:
        s = None
        try:
            try:
                t = GC.target_from_env(backend)
            except ValueError as e:
                pytest.fail(f"the settings are refused: {e}")
            work = tmp_path_factory.mktemp(f"gatecred-{backend}")
            work.chmod(0o700)
            run = _fc_run(t) if backend == "fc" else _vz_run(t)
            s = Sut(backend=backend, target=t, run=run, work=work)
            _check_setup(s)
            values = GC.new_values()
            s.set_values(values)
            s.users = stack.enter_context(users_environment(backend, run.server, reconfigure=False, image=t.image))
            s.setup = stack.enter_context(GC.alice_source(s.users, s.ssh_host, str(work / "source"), values))
            stack.callback(_teardown, s)
            s.start_source()
        except JUDGED as e:
            msg = s.safe(str(e)) if s is not None else str(e)
            yield Attempt(backend, error=f"{type(e).__name__}: {msg[:1500]}")
            return
        yield Attempt(backend, sut=s)


@pytest.fixture(scope="module")
def sut(sut_attempt):
    a = sut_attempt
    if not a.configured:
        pytest.skip(a.error)
    if a.sut is None:
        pytest.fail(f"the [{a.backend}] server under test could not be set up: {a.error}", pytrace=False)
    return a.sut


@pytest.fixture(scope="module")
def gated(sut):
    """alice's gated shed, both credentials held."""
    name = f"itest-gc-{uuid.uuid4().hex[:8]}"
    sut.create(name, "gated")
    if sut.fc:
        # The gate the create started runs as the scratch server's own user.
        _check_gate_user(sut, running=True)
    sut.wait_states(name, "held")
    return name


# --- 1. the flow through the gate -------------------------------------------------


def test_flow_through_the_gate(sut, gated):
    _check_flow(sut, gated)


def _check_flow(s: Sut, gated: str) -> None:
    """The roadmap's flow in a gated shed whose credentials are held, the
    fake's positive controls, the network log and the guest search."""
    start = len(s.upstream("requests"))
    f = s.flow(gated)
    bad = f.ok(full=True)
    if bad:
        pytest.fail(f"the flow through the gate: {bad}; {s.safe(' | '.join(f.details))[:1200]}")
    for n in GC.CREDENTIALS:
        if not GC.PLACEHOLDER_RE.fullmatch(f.placeholders.get(n, "")):
            pytest.fail(f"{n}: the guest holds {f.placeholders.get(n)!r} where its placeholder goes")
    # Positive controls: the fake was sent each real value, and nothing it
    # was sent in the flow was a placeholder or another value.
    received = s.upstream("received")
    missing = GC.received_ok(received, s.values[GC.GITHUB], ("basic", "token")) + \
        GC.received_ok(received, s.values[GC.MODEL], ("x-api-key",))
    if missing:
        pytest.fail(f"the fake upstream was not sent the real value as {missing}: the swap is not shown")
    outcomes = GC.outcomes_since(s.upstream("requests"), start)
    bad_out = sorted({o for o in outcomes if o not in ("", "ok", "absent")})
    if bad_out:
        pytest.fail(f"the fake upstream judged requests of the flow {bad_out} ({len(outcomes)} requests)")
    lines = G.log_lines(json.loads(s.cli("--json", "network", "log", gated, "--limit", "1000").stdout or "{}"))
    named = {n for n in GC.CREDENTIALS if any(n in GC.log_credentials(line) for line in lines)}
    if named != set(GC.CREDENTIALS):
        pytest.fail(f"the network log names the credentials swapped {sorted(named)}, not both")
    res = s.search(gated, placeholders=f.placeholders)
    if s.value_hits(res):
        pytest.fail(f"a value is in the guest: {res.summary(GC.CREDENTIALS)}")
    if not res.found_in_check(GC.HOSTS_YML, f"placeholder-{GC.GITHUB}"):
        pytest.fail(f"the github placeholder is not in {GC.HOSTS_YML} (the positive control): {res.checks}")
    if not res.found_in_check(GC.ENV_FILE, f"placeholder-{GC.MODEL}"):
        pytest.fail(f"the model key's placeholder is not in {GC.ENV_FILE} (the positive control): {res.checks}")
    print(f"flow ok; search: files={res.files} procs={res.procs}; fake requests {len(outcomes)}")


# --- 2. host sweeps ----------------------------------------------------------------


def sweep_problems(s: Sut) -> list[str]:
    """Every form of every value delivered, in the gate's audit, the
    server's audit and log, and the state directories (paths, never a
    value)."""
    needles = s.needles()
    problems = []
    must = [s.server_audit(), s.server_log()]
    # Each gated shed made (and not yet deleted: those were swept before
    # their delete, Sut.delete) must have its gate audit to sweep.
    gates = s.gate_audits([n for n in s.gated if n in s.created])
    counts = s.counts(must + gates, needles)
    for f, n in counts.items():
        if n is None:
            problems.append(f"{f} is absent or unreadable (it is swept; a gated shed's gate writes its audit in "
                            f"any mode)")
        elif n:
            problems.append(f"{f}: {n} line(s) hold a value")
    problems += s.audit_problems
    try:
        held = dl.scan_state_dirs(dl.ServerFiles(s.server_audit(), tuple(s.state_dirs()), s.ssh_host), needles)
    except AssertionError as e:
        problems.append(s.safe(str(e))[:800])
        held = []
    problems += [f"{p} holds a value" for p in held]
    return problems


def test_host_sweeps_after_the_flow(sut, gated):
    problems = sweep_problems(sut)
    assert not problems, "; ".join(problems)


# --- 3. G10 --------------------------------------------------------------------------


def api_ok(s: Sut, name: str, outcome: str = "ok", who=None, insecure: bool = False) -> None:
    """One API request from the shed (as who, default alice; insecure:
    GC.api_argv's); the fake judged it `outcome`."""
    start = len(s.upstream("requests"))
    f = s.flow(name, full=False, who=who, insecure=insecure)
    got = GC.outcomes_since(s.upstream("requests"), start, route="api")
    want_code = "200" if outcome == "ok" else "401"
    if f.steps.get("api") != want_code or outcome not in got:
        pytest.fail(f"the API request from {name}: HTTP {f.steps.get('api')}, the fake judged {got}; want "
                    f"{want_code} judged {outcome}")


def no_answer_since(s: Sut, name: str, start: int, what: str) -> None:
    """No source answer for name since event start: the values the gate
    holds now were kept or replayed, not delivered again."""
    got = GC.answers_since(s.source.events if s.source else [], name, start)
    if got:
        pytest.fail(f"{what}: the source answered {len(got)} request(s) for {name} in the window, so the values "
                    f"may have come from a new answer, not from what the gate kept")


# The gate restart runs before the server restart: once the server has
# restarted its memory holds the values as `unknown` (P2), and a gate
# restart in that state is answered by a `refresh` request, not replayed.
def test_g10_gate_restart_is_replayed(sut, gated):
    s = sut
    s.wait_states(gated, "held")
    n = len(s.reasons(gated))
    start = len(s.source.events)
    s.kill_gate(gated)
    s.wait_states(gated, "held")
    api_ok(s, gated)
    no_answer_since(s, gated, start, "a gate restart with the server alive")
    print(f"requests after the gate restart: {s.reasons(gated)[n:]}")


def test_g10_server_restart_keeps_the_values(sut, gated):
    s = sut
    if s.fc:
        TNG.require_launcher(s.run)
    s.wait_states(gated, "held")
    before = s.gate_pid(gated)
    n = len(s.reasons(gated))
    start = len(s.source.events)
    s.restart_server()
    if s.gate_pid(gated) != before:
        pytest.fail("the restarted server replaced the gate (the case is a restart with the gate alive)")
    s.wait_states(gated, "held")
    api_ok(s, gated)
    no_answer_since(s, gated, start, "a server restart with the gate alive")
    print(f"requests after the restart: {s.reasons(gated)[n:]}")


def test_g10_stop_and_start_asks_with_start(sut, gated):
    s = sut
    n = len(s.reasons(gated))
    for verb in ("stop", "start"):
        r = s.cli(verb, gated, timeout=CREATE_TIMEOUT)
        if r.returncode != 0:
            pytest.fail(f"alice: shed {verb} {gated}: exit {r.returncode}: {s.safe(r.stderr)[-600:]}")
    s.wait_states(gated, "held")
    reasons = s.reasons(gated)[n:]
    if "start" not in reasons:
        pytest.fail(f"the start asked the source {reasons}, not with reason start")
    api_ok(s, gated)


def _kill_vz_helpers(s: Sut, name: str) -> None:
    """[vz] Kill the shed's network helper (the holder, whose store the
    stack child is replayed from) and its stack child, each verified by the
    launch record, and wait until both are gone."""
    from fixtures import macproc as MP

    _, holder, child, _ = TNV.helpers_of(s.run, name)
    for p in (holder, child):
        try:
            MP.signal_verified(p, signal.SIGKILL)
        except ValueError:
            pass  # already gone (the child with its holder): checked below
    for p, what in ((holder, "holder"), (child, "stack child")):
        if not MP.wait_gone(p, 30):
            pytest.fail(f"{name}'s {what} (pid {p.pid}) outlived its SIGKILL by 30 s")


def test_g10_server_and_gate_restarted(sut, gated):
    """Both restarted. [fc]: the gate killed while the server is stopped;
    the server starts a new, empty gate and, its own memory empty too, asks
    the source with `refresh`. [vz]: the gate's values live on in the
    shed's helper (the holder replays them to a new stack child), so the
    holder is killed with its child while the server is stopped; with the
    holder gone the shed's network is closed until the shed restarts
    (internal/vz/fence.go) and no value is held (the store is shown
    empty), so the values come back by the request of the shed's next
    start (`start`), not `refresh`, which no gate on VZ can come back to."""
    s = sut
    if s.fc:
        TNG.require_launcher(s.run)
    s.wait_states(gated, "held")
    n = len(s.reasons(gated))
    if s.fc:
        s.restart_server(while_stopped=lambda: s.kill_gate(gated, wait_new=False))
        s.wait_states(gated, "held")
        reasons = s.reasons(gated)[n:]
        if "refresh" not in reasons:
            pytest.fail(f"with the values gone from both, the server asked the source {reasons}, not with reason "
                        f"refresh")
        api_ok(s, gated)
        return
    s.restart_server(while_stopped=lambda: _kill_vz_helpers(s, gated))
    s.wait_none_held(gated)
    n = len(s.reasons(gated))
    for verb in ("stop", "start"):
        r = s.cli(verb, gated, timeout=CREATE_TIMEOUT)
        if r.returncode != 0:
            pytest.fail(f"alice: shed {verb} {gated} after its helper was killed: exit {r.returncode}: "
                        f"{s.safe(r.stderr)[-600:]}")
    s.wait_states(gated, "held")
    reasons = s.reasons(gated)[n:]
    if "start" not in reasons:
        pytest.fail(f"with the helper's store gone, the shed's start asked the source {reasons}, not with reason start")
    api_ok(s, gated)


def test_g10_source_offline_then_provision_replaces_the_value(sut, gated):
    s = sut
    s.stop_source()
    try:
        for verb in ("stop", "start"):
            r = s.cli(verb, gated, timeout=CREATE_TIMEOUT)
            if r.returncode != 0:
                pytest.fail(f"alice: shed {verb} {gated} with the source offline: exit {r.returncode}: "
                            f"{s.safe(r.stderr)[-600:]}")
        s.wait_states(gated, "missing", "source_offline")
        api_ok(s, gated, outcome="placeholder")
        new = dict(s.values, **{GC.GITHUB: GC.new_values()[GC.GITHUB]})
        s.set_values(new)
    finally:
        s.start_source()
    r = s.cli("provision", gated, timeout=CREATE_TIMEOUT)
    if r.returncode != 0:
        pytest.fail(f"alice: shed provision {gated}: exit {r.returncode}: {s.safe(r.stdout + r.stderr)[-800:]}")
    s.wait_states(gated, "held")
    api_ok(s, gated)
    if GC.received_ok(s.upstream("received"), s.values[GC.GITHUB], ("token",)):
        pytest.fail("the fake was not sent the new value after shed provision")


# A list never marks a key script, so the directory source has no script key.
NO_SCRIPT_KEY = "a list never marks a key script (the server never reads script from it)"


@pytest.mark.not_under_directory_source(NO_SCRIPT_KEY)
def test_g10_script_key_start_asks_for_nothing_then_provision_loads(sut, gated, tmp_path):
    """P12 (C3's not_asked): a start by alice's script key asks the source
    for nothing, so the values stay `missing (not_asked)`, nothing is
    loaded (the request carries the placeholder) and no request is made,
    after a server restart too (the reason is kept with the metadata, so
    no refresh is asked); alice's `shed provision` then loads them."""
    s = sut
    if s.fc:
        TNG.require_launcher(s.run)
    tmp_path.chmod(0o700)
    s.wait_states(gated, "held")
    n = len(s.reasons(gated))
    r = s.cli("stop", gated, timeout=CREATE_TIMEOUT)
    if r.returncode != 0:
        pytest.fail(f"alice: shed stop {gated}: exit {r.returncode}: {s.safe(r.stderr)[-600:]}")
    try:
        script = s.users.alice_script.pinned(s.users.alice_script.enrol("control", tmp_path / "script"))
        status, body = script.request("POST", f"/api/sheds/{gated}/start", timeout=CREATE_TIMEOUT)
    finally:
        shutil.rmtree(tmp_path / "script", ignore_errors=True)
    if status != 200:
        pytest.fail(f"a start with alice's script key: {status} {s.safe(json.dumps(body))[:400]}")
    s.wait_states(gated, "missing", "not_asked")
    api_ok(s, gated, outcome="placeholder")
    streams = len(s.source.matching(lambda e: e["event"] == "stream")) if s.source else 0
    s.restart_server()
    s.wait_states(gated, "missing", "not_asked")
    api_ok(s, gated, outcome="placeholder")
    asked = s.reasons(gated)[n:]
    if asked:
        pytest.fail(f"the script key's start (and the restart after it) asked the source {asked}: it asks for nothing")
    # The restart ended the source's stream: the provision is sent only once
    # the source holds a new one (before that the server answers "not sent:
    # not connected" and nothing loads).
    deadline = time.monotonic() + 60
    while s.source is not None and len(s.source.matching(lambda e: e["event"] == "stream")) <= streams:
        if time.monotonic() > deadline:
            pytest.fail(f"the reference source opened no new stream within 60 s of the restart: "
                        f"{s.safe(s.source.describe())[-600:]}")
        time.sleep(0.5)
    r = s.cli("provision", gated, timeout=CREATE_TIMEOUT)
    if r.returncode != 0:
        pytest.fail(f"alice: shed provision {gated}: exit {r.returncode}: {s.safe(r.stdout + r.stderr)[-800:]}")
    s.wait_states(gated, "held")
    if s.reasons(gated)[n:] != ["provision"]:
        pytest.fail(f"after the provision the source was asked {s.reasons(gated)[n:]}, want [provision]")
    api_ok(s, gated)


# --- 4. O2: not gated ----------------------------------------------------------------


@pytest.mark.parametrize("mode", ["open", "isolated", "none"])
def test_not_gated_gets_placeholders_and_the_notice(sut, mode):
    """O2 (criterion 7) in every mode that is not gated. Both backends
    offer all three (config.NetworkModes; the VZ fence), so a mode the
    server does not list, or an /api/info that cannot be read, fails."""
    _check_not_gated(sut, mode)


def _check_not_gated(s: Sut, mode: str) -> None:
    """A shed of mode (not gated) gets placeholders and the notice, holds
    no value, and is deleted."""
    info = s.run.server.info(timeout=15)
    if not isinstance(info, dict):
        pytest.fail(f"{s.run.server.name}'s /api/info cannot be read: {info!r}")
    modes = set(info.get("network_modes") or [])
    if mode not in modes:
        pytest.fail(f"{s.run.server.name} offers no {mode} sheds ({sorted(modes)}): a gatetest build of this tree "
                    f"offers open, isolated, gated and none")
    name = f"itest-gc-{mode[:4]}-{uuid.uuid4().hex[:6]}"
    try:
        r = s.create(name, mode)
        notice = GC.notice_lines(s.safe(r.stdout + r.stderr), GC.CREDENTIALS, mode)
        if not all(notice.values()):
            pytest.fail(f"create printed no notice naming {[n for n, ok in notice.items() if not ok]} and {mode}")
        got = GC.gate_states(s.show(name))
        problem = GC.states_problem(got, "placeholder_only")
        if problem:
            pytest.fail(f"{name}: {problem}")
        f = s.flow(name, full=False)
        res = s.search(name, placeholders=f.placeholders)
        if s.value_hits(res):
            pytest.fail(f"a value is in the {mode} shed: {res.summary(GC.CREDENTIALS)}")
        if not res.found_in_check(GC.HOSTS_YML, f"placeholder-{GC.GITHUB}") or \
                not res.found_in_check(GC.ENV_FILE, f"placeholder-{GC.MODEL}"):
            pytest.fail(f"the placeholders are not where delivered in the {mode} shed: {res.checks}")
    finally:
        s.delete(name)


# --- 5. criterion 10: a desktop that speaks no version 3 ---------------------------------

OLD_DESKTOP_MESSAGE = "this server speaks delivery version 3 only: upgrade the shed app to v0.15 or later"


def test_old_desktop_is_refused(sut):
    """Criterion 10 (A13): a shed app older than v0.15 opens its stream with no
    `X-Shed-Delivery-Versions`. The server speaks version 3 only, so the GET is
    refused `426 DELIVERY_VERSION_UNSUPPORTED` before it opens, and nothing of
    the machine is remembered (`GET /api/sources` lists no such machine)."""
    s = sut
    api = s.alice.api()
    ident = f"old-desktop-{uuid.uuid4().hex[:8]}"
    headers = busclient.machine_headers(ident)
    status, body, _ = api.request_full("GET", "/api/delivery/requests", timeout=30, headers=headers)
    if status != 426:
        pytest.fail(f"GET /api/delivery/requests with no versions header: {status} {s.safe(repr(body))[:300]}, want 426")
    err = (body or {}).get("error") or {}
    if err.get("code") != "DELIVERY_VERSION_UNSUPPORTED" or err.get("message") != OLD_DESKTOP_MESSAGE:
        pytest.fail(f"the 426's error is {s.safe(repr(err))[:300]}, want DELIVERY_VERSION_UNSUPPORTED and "
                    f"{OLD_DESKTOP_MESSAGE!r}")
    view = busclient.sources(api)
    if headers[busclient.MACHINE_ID_HEADER] in busclient.known_ids(view):
        pytest.fail(f"GET /api/sources lists the refused machine: {s.safe(repr(view))[:400]}")


# --- 7. P6, criteria 11 and 13: the server's own environment, the shorthand, the owner --------


def _env_hits(res: GS.SearchResult, extra: Sequence[tuple[str, str]]) -> list[str]:
    return [f"{n}: {h.kind} {h.where}" for n, _ in extra for h in res.found(n)]


def _shed_record(s: Sut, name: str, who) -> dict:
    status, body = who.api().request("GET", f"/api/sheds/{name}")
    if status != 200 or not isinstance(body, dict):
        pytest.fail(f"GET /api/sheds/{name}: {status}")
    return body


def _guest_mount_points(s: Sut, name: str, who) -> set[str]:
    r = s.cli("exec", name, "--", "cat", "/proc/self/mountinfo", timeout=120, who=who)
    if r.returncode != 0 or not r.stdout.strip():
        pytest.fail(f"reading {name}'s mount table: exit {r.returncode}: {s.safe(r.stderr)[-300:]}")
    return GC.mount_points(r.stdout)


def _check_server_mounts(s: Sut, name: str, who, mounts: dict, names: Sequence[str] = ()) -> set[str]:
    """P6 (extended): an admin's gated shed stores exactly the server
    mounts named at its create (none when none were), and no other server
    mount's target is a mount point in its guest. The guest's mount points."""
    problem = GC.mounts_problem(_shed_record(s, name, who).get("mounts"), names)
    if problem:
        pytest.fail(f"{name}: {problem} (P6: an admin's gated shed gets no server mount unless it is named)")
    points = _guest_mount_points(s, name, who)
    unwanted = sorted(t for n, (_, t) in mounts.items() if n not in names and t in points)
    if unwanted:
        pytest.fail(f"{name}: server mount targets are mount points in the guest: {unwanted}")
    return points


def _server_home(s: Sut) -> Optional[str]:
    """The server process's HOME (where a mount's `~` source points)."""
    if not s.fc:
        return s.identity.home
    r = s.host(f"sudo -n cat /proc/{int(s.identity.pid)}/environ")
    for kv in r.stdout.split("\0") if r.returncode == 0 else []:
        if kv.startswith("HOME="):
            return kv[5:]
    return None


def _host_dir_exists(s: Sut, source: str) -> Optional[bool]:
    if source == "~" or source.startswith("~/"):
        home = _server_home(s)
        if not home:
            return None
        source = home + source[1:]
    r = s.host(("sudo -n " if s.fc else "") + f"test -d {shlex.quote(source)}")
    return r.returncode == 0 if r.returncode in (0, 1) else None


def test_p6_server_env_stays_out_and_the_shorthand_clones(sut):
    """P6 and criterion 11. The server restarted on a copy of its config
    whose env_file holds a server-only GitHub token and a sentinel, with
    git's trace2 told to record both in the guest (GC.server_env_text).
    The positive control: an admin's open shed cloning a repository (an
    admin's shed that is not gated is given the server's environment)
    records both there, so the server loaded them and a clone is given
    them. Then the admin's gated shed with `--repo owner/name` (the
    shorthand, https://github.com/owner/name.git: G13), its delivery
    machine answering with github.com unmapped so the gate swaps the token
    there: the clone from the fake is done, the seeded install hook ran
    (its environment in GC.HOOK_ENV), git wrote no trace (no server env),
    the guest search finds neither sentinel anywhere, and the fake was sent
    neither. An admin's shed, so only the gated rule withholds the
    server's environment (a non-admin's never has it: NoServerEnv). The
    gated shed is made without `--mounts`: it stores no server mount and
    none is a mount point in its guest (P6 extended: an admin's gated shed
    gets the server's mounts only when it names them; a server mount over
    `~/.config/gh` was another file system the delivery writer refused)."""
    s = sut
    if s.fc:
        TNG.require_launcher(s.run)
    admin = s.users.admin
    extra = [("server-env-token", dl.new_sentinel()), ("server-env-sentinel", dl.new_sentinel())]
    s.extra += extra
    root = os.path.normpath(s.target.private_root)
    env_path = os.path.join(root, f"gatecred-env-{uuid.uuid4().hex[:6]}.env")
    ctl, gated = f"itest-gc-envo-{uuid.uuid4().hex[:6]}", f"itest-gc-envg-{uuid.uuid4().hex[:6]}"
    checks = (GC.ENV_TRACE, GC.HOOK_ENV)
    _write_root_file(s, env_path, GC.server_env_text(extra[0][1], extra[1][1]))
    try:
        with _server_on(s, GC.with_env_file(s.server_config_text(), env_path), "env"):
            # The positive control. The clone fails (the name does not
            # resolve from an open shed) after git wrote its trace.
            s.create(ctl, "open", who=admin, repo=f"https://{GC.GIT_HOST}/{GC.REPO}")
            s.wait_delivery(ctl, ("clone",), who=admin)
            res = s.search(ctl, who=admin, extra=extra, checks=checks)
            unseen = [n for n, _ in extra if not res.found_in_check(GC.ENV_TRACE, n)]
            if unseen:
                pytest.fail(f"the positive control: {unseen} not in {GC.ENV_TRACE} of the admin's open shed "
                            f"(checks {res.checks}, absent {res.absent}): the server did not load {env_path}, or a "
                            f"clone is not given it, so the gated case below would show nothing")
            s.delete(ctl)

            with GC.alice_source(s.users, s.ssh_host, str(s.work / f"admin-{uuid.uuid4().hex[:6]}"), s.values,
                                 who=admin, tag="gc-admin") as setup:
                src = setup.start(gate=True, label="admin-shorthand", host_map=GC.CLONE_HOST_MAP)
                try:
                    s.create(gated, "gated", who=admin, repo=GC.SHORTHAND)
                    _check_server_mounts(s, gated, admin, GC.server_mounts(s.server_config_text()))
                    rec = s.wait_delivery(gated, ("stage1", "clone", "stage2", "install"), who=admin)
                    steps = GC.delivery_steps(rec)
                    if steps.get("clone") != "done":
                        pytest.fail(f"the shorthand {GC.SHORTHAND} did not clone over HTTPS through the gate "
                                    f"(criterion 11): steps {steps}, {s.safe(json.dumps(rec.get('last')))[:600]}")
                    if steps.get("install") != "done":
                        pytest.fail(f"the seeded install hook did not run: steps {steps}")
                    s.wait_states(gated, "held", who=admin)
                    res = s.search(gated, who=admin, extra=extra, checks=checks)
                finally:
                    src.stop()
            hits = _env_hits(res, extra)
            if hits:
                pytest.fail(f"the server's own environment reached the gated shed (P6): {hits[:10]}")
            if s.value_hits(res):
                pytest.fail(f"a value is in the gated shed: {res.summary(GC.CREDENTIALS)}")
            if GC.ENV_TRACE not in res.absent:
                pytest.fail(f"{GC.ENV_TRACE} exists in the gated shed: its clone was given the server's environment")
            if GC.HOOK_ENV not in res.checks:
                pytest.fail(f"{GC.HOOK_ENV} was not read in the gated shed (the install hook's environment): "
                            f"absent {res.absent}")
            sent = [e for e in s.upstream("received") if e.get("value") in {v for _, v in extra}]
            if sent:
                pytest.fail(f"the fake upstream was sent the server's own environment {len(sent)} time(s)")
            s.delete(gated)
    finally:
        try:
            for name in (ctl, gated):
                if name in s.sheds:
                    s.delete(name)
        finally:
            _remove_root_file(s, env_path)


def test_p6_a_named_server_mount_on_a_gated_shed(sut):
    """P6's other half: an admin's gated shed made with `--mounts <one
    configured name>` stores that one name, gets that mount (a mount point
    in the guest), and no other server mount. The name is a configured
    mount whose source directory exists on the server's host (the server
    skips one whose source is absent, which would prove nothing); with
    none, the case skips. A source that cannot be checked fails it."""
    s = sut
    admin = s.users.admin
    mounts = GC.server_mounts(s.server_config_text())
    if not mounts:
        pytest.skip(f"{s.run.server.name} has no server mount configured (`mounts:` in its config): the named half "
                    f"of P6 has nothing to name (the unnamed half runs in the case above)")
    exists = {n: _host_dir_exists(s, src) for n, (src, _) in mounts.items()}
    unknown = GC.unknown_mount_sources(exists)
    if unknown:
        pytest.fail(f"the sources of the server mounts {unknown} could not be checked on the server's host "
                    f"(sudo, ssh or the server's HOME): the case cannot tell a mount the server skips from one it lost")
    pick = GC.pick_mount(mounts, exists)
    if pick is None:
        pytest.skip(f"no server mount of {s.run.server.name} has a source directory on its host "
                    f"({', '.join(f'{n}: {mounts[n][0]}' for n in sorted(mounts))}): the server skips each, "
                    f"so naming one proves nothing; create one of them on the host")
    name = f"itest-gc-mnt-{uuid.uuid4().hex[:6]}"
    try:
        s.create(name, "gated", who=admin, extra=("--mounts", pick))
        points = _check_server_mounts(s, name, admin, mounts, (pick,))
        source, target = mounts[pick]
        if target not in points:
            now = _host_dir_exists(s, source)
            if now is None:
                pytest.fail(f"the named mount {pick} ({target}) is not a mount point in {name}, and its source "
                            f"{source} could not be checked on the server's host")
            if now:
                pytest.fail(f"the named mount {pick} ({target}) is not a mount point in {name} though its source "
                            f"{source} exists on the server's host")
            pytest.fail(f"the named mount {pick}'s source {source} existed on the host before the create and is "
                        f"gone now: the case proves nothing; run it again")
    finally:
        if name in s.sheds:
            s.delete(name)


def test_p13_owner_change_and_assign_clear_the_values(sut):
    """Criterion 13's owner change (P13, A4). `shed assign` gives only a
    shed with no user, and on a server with a user list a shed with no user
    never holds gate values (each push checks the owner first and clears
    them), so the case makes one where it can: the server restarted with no
    user list (GC.without_users: the developer's keys are the implicit
    user's), and the developer's gated shed given both values by a delivery
    machine of the implicit user's own. Back on its own config (several
    users) the shed has no user: no value is held (an admin's `shed network
    show`), an admin assigns it to alice, her `shed network show` holds
    none, and her next API request carries the placeholder. The clearing
    is seen first at the restart (the check on use), then through the
    assign.

    The assign's own clearing (values held at the moment of the assign)
    cannot be set up live, since an assignable shed holds no value past the
    restarted server's first push. The Go unit tests prove it:
    internal/firecracker/gatecred_test.go TestAssignClearsValuesHeldAtTheAssign
    (values seeded just before AssignUser, with a gate and without one) and,
    for VZ, internal/vz/gatecred_darwin_test.go
    TestAssignFailedHelperPushStopsTheShed (the assign's clear pushes a state
    without the value, or stops the shed when the helper refuses it)."""
    s = sut
    if s.fc:
        TNG.require_launcher(s.run)
    dev = _Developer(s)
    admin = s.users.admin
    name = f"itest-gc-p13-{uuid.uuid4().hex[:6]}"
    try:
        with _server_on(s, GC.without_users(s.server_config_text()), "nousers", who=dev):
            with GC.alice_source(s.users, s.ssh_host, str(s.work / f"implicit-{uuid.uuid4().hex[:6]}"), s.values,
                                 who=dev, tag="gc-implicit") as setup:
                src = setup.start(gate=True, label="implicit")
                try:
                    # No server mounts: an assign refuses a shed that has them.
                    s.create(name, "gated", who=dev, extra=("--mounts", "none"))
                    s.wait_states(name, "held", who=dev)
                    api_ok(s, name, who=dev)
                finally:
                    src.stop()
        # On the user list again: the shed has no user, so no value is held.
        s.wait_none_held(name, who=admin)
        r = admin.cli("assign", name, ALICE)
        if r.returncode != 0:
            pytest.fail(f"shed assign {name} {ALICE}: exit {r.returncode}: {s.safe(r.stdout + r.stderr)[-600:]}")
        got = GC.gate_states(s.show(name))
        if GC.held_names(got):
            pytest.fail(f"after the assign {name} holds {GC.held_names(got)}: {got}")
        # Its bindings went with the values, so the gate passes the host
        # through: the guest meets the fake's own certificate (curl -k) and
        # the request reaches the fake carrying the placeholder.
        api_ok(s, name, outcome="placeholder", insecure=True)
    finally:
        if name in s.sheds:
            s.delete(name)


# --- 2, again: the last sweep ---------------------------------------------------------------


def test_zz_host_sweeps_at_the_end(sut):
    problems = sweep_problems(sut)
    assert not problems, "; ".join(problems)


# --- 6. M12's negative control ----------------------------------------------------------------


def _placeholders_problem(res: GS.SearchResult) -> Optional[str]:
    """The baseline's positive control: each placeholder where it was
    delivered."""
    if not res.found_in_check(GC.HOSTS_YML, f"placeholder-{GC.GITHUB}"):
        return f"the github placeholder is not in {GC.HOSTS_YML}"
    if not res.found_in_check(GC.ENV_FILE, f"placeholder-{GC.MODEL}"):
        return f"the model key's placeholder is not in {GC.ENV_FILE}"
    return None


def _raw_at_paths_problem(res: GS.SearchResult) -> Optional[str]:
    """The control's leak, where it must show: each value raw, as literal
    bytes, at the path its placeholder is delivered to (a match only in a
    decoded view, `<name>/raw@pct` or `@json`, is not the leak the switch
    makes, nor is any other hit)."""
    for path, name in ((GC.HOSTS_YML, GC.GITHUB), (GC.ENV_FILE, GC.MODEL)):
        if not res.literal_in_check(path, f"{name}/raw"):
            return f"{name} is not raw in {path} as literal bytes (labels there: {sorted(res.checks.get(path, ()))})"
    return None


def _control_legs(s: Sut, problems: list[str]) -> tuple[Optional[int], Optional[int]]:
    """The control's baseline and enabled legs: (baseline hits, control
    hits), each None when its leg gave no result (the reason in
    problems)."""
    base_hits = ctl_hits = None
    if s.fc:
        try:
            TNG.require_launcher(s.run)
        except JUDGED as e:
            problems.append(f"the launcher: {type(e).__name__}: {s.safe(str(e))[:300]}")
            return None, None
    off, on = f"itest-gc-off-{uuid.uuid4().hex[:6]}", f"itest-gc-on-{uuid.uuid4().hex[:6]}"
    try:
        s.create(off, "gated")
        s.wait_states(off, "held")
        f = s.flow(off)
        bad = f.ok(full=True)
        if bad:
            problems.append(f"the baseline flow did not work through the gate: {bad}")
        else:
            res = s.search(off, placeholders=f.placeholders)
            base_hits = s.value_hits(res)
            missing = _placeholders_problem(res)
            if missing:
                problems.append(f"the baseline: {missing}")
    except JUDGED as e:
        problems.append(f"the baseline: {type(e).__name__}: {s.safe(str(e))[:300]}")
    finally:
        try:
            s.delete(off)
        except JUDGED as e:
            problems.append(f"deleting the baseline's shed: {type(e).__name__}: {s.safe(str(e))[:200]}")
    if problems:
        return base_hits, None
    try:
        with _server_on(s, GC.with_no_substitution(s.server_config_text()), "nosub"):
            try:
                s.create(on, "gated")
                s.wait_delivery(on, ("stage1",))
                res = s.search(on)
                ctl_hits = s.value_hits(res)
                missing = _raw_at_paths_problem(res)
                if missing:
                    problems.append(f"the control: {missing}")
            except JUDGED as e:
                problems.append(f"the control: {type(e).__name__}: {s.safe(str(e))[:300]}")
            finally:
                try:
                    s.delete(on)
                except JUDGED as e:
                    problems.append(f"deleting the control's shed: {type(e).__name__}: {s.safe(str(e))[:200]}")
    except JUDGED as e:
        # The switch's setup (the copy, the restart) or the restore.
        problems.append(f"the server's config copy or its restore: {type(e).__name__}: {s.safe(str(e))[:300]}")
    return base_hits, ctl_hits


def _write_verdict(path: str, record: dict) -> None:
    """The verdict file, written whole (a temporary file renamed)."""
    tmp = f"{path}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        with open(tmp, "x", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def test_zzz_negative_control_substitution(sut_attempt):
    """M12 (P-F). Requested by SHED_GATECRED_NEGATIVE_CONTROL=substitution,
    it never skips or passes: the backend not set up here, a failed setup
    (the `sut` fixture's, judged here), a missing launcher, a failed
    baseline, control or restore, and a verdict file that cannot be
    written are each NEGATIVE CONTROL: INVALID, the verdict line first. The
    baseline: a gated shed's full flow works, the search finds no value
    and each placeholder at its delivery path. The control (the server on
    a copy of its config with network.gate.test.no_substitution): each
    value raw, as literal bytes, at that same path."""
    if not CONTROL_REQUESTED:
        pytest.skip("SHED_GATECRED_NEGATIVE_CONTROL does not name substitution")
    a = sut_attempt
    problems: list[str] = []
    base_hits = ctl_hits = None
    verdict_file = None
    try:
        if a.sut is None:
            problems.append(f"the [{a.backend}] server under test: "
                            f"{'not set up here' if not a.configured else 'its setup failed'}: {a.error}")
        else:
            verdict_file = a.sut.target.control_verdict
            base_hits, ctl_hits = _control_legs(a.sut, problems)
    except JUDGED as e:
        safe = a.sut.safe if a.sut is not None else (lambda x: x)
        problems.append(f"the control stopped: {type(e).__name__}: {safe(str(e))[:300]}")
    if verdict_file is None and a.sut is None:
        verdict_file = os.environ.get("SHED_GATECRED_CONTROL_VERDICT", "").strip() or None
    first, record = GC.control_verdict(base_hits, ctl_hits, problems)
    if verdict_file:
        try:
            _write_verdict(verdict_file, record)
        except JUDGED as e:
            problems.append(f"the verdict file {verdict_file} could not be written: {type(e).__name__}: {e}")
            first, record = GC.control_verdict(base_hits, ctl_hits, problems)
    pytest.fail(first + "\n" + json.dumps(record, indent=2), pytrace=False)


# --- 8. the account service as the source (plan 048 §5.3) ----------------------------------------
#
# The plan calls this section 7; this module's 7 is P6's. alice is a person
# of the reference account service the run started on the server's host
# (SHED_ITEST_SOURCE=directory, SHED_ITEST_DIRECTORY_CONTROL and _LOG: paths
# on that host, reached over the run's ssh on [fc]), and the service answers
# for her: no machine of hers is bound or started (Z11), except in
# test_hosted_bind_and_unbind, which binds one and unbinds it. Her entry in
# deliveries.json carries the run's synthetic values (GC.hosted_answer), is
# written whole into the private control directory (checked 0700 and outside
# every swept directory first) and removed at the end. Every request is
# matched to its shed by the shed's id in the service's log line, and the
# answering source is the record's `last.source`. The reasons asserted are
# the tokens of GET /api/sheds/{name}/network.

HOSTED = pytest.mark.directory_source_only(
    "the account service as alice's source: its reference service on the server's host")
# The timer cases skip above this interval (the server under test runs 1m).
TIMER_MAX_S = 120.0
# The hand-off's first retry is 30 s after the bind; a little more for the
# machine's stream.
HANDOFF_WAIT = 75
# A start chain's retries come 30 s and 2 min after the start.
START_RETRY_WAIT = 180


@dataclass
class HostedSut(Sut):
    """Sut with the account service as alice's source: its control on the
    server's host, the server's refresh interval, and the ids of the sheds
    made (requests are matched by id)."""

    control: Optional[GC.HostedControl] = None
    interval: float = GC.REFRESH_DEFAULT_S
    ids: dict = field(default_factory=dict)

    def shed_id(self, name: str, who=None) -> str:
        if name not in self.ids:
            status, body = (who or self.alice).api().request("GET", f"/api/sheds/{name}")
            sid = body.get("id") if status == 200 and isinstance(body, dict) else None
            if not isinstance(sid, str) or not GC.SHED_ID_RE.fullmatch(sid):
                pytest.fail(f"GET /api/sheds/{name}: {status}, id {sid!r}: no permanent id to match requests by")
            self.ids[name] = sid
        return self.ids[name]

    def reasons(self, name: str) -> list[str]:
        """The reasons of the account service's requests for name, by id."""
        return self.control.requests(self.shed_id(name))

    def serve(self, names: Sequence[str] = GC.CREDENTIALS, rules: Optional[dict] = None) -> None:
        """alice's entry: the run's values for names (items and gate)."""
        self.control.put(ALICE, GC.hosted_answer(self.values, names, rules=rules))

    def show(self, name: str, who=None) -> dict:
        """GET /api/sheds/{name}/network (the reason tokens, not the CLI's
        words)."""
        status, body = (who or self.alice).api().request("GET", f"/api/sheds/{name}/network")
        if status != 200 or not isinstance(body, dict):
            pytest.fail(f"GET /api/sheds/{name}/network: {status} {self.safe(json.dumps(body))[:300]}")
        return body

    @property
    def tick_window(self) -> float:
        """A tick is due within interval x 1.25 of the last; 30 s more."""
        return self.interval * 1.25 + 30

    def changed_request(self, name: str):
        """One request on the changed binding's rule from name
        (GC.CHANGED_SCRIPT): its HTTP code in steps["changed"]."""
        r = self.cli("exec", name, "--", *GC.changed_argv(uuid.uuid4().hex[:10]), timeout=120)
        f = GC.parse_flow(r.stdout, redact_values=self.needles())
        if not f.done:
            pytest.fail(f"the request on the new rule in {name} exited {r.returncode}: {self.safe(r.stderr)[-600:]}")
        return f

    def log_size(self) -> int:
        """The server's log's size now, in bytes (a mark for log_since)."""
        # The path goes to wc itself, so on [fc] the read is sudo's: a
        # redirection would be opened by the unprivileged shell first.
        path = shlex.quote(self.server_log())
        r = self.host(("sudo -n " if self.fc else "") + f"wc -c -- {path}", timeout=30)
        words = r.stdout.split()
        if r.returncode != 0 or not words or not words[0].isdigit():
            pytest.fail(f"cannot measure the server's log {self.server_log()}: {r.stderr.strip()[-300:]}")
        return int(words[0])

    def log_since(self, offset: int) -> str:
        """The server's log past offset (the whole log when it is now
        shorter: rotated)."""
        size = self.log_size()
        start = offset + 1 if size >= offset else 1
        path = shlex.quote(self.server_log())
        r = self.host(("sudo -n " if self.fc else "") + f"tail -c +{int(start)} -- {path}", timeout=60)
        if r.returncode != 0:
            pytest.fail(f"cannot read the server's log {self.server_log()}: {r.stderr.strip()[-300:]}")
        return r.stdout

    def require_timer(self) -> None:
        if self.interval > TIMER_MAX_S:
            pytest.skip(f"the server's delivery.refresh_interval is {self.interval:.0f} s: the timer cases need "
                        f"2m or less (python -m fixtures.gatecred server-config --refresh 1m)")

    def wait_reason(self, name: str, reason: str, since: int, timeout: float, what: str) -> list[str]:
        """Until the service has a request with reason for name past the
        first since; its requests since then."""
        deadline = time.monotonic() + timeout
        while True:
            got = self.reasons(name)[since:]
            if reason in got:
                return got
            if time.monotonic() > deadline:
                pytest.fail(f"{what}: no reason={reason} request for {name} within {timeout:.0f} s (the service "
                            f"logged {got})")
            time.sleep(3)


def _hosted_cleanup(s: HostedSut) -> None:
    """The outage file gone, alice's entry removed, and any temporary file
    a write cut short left in the control directory removed: each tried
    whatever the others did (a failure raised after all three)."""
    errors = []
    for step in (lambda: s.control.outage(False), lambda: s.control.drop(ALICE), s.control.remove_leftovers):
        try:
            step()
        except JUDGED as e:
            errors.append(f"{type(e).__name__}: {e}")
    if errors:
        raise AssertionError("cleaning the account service's control directory: " + "; ".join(errors))


@pytest.fixture(scope="module", params=BACKENDS)
def hosted_sut_attempt(request, tmp_path_factory):
    """The backend's hosted run, set up once per module; never raises from
    its setup (the hosted control judges the error). Not configured: the
    backend's variables or the directory source's are unset."""
    from fixtures.busclient import describe_sources, service_answers, sources

    backend = request.param
    why = _unavailable(backend) or "; ".join(GC.hosted_problems(backend)) or None
    if why:
        yield Attempt(backend, error=why, configured=False)
        return
    with ExitStack() as stack:
        s = None
        try:
            try:
                t = GC.target_from_env(backend)
            except ValueError as e:
                pytest.fail(f"the settings are refused: {e}")
            work = tmp_path_factory.mktemp(f"gatecred-hosted-{backend}")
            work.chmod(0o700)
            run = _fc_run(t) if backend == "fc" else _vz_run(t)
            s = HostedSut(backend=backend, target=t, run=run, work=work)
            _check_setup(s)
            text = s.server_config_text()
            problems = GC.hosted_config_problems(text)
            if problems:
                pytest.fail("the server's config is not the hosted cases': " + "; ".join(problems))
            s.interval = GC.refresh_interval(text)
            try:
                s.control = GC.HostedControl(s.host, os.environ["SHED_ITEST_DIRECTORY_CONTROL"].strip(),
                                             os.environ["SHED_ITEST_DIRECTORY_LOG"].strip())
            except ValueError as e:
                pytest.fail(str(e))
            # Before anything is written there: the named service is the one
            # the server is linked to (its auth.directory.url), by its
            # process, control directory and pid file.
            problem = GC.verify_hosted_service(text, s.control.control, s.control.log_path, s.ssh_host)
            if problem:
                pytest.fail(f"the account service named is not the server's, so nothing is written: {problem}")
            # Private, and outside every directory the sweeps read (and the
            # fake's).
            problem = s.control.placement_problem(s.state_dirs() + [s.up.dir])
            if problem:
                pytest.fail(f"the account service's control directory cannot hold the run's values: {problem}")
            s.set_values(GC.new_values())
            s.users = stack.enter_context(users_environment(backend, run.server, reconfigure=False, image=t.image,
                                                            source="directory"))
            view = sources(s.alice.api())
            if not service_answers(view):
                pytest.fail(f"alice is not answered by the account service ({describe_sources(view)}): run the "
                            f"hosted cases on their own (-k hosted), and unbind a machine an earlier run left "
                            f"bound (`shed source unbind` as alice)")
            stack.callback(_hosted_cleanup, s)
            stack.callback(_teardown, s)
            s.control.outage(False)
            s.serve()
        except JUDGED as e:
            msg = s.safe(str(e)) if s is not None else str(e)
            yield Attempt(backend, error=f"{type(e).__name__}: {msg[:1500]}")
            return
        yield Attempt(backend, sut=s)


@pytest.fixture(scope="module")
def hosted_sut(hosted_sut_attempt):
    a = hosted_sut_attempt
    if not a.configured:
        pytest.skip(a.error)
    if a.sut is None:
        pytest.fail(f"the [{a.backend}] hosted run could not be set up: {a.error}", pytrace=False)
    return a.sut


def _answered_by_the_service(s: HostedSut, name: str, reason: str) -> dict:
    """name's delivery record says the account service answered its last
    request (reason), and the service logged a request with that reason for
    its id."""
    rec = s.wait_delivery(name, ("stage1",))
    last = rec.get("last") or {}
    if (last.get("reason"), last.get("source")) != (reason, GC.HOSTED_SOURCE):
        pytest.fail(f"{name}'s last delivery is reason {last.get('reason')!r} from {last.get('source')!r}, not "
                    f"{reason} from the account service {GC.HOSTED_SOURCE}")
    got = s.reasons(name)
    if reason not in got:
        pytest.fail(f"the account service logged no reason={reason} request for {name} (id {s.shed_id(name)}): {got}")
    return rec


@pytest.fixture(scope="module")
def hosted_gated(hosted_sut):
    """alice's gated shed, answered by the service, both credentials held."""
    s = hosted_sut
    name = f"itest-gch-{uuid.uuid4().hex[:8]}"
    s.serve()
    s.create(name, "gated")
    if s.fc:
        _check_gate_user(s, running=True)
    s.wait_states(name, "held")
    _answered_by_the_service(s, name, "create")
    return name


def _start_stop(s: HostedSut, name: str, what: str) -> None:
    for verb in ("stop", "start"):
        r = s.cli(verb, name, timeout=CREATE_TIMEOUT)
        if r.returncode != 0:
            pytest.fail(f"alice: shed {verb} {name} ({what}): exit {r.returncode}: {s.safe(r.stderr)[-600:]}")


def _provision_held(s: HostedSut, name: str) -> None:
    """alice's `shed provision`, answered by the service: both held."""
    n = len(s.reasons(name))
    r = s.cli("provision", name, timeout=CREATE_TIMEOUT)
    if r.returncode != 0:
        pytest.fail(f"alice: shed provision {name}: exit {r.returncode}: {s.safe(r.stdout + r.stderr)[-800:]}")
    s.wait_states(name, "held")
    if "provision" not in s.reasons(name)[n:]:
        pytest.fail(f"the provision of {name} asked the account service {s.reasons(name)[n:]}, not provision")


def _route_outcomes(s: HostedSut, name: str, routes: Sequence[str]) -> dict[str, list[str]]:
    """One request per route from name (the full flow when the model or
    git is asked for, else the API request alone): how the fake judged
    each route's requests past a mark taken just before."""
    start = len(s.upstream("requests"))
    s.flow(name, full=bool(set(routes) - {"api"}))
    reqs = s.upstream("requests")
    return {r: GC.outcomes_since(reqs, start, route=r) for r in routes}


def _wait_placeholders(s: HostedSut, name: str, what: str, routes: Sequence[str] = ("api",),
                       timeout: float = 30) -> None:
    """Until the fake sees the placeholder, and nothing else, on every one
    of routes from name. The store drops the values before the route or
    the tick answers and the gate's push follows in the background, so the
    gate may still send the old value (the fake judges it `ok`, or `wrong`
    once it accepts only another source's) for a moment: past timeout,
    anything but the placeholder on any route fails."""
    deadline = time.monotonic() + timeout
    while True:
        got = _route_outcomes(s, name, routes)
        if all(v and set(v) == {"placeholder"} for v in got.values()):
            return
        if time.monotonic() > deadline:
            pytest.fail(f"{what}: the fake judged the requests from {name} {got}, not the placeholder on every one "
                        f"of {list(routes)}, {timeout:.0f} s on (ok or wrong: a value is still at the gate)")
        time.sleep(5)


def _states_now(s: HostedSut, name: str, state: str, reason: str, what: str) -> None:
    """One read of GET /api/sheds/{name}/network, made right after a bind
    or unbind route has answered, with no retry: both credentials must
    read state (reason) then (Z5: the store is cleared before the route
    answers)."""
    problem = GC.states_problem(GC.gate_states(s.show(name)), state, reason)
    if problem is not None:
        pytest.fail(f"{what}: right after the route answered, {name}'s credentials: {problem} (the store must be "
                    f"cleared before the route answers)")



def _list_pulled_again(s: HostedSut, what: str) -> None:
    """Right after an outage of the service: the user list pulled again by
    the developer's entry (a local admin, which needs no list). A scheduled
    pull the outage failed puts the server's next one 15 minutes out (the
    directory's back-off), past the list's trust (5m): without this the
    listed users' certificates are refused once that trust ends."""
    r = s.run.server.cli("users", "refresh", timeout=120)
    if r.returncode != 0:
        pytest.fail(f"{what}: `shed users refresh` as the developer's entry exited {r.returncode}: "
                    f"{s.safe(r.stdout + r.stderr)[-400:]}")

@HOSTED
def test_hosted_flow_through_the_gate(hosted_sut, hosted_gated):
    s = hosted_sut
    _check_flow(s, hosted_gated)
    got = s.reasons(hosted_gated)
    if got[:1] != ["create"]:
        pytest.fail(f"the account service's requests for {hosted_gated} are {got}: the first is not its create")


@HOSTED
def test_hosted_host_sweeps(hosted_sut, hosted_gated):
    problems = sweep_problems(hosted_sut)
    assert not problems, "; ".join(problems)


@HOSTED
def test_hosted_server_restart_keeps_values(hosted_sut, hosted_gated):
    """A restart with the gate alive keeps the values, with no `start`
    request in the window (a tick may come: its first is due within one
    interval of the restart); a stop and start asks with `start` once."""
    s, g = hosted_sut, hosted_gated
    if s.fc:
        TNG.require_launcher(s.run)
    s.wait_states(g, "held")
    before = s.gate_pid(g)
    n = len(s.reasons(g))
    s.restart_server()
    if s.gate_pid(g) != before:
        pytest.fail("the restarted server replaced the gate (the case is a restart with the gate alive)")
    s.wait_states(g, "held")
    api_ok(s, g)
    got = s.reasons(g)[n:]
    if "start" in got:
        pytest.fail(f"a server restart with the gate alive asked the account service {got}: no start")
    n = len(s.reasons(g))
    _start_stop(s, g, "the stop and start")
    s.wait_states(g, "held")
    got = s.reasons(g)[n:]
    if got.count("start") != 1:
        pytest.fail(f"a stop and start asked the account service {got}: want one start")
    api_ok(s, g)


@HOSTED
def test_hosted_refresh_ticks(hosted_sut):
    """A gated shed created here and never stopped is asked again (A5);
    an open shed is not."""
    s = hosted_sut
    s.require_timer()
    gated, opened = f"itest-gch-tick-{uuid.uuid4().hex[:6]}", f"itest-gch-open-{uuid.uuid4().hex[:6]}"
    try:
        s.serve()
        s.create(gated, "gated")
        s.wait_states(gated, "held")
        made = time.monotonic()
        s.create(opened, "open")
        opened_at = time.monotonic()
        s.wait_reason(gated, "refresh", 0, 2 * s.interval + 30 - (time.monotonic() - made),
                      "a gated shed never stopped")
        rest = s.tick_window - (time.monotonic() - opened_at)
        if rest > 0:
            time.sleep(rest)
        if "refresh" in s.reasons(opened):
            pytest.fail(f"the open shed {opened} was asked again: {s.reasons(opened)}")
        api_ok(s, gated)
    finally:
        for name in (gated, opened):
            if name in s.sheds:
                s.delete(name)


@HOSTED
def test_hosted_deleted_at_the_service(hosted_sut, hosted_gated):
    """github gone from the service's answer: the next tick leaves it
    `missing (not_in_answer)` and the fake sees its placeholder, the model
    key still held; restored, `shed provision` loads it."""
    s, g = hosted_sut, hosted_gated
    s.require_timer()
    s.wait_states(g, "held")
    try:
        s.serve(names=(GC.MODEL,))
        s.wait_states(g, "missing", "not_in_answer", timeout=s.tick_window, names=(GC.GITHUB,))
        s.wait_states(g, "held", names=(GC.MODEL,))
        api_ok(s, g, outcome="placeholder")
    finally:
        s.serve()
    _provision_held(s, g)
    api_ok(s, g)


@HOSTED
def test_hosted_nothing_for_this_person(hosted_sut, hosted_gated):
    """A3: (a) the last marked credential gone (`gate: []`) and (b) the
    server unticked (alice NO_SOURCE: 404, as the service answers an
    unticked server): each time the next tick leaves every credential
    `missing (not_in_answer)` and the fake sees the placeholder for both,
    on the API and on the model call; restored, `shed provision` loads
    them."""
    from fixtures.directory import NO_SOURCE

    s, g = hosted_sut, hosted_gated
    s.require_timer()
    for what, serve in (("gate: []", lambda: s.serve(names=())),
                        ("NO_SOURCE", lambda: s.control.put(ALICE, NO_SOURCE))):
        s.wait_states(g, "held")
        try:
            serve()
            s.wait_states(g, "missing", "not_in_answer", timeout=s.tick_window)
            _wait_placeholders(s, g, f"{what}: both credentials cleared", routes=("api", "model"))
        finally:
            s.serve()
        _provision_held(s, g)
        api_ok(s, g)
        print(f"{what}: cleared, then loaded by shed provision")


@HOSTED
def test_hosted_binding_changed(hosted_sut, hosted_gated):
    """github's binding changed at the service (a basic rule on github.com
    added: a host the fake serves and judges; a rule on the model key could
    not be, the fake reading x-api-key on its model hosts only): the next
    tick leaves it `missing (binding_changed)`, the model key still held;
    `shed provision` takes the new binding (its hosts name github.com), and
    a request on the new rule, as git sends it, reaches the fake with the
    real value, judged on what the fake received after that request only.
    Back to the old binding at the end, by provision too."""
    s, g = hosted_sut, hosted_gated
    s.require_timer()
    s.wait_states(g, "held")
    try:
        s.serve(rules={GC.CHANGED_CREDENTIAL: GC.changed_github_rules()})
        s.wait_states(g, "missing", "binding_changed", timeout=s.tick_window, names=(GC.CHANGED_CREDENTIAL,))
        s.wait_states(g, "held", names=(GC.MODEL,))
        _provision_held(s, g)
        hosts = next((c.get("hosts") or [] for c in s.show(g).get("gate_credentials") or []
                      if c.get("name") == GC.CHANGED_CREDENTIAL), [])
        if GC.CHANGED_HOST not in hosts:
            pytest.fail(f"after the provision {GC.CHANGED_CREDENTIAL}'s hosts are {hosts}: the new binding was "
                        f"not taken")
        mark = len(s.upstream("received"))
        f = s.changed_request(g)
        got = GC.received_since(s.upstream("received"), mark, GC.CHANGED_HOST)
        real = s.values[GC.CHANGED_CREDENTIAL]
        if not any(k == "basic" and o == "ok" and v == real for k, o, v in got):
            pytest.fail(f"the request on the new rule (HTTP {f.steps.get('changed')}) reached the fake at "
                        f"{GC.CHANGED_HOST} as {[(k, o) for k, o, _ in got]}, not basic ok with the real value: "
                        f"the gate does not hold the new binding")
        api_ok(s, g)
    finally:
        s.serve()
    _provision_held(s, g)


@HOSTED
def test_hosted_service_unreachable(hosted_sut, hosted_gated):
    """The service's outage, on the shed as it runs (its gate unchanged): a
    `refresh` tick fails, as the server's own log shows (the request asked,
    its `no answer (source_offline)` and the lifecycle's `got no answer`,
    for this shed: written whether the call reached the service or the
    token it needed could not be renewed, so at any token age; the
    service's log would miss a tick whose token renewal failed), the values
    stay (the fake still gets the real one), and once the outage ends a
    `refresh` for the same shed id reaches the service within interval x
    1.25 + 30 s of its end (A6: a tick follows a failed tick).
    Then a stop and start under a second outage reads `missing
    (source_offline)` and the fake sees the placeholder; that outage over,
    a `refresh` comes within the same window of its end and the values
    are held again (the start chain's retry). The outage also stops the
    user list's pulls, and a pull it fails puts the server's next one 15
    minutes out, past the list's trust (fixtures.pubrules auth-block, 5m):
    the list is pulled again as each outage ends (`_list_pulled_again`), so
    alice's certificate stays good for the cases after this one."""
    s, g = hosted_sut, hosted_gated
    s.require_timer()
    s.wait_states(g, "held")
    pid = s.gate_pid(g)
    offset = s.log_size()
    s.control.outage(True)
    try:
        # The server's own lines for a tick of this shed that failed: they
        # are written whether its call reached the service or its token's
        # renewal failed first (a tick then never reaches the service's
        # log), so they hold whatever the token's age.
        deadline = time.monotonic() + s.tick_window
        while True:
            ids, failed = GC.failed_refresh_ticks(s.log_since(offset), g)
            if ids and failed:
                break
            if time.monotonic() > deadline:
                pytest.fail(f"no failed refresh tick of {g} in the server's log within {s.tick_window:.0f} s of the "
                            f"outage (refresh requests with no answer (source_offline): {ids}; the lifecycle's "
                            f"'got no answer' lines: {failed})")
            time.sleep(3)
        s.wait_states(g, "held")
        api_ok(s, g)
        if s.gate_pid(g) != pid:
            pytest.fail(f"{g}'s gate changed during the outage: the failed tick was not on the same incarnation")
    finally:
        s.control.outage(False)
    ended = time.monotonic()
    n = len(s.reasons(g))  # before the list refresh, so a tick during it counts
    _list_pulled_again(s, "after the first outage")
    s.wait_reason(g, "refresh", n, max(1.0, ended + s.tick_window - time.monotonic()),
                  "a tick after the failed one, on the same shed (A6)")
    s.wait_states(g, "held")
    api_ok(s, g)

    s.control.outage(True)
    try:
        _start_stop(s, g, "under the outage")
        s.wait_states(g, "missing", "source_offline")
        api_ok(s, g, outcome="placeholder")
    finally:
        s.control.outage(False)
    ended = time.monotonic()
    n = len(s.reasons(g))  # before the list refresh, so a tick during it counts
    _list_pulled_again(s, "after the second outage")
    s.wait_reason(g, "refresh", n, max(1.0, ended + s.tick_window - time.monotonic()),
                  "a tick after the outage ended")
    s.wait_states(g, "held", timeout=max(1.0, ended + START_RETRY_WAIT - time.monotonic()))
    api_ok(s, g)


@HOSTED
def test_hosted_not_gated_gets_placeholders(hosted_sut):
    """An open shed answered by the service: placeholders only, the
    notice, no value in the guest."""
    _check_not_gated(hosted_sut, "open")


@HOSTED
def test_hosted_bind_and_unbind(hosted_sut, hosted_gated):
    """A10: a bind from the service to alice's machine (the reference
    source, with other values) takes the service's values off at once: the
    API reads `missing (source_offline)` for both as soon as the bind
    answers (no polling), and the fake sees the placeholder while the
    machine is not running; started, the machine's values are held within
    the hand-off's 30 s retry, and the service is not asked for two
    intervals. An unbind (the service in an outage, so the moment between
    is seen) takes the machine's values off at once, read the same way; the
    service answers a `refresh` within 45 s once the outage ends, and its
    values are held. Only the gate's side and the new source's `held` are
    waited for."""
    from fixtures.busclient import ensure_service

    s, g = hosted_sut, hosted_gated
    s.require_timer()
    s.wait_states(g, "held")
    service_values, machine_values = dict(s.values), GC.new_values()
    try:
        with GC.alice_source(s.users, s.ssh_host, str(s.work / f"machine-{uuid.uuid4().hex[:6]}"), machine_values,
                             tag="gc-hosted",
                             after_bind=lambda: _states_now(s, g, "missing", "source_offline", "the bind")) as setup:
            s.set_values(machine_values)
            _wait_placeholders(s, g, "after the bind", routes=("api", "model"))
            n = len(s.reasons(g))
            src = setup.start(gate=True, label="hosted-machine")
            try:
                s.wait_states(g, "held", timeout=HANDOFF_WAIT)
                api_ok(s, g)
                print(f"the machine was asked {GC.request_reasons(src.events, g)}")
                time.sleep(2 * s.interval)
                if "refresh" in s.reasons(g)[n:]:
                    pytest.fail(f"the account service was asked {s.reasons(g)[n:]} while alice's machine was bound")
                s.set_values(service_values)
                s.control.outage(True)
                try:
                    n = len(s.reasons(g))
                    unbound = time.monotonic()
                    ensure_service(s.alice.api())
                    _states_now(s, g, "missing", "source_offline", "the unbind")
                    _wait_placeholders(s, g, "after the unbind", routes=("api", "model"))
                finally:
                    s.control.outage(False)
                s.wait_reason(g, "refresh", n, max(5.0, 45 - (time.monotonic() - unbound)),
                              "the unbind's request to the service")
                _list_pulled_again(s, "after the unbind's outage")
                s.wait_states(g, "held", timeout=START_RETRY_WAIT)
                api_ok(s, g)
            finally:
                src.stop()
    finally:
        s.set_values(service_values)


@HOSTED
def test_hosted_zz_host_sweeps_at_the_end(hosted_sut):
    problems = sweep_problems(hosted_sut)
    assert not problems, "; ".join(problems)


def test_zzz_negative_control_hosted_substitution(hosted_sut_attempt):
    """M12's negative control with the account service as alice's source
    (plan 048 §5.3, A16): the same payload as the passing run (a gated
    shed's full flow works, the search finds no value and each placeholder
    at its delivery path), then a gated shed on the server restarted with
    network.gate.test.no_substitution: each value raw, as literal bytes, at
    that same path. Requested by SHED_GATECRED_NEGATIVE_CONTROL=
    hosted-substitution, it never skips or passes: without the backend's or
    the directory source's variables, or with any step failing, it is
    NEGATIVE CONTROL: INVALID."""
    if not HOSTED_CONTROL_REQUESTED:
        pytest.skip("SHED_GATECRED_NEGATIVE_CONTROL does not name hosted-substitution")
    a = hosted_sut_attempt
    problems: list[str] = []
    base_hits = ctl_hits = None
    verdict_file = None
    try:
        if a.sut is None:
            problems.append(f"the [{a.backend}] hosted run: "
                            f"{'not set up here' if not a.configured else 'its setup failed'}: {a.error}")
        else:
            verdict_file = a.sut.target.control_verdict
            a.sut.serve()
            base_hits, ctl_hits = _control_legs(a.sut, problems)
    except JUDGED as e:
        safe = a.sut.safe if a.sut is not None else (lambda x: x)
        problems.append(f"the control stopped: {type(e).__name__}: {safe(str(e))[:300]}")
    if verdict_file is None and a.sut is None:
        verdict_file = os.environ.get("SHED_GATECRED_CONTROL_VERDICT", "").strip() or None
    first, record = GC.control_verdict(base_hits, ctl_hits, problems, control="hosted-substitution")
    if verdict_file:
        try:
            _write_verdict(verdict_file, record)
        except JUDGED as e:
            problems.append(f"the verdict file {verdict_file} could not be written: {type(e).__name__}: {e}")
            first, record = GC.control_verdict(base_hits, ctl_hits, problems, control="hosted-substitution")
    pytest.fail(first + "\n" + json.dumps(record, indent=2), pytrace=False)
