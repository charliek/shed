"""What the measurement scripts (`scripts/measure_open_sheds.py` on
Firecracker, `scripts/measure_vz_sheds.py` on the Mac) share for plan 045's
criteria 8 and 9 (§6):

- **Criterion 8, open pays nothing:** open-shed create p50 (`total`) and
  `agent_p50` of the branch's build against current main's are within 10%,
  three runs each, alternating (`alternation`, `criterion8`). The scripts
  switch the server between the two builds (`FcSwitcher`, `VzSwitcher`),
  verifying each start.
- **Criterion 9, gated cost:** gated creates with gate credentials against
  gated creates without them, alternating create by create, with the
  reference source started by the script (`CredsLegs`), each sample's
  credential state checked after it (`held` with, none without). Judged
  (`criterion9`, +1.5 s each, all must hold) on the plan's written
  `agent_p50` and, by the C5 review's ruling, on `total` and the wall time
  too (`agent` excludes delivery, which is where gate credentials cost),
  with the `delivery` phase printed beside them.

Nothing else hard-fails: the scripts print a table (`render_table`).
"""

from __future__ import annotations

import json
import os
import re
import shlex
import statistics
import subprocess
import time
import uuid
from contextlib import ExitStack
from typing import Callable, Mapping, Optional, Sequence

CRITERION8_FRAC = 0.10
# Criterion 8 is three runs of each build, alternating: fewer is no result.
CRITERION8_MIN_ROUNDS = 3
CRITERION9_BUDGET_MS = 1500
CRITERION9_METRICS = ("agent_ms", "total_ms", "wall_ms")
# Every criterion-9 sample must carry these, the delivery phase too (the
# create's `delivery` phase, internal/delivery/run.go: where gate
# credentials cost; a create without it measured something else).
CRITERION9_REQUIRED = CRITERION9_METRICS + ("delivery_ms",)


def p50(values: Sequence[float]) -> Optional[float]:
    vals = [v for v in values if v is not None]
    return statistics.median(vals) if vals else None


def alternation(labels: Sequence[str], runs: int) -> list[str]:
    """The order of the runs: each label once per round, `runs` rounds."""
    if runs < 1 or not labels:
        raise ValueError("at least one run of at least one label")
    return [lab for _ in range(runs) for lab in labels]


def criterion8(samples: Mapping[str, Sequence[float]], branch: str, main: str,
               frac: float = CRITERION8_FRAC) -> tuple[bool, str]:
    """Whether the branch's p50 is within frac of main's (either way), from
    every sample of each."""
    b, m = p50(samples.get(branch, ())), p50(samples.get(main, ()))
    if b is None or m is None or m <= 0:
        return False, f"no samples (branch {b}, main {m})"
    diff = (b - m) / m
    ok = abs(diff) <= frac
    return ok, f"branch {b:.1f} vs main {m:.1f} ms: {diff * 100:+.1f}% ({'within' if ok else 'NOT within'} {frac * 100:.0f}%)"


def criterion9(without: Mapping[str, Sequence[float]], with_: Mapping[str, Sequence[float]],
               budget_ms: float = CRITERION9_BUDGET_MS, metrics: Optional[Sequence[str]] = None) -> tuple[bool, str]:
    """Whether each metric's p50 with gate credentials is at most its p50
    without them plus budget_ms."""
    metrics = list(metrics) if metrics is not None else sorted(set(without) | set(with_))
    parts, ok = [], True
    for k in metrics:
        a, b = p50(without.get(k, ())), p50(with_.get(k, ()))
        if a is None or b is None:
            ok = False
            parts.append(f"{k}: no samples (without {a}, with {b})")
            continue
        good = b <= a + budget_ms
        ok = ok and good
        parts.append(f"{k}: with {b:.0f} vs without {a:.0f} ms ({b - a:+.0f} ms; budget +{budget_ms:.0f}: "
                     f"{'ok' if good else 'OVER'})")
    return ok, "; ".join(parts)


def render_table(headers: Sequence[str], rows: Sequence[Sequence]) -> str:
    """A Markdown table; None is `-`, a float is shown to one decimal."""
    def cell(v) -> str:
        if v is None:
            return "-"
        if isinstance(v, float):
            return f"{v:.1f}"
        return str(v)

    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(cell(v) for v in r) + " |" for r in rows]
    return "\n".join(out)


def phase_ms(timings, phase: str) -> Optional[float]:
    """One phase of a create's timing line (fixtures/timing.py), or None."""
    if timings is None:
        return None
    v = (getattr(timings, "phases", None) or {}).get(phase)
    return float(v) if v is not None else None


def row_of(name: str, timings, wall_ms: Optional[float], mode: Optional[str]) -> dict:
    return {"name": name, "mode": mode, "wall_ms": wall_ms,
            "agent_ms": getattr(timings, "agent_ms", None) if timings else None,
            "rootfs_ms": getattr(timings, "rootfs_ms", None) if timings else None,
            "total_ms": getattr(timings, "total_ms", None) if timings else None,
            "delivery_ms": phase_ms(timings, "delivery")}


# --- switching the server between two builds ----------------------------------------------

_DIR_RE = re.compile(r"/[A-Za-z0-9._/-]+")
BUILD_FILES = ("shed-server", "shed-gate")


def _plain_dir(d: str) -> None:
    if not _DIR_RE.fullmatch(d) or ".." in d.split("/"):
        raise ValueError(f"{d!r} is not an absolute directory")


def install_paths(install_dir: str, build_dirs: Mapping[str, str], exe: str, root: str,
                  files: Sequence[str] = BUILD_FILES) -> list[str]:
    """Every path install_problem needs resolved on the host."""
    out = [root, install_dir, exe] + [f"{install_dir}/{f}" for f in files]
    for d in build_dirs.values():
        out += [d] + [f"{d}/{f}" for f in files]
    return list(dict.fromkeys(out))


def install_problem(install_dir: str, build_dirs: Mapping[str, str], exe: str, root: str,
                    real: Mapping[str, str], files: Sequence[str] = BUILD_FILES) -> Optional[str]:
    """Why the builds may not be copied into install_dir (plan 045 §9: never
    over the dev or the installed server's binaries), from the paths'
    real paths on the host (`real`, serverid.realpaths_command):
    install_dir must lie under the verified private root by its path and by
    its real path, be the directory the verified scratch server runs from
    (the real directory of its /proc/<pid>/exe, `exe`), and each file it
    would receive must resolve to itself there (no link out); no build may
    be the install directory, or resolve to a file in it."""
    from .serverid import under

    for d in (install_dir, *build_dirs.values()):
        _plain_dir(d)
    rr = real.get(root, "")
    if not rr:
        return f"the private root {root} has no real path on the host"
    if not under(install_dir, root):
        return f"the install directory {install_dir} is not under the private root {root}"
    ri = real.get(install_dir, "")
    if not ri or not under(ri, rr):
        return f"the install directory {install_dir} resolves to {ri or 'nothing'}, not under the private root {rr}"
    rexe = real.get(exe, "") or exe
    if os.path.dirname(rexe) != ri:
        return (f"the verified server runs {rexe}, not a binary in the install directory {ri}: the install "
                "directory is not the scratch server's")
    for f in files:
        got = real.get(f"{install_dir}/{f}", "")
        if got != f"{ri}/{f}":
            return f"{install_dir}/{f} resolves to {got or 'nothing'}, not {ri}/{f} (a link out of the install directory)"
    for label, d in build_dirs.items():
        rd = real.get(d, "")
        if not rd:
            return f"the {label} build directory {d} has no real path on the host"
        if rd == ri or os.path.normpath(d) == os.path.normpath(install_dir):
            return f"the {label} build directory {d} is the install directory"
        for f in files:
            if os.path.dirname(real.get(f"{d}/{f}", "")) == ri:
                return f"the {label} build's {f} resolves into the install directory"
    return None


def install_command(build_dir: str, install_dir: str, real_install: str, want: Mapping[str, str],
                    files: Sequence[str] = BUILD_FILES) -> str:
    """The host command that installs a build's binaries (shed-server, and
    shed-gate beside it) into the directory the launcher runs them from,
    through a pinned descriptor (`fixtures/pinstage.py install`): the
    install directory is opened from / with O_NOFOLLOW at real_install and
    must still be install_dir; each binary is read, checked against want
    (its digest when the builds were measured), staged there exclusively
    and read back by digest through the descriptor, and only then are they
    renamed into place relative to it. It prints the sha256 of each source
    as read and each installed file as read back (sha256sum's shape), or
    REFUSED (nothing renamed)."""
    from . import pinstage

    for d in (build_dir, install_dir, real_install):
        _plain_dir(d)
    if os.path.normpath(build_dir) == os.path.normpath(install_dir):
        raise ValueError("the build directory is the install directory")
    missing = [f for f in files if not re.fullmatch(r"[0-9a-f]{64}", want.get(f) or "")]
    if missing:
        raise ValueError(f"no digest for {', '.join(missing)}")
    return pinstage.remote_command("install", install_dir, real_install, build_dir, *(f"{f}={want[f]}" for f in files))


def sha256_command(paths: Sequence[str]) -> str:
    return "sha256sum " + " ".join(shlex.quote(p) for p in paths)


def parse_sha256(text: str) -> dict[str, str]:
    """path -> digest from sha256sum's output."""
    out = {}
    for line in text.splitlines():
        f = line.split(None, 1)
        if len(f) == 2 and re.fullmatch(r"[0-9a-f]{64}", f[0]):
            out[f[1].strip().lstrip("*")] = f[0]
    return out


def build_digests(sums: Mapping[str, str], build_dirs: Mapping[str, str],
                  files: Sequence[str] = BUILD_FILES) -> dict[str, dict[str, str]]:
    """label -> file -> digest; ValueError unless every file of every build
    was read and the builds' shed-servers differ."""
    out = {lab: {f: sums.get(f"{d}/{f}") for f in files} for lab, d in build_dirs.items()}
    missing = [f"{build_dirs[lab]}/{f}" for lab, fs in out.items() for f, v in fs.items() if not v]
    if missing:
        raise ValueError(f"cannot read every build's binaries: {', '.join(missing)}")
    servers = [fs["shed-server"] for fs in out.values()]
    if len(set(servers)) != len(servers):
        raise ValueError("two builds' shed-server are the same binary")
    return out  # type: ignore[return-value]


def installed_problems(sums: Mapping[str, str], build_dir: str, install_dir: str, want: Mapping[str, str],
                       files: Sequence[str] = BUILD_FILES) -> list[str]:
    """After the copy: each source must still be the build's (want) and
    each installed file must be the same bytes."""
    problems = []
    for f in files:
        src, dst = sums.get(f"{build_dir}/{f}"), sums.get(f"{install_dir}/{f}")
        if src != want.get(f):
            problems.append(f"{build_dir}/{f} is no longer the binary measured at the start ({src or 'unread'})")
        if dst != want.get(f):
            problems.append(f"{install_dir}/{f} is not the build's {f} after the copy ({dst or 'unread'})")
    return problems


class FcSwitcher:
    """Puts a Firecracker server under test on one of two builds: stop the
    verified server (a pidfd SIGTERM pinned to its start time, binary and
    config: serverid.signal_command), copy the build's binaries into the
    launcher's directory, start it through the verified launcher, and
    verify the new process (its identity, and that /proc/<pid>/exe is the
    build's shed-server by sha256).

    Plan 045 §9 (never over the dev or the installed server's binaries):
    before anything is stopped, at construction and before every switch,
    install_problem must hold no objection (the install directory is the
    verified scratch server's own, under its private root, every path
    resolved on the host), and both binaries of both builds are hashed
    then and again, with both installed files, after the copy."""

    def __init__(self, server, src, expect, launcher: str, install_dir: str, builds: Mapping[str, str],
                 log: Callable[[str], None] = print) -> None:
        from . import serverid as SID

        self.SID = SID
        self.server, self.src, self.expect = server, src, expect
        self.launcher, self.install_dir, self.builds, self.log = launcher, install_dir, dict(builds), log
        self.current: Optional[str] = None
        if not expect.private_root:
            raise ValueError("no private root: the install directory cannot be bound to the scratch server")
        self.ident = SID.fetch(server.ssh_run, src, expect)
        self.real_install = self._check_install(self.ident)
        root_real = SID.parse_realpaths(server.ssh_run(SID.realpaths_command([expect.private_root])).stdout) \
            .get(expect.private_root, "")
        problem = SID.launcher_problem(server.ssh_run(SID.launcher_check_command(launcher)).stdout, launcher, root_real) \
            if root_real else f"the private root {expect.private_root} has no real path on the host"
        if problem:
            raise ValueError(f"not using the launcher: {problem}")
        paths = [f"{d}/{f}" for d in self.builds.values() for f in BUILD_FILES]
        self.sources = build_digests(parse_sha256(server.ssh_run(sha256_command(paths)).stdout), self.builds)
        self.digests = {lab: fs["shed-server"] for lab, fs in self.sources.items()}
        self.current = self.running_build()

    def _check_install(self, ident) -> str:
        """install_problem against ident, resolved on the host now; the
        install directory's real path. Raises ValueError (nothing stopped)."""
        SID = self.SID
        paths = install_paths(self.install_dir, self.builds, ident.exe, self.expect.private_root)
        real = SID.parse_realpaths(self.server.ssh_run(SID.realpaths_command(paths)).stdout)
        problem = install_problem(self.install_dir, self.builds, ident.exe, self.expect.private_root, real)
        if problem:
            raise ValueError(f"not installing: {problem}")
        return real[self.install_dir]

    def running_build(self) -> Optional[str]:
        r = self.server.ssh_run(f"sudo -n sha256sum /proc/{self.ident.pid}/exe")
        got = next(iter(parse_sha256(r.stdout).values()), None)
        return next((lab for lab, d in self.digests.items() if d == got), None)

    def switch(self, label: str) -> None:
        if label == self.current:
            return
        SID = self.SID
        old = SID.fetch(self.server.ssh_run, self.src, self.expect)
        self.real_install = self._check_install(old)
        build = self.builds[label]
        now = parse_sha256(self.server.ssh_run(sha256_command([f"{build}/{f}" for f in BUILD_FILES])).stdout)
        changed = [f for f in BUILD_FILES if now.get(f"{build}/{f}") != self.sources[label][f]]
        if changed:
            raise ValueError(f"not switching: {label}'s {', '.join(changed)} changed since the start")
        chain = SID.parse_ancestors(self.server.ssh_run(SID.ancestors_command(old.pid)).stdout)
        problems = SID.monitor_problems(chain, old.pid)
        if problems:
            raise RuntimeError("not stopping the server: " + "; ".join(problems))
        r = self.server.ssh_run(SID.signal_command(old.pid, old.start, "SIGTERM", old.exe, old.signal_args()))
        if r.returncode != 0 or "SIGNALLED" not in r.stdout:
            raise RuntimeError(f"the stop was refused: {r.stdout} {r.stderr}")
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            st = self.server.ssh_run(f"sudo -n cat /proc/{old.pid}/stat 2>/dev/null || true").stdout
            if SID.start_time(st) != old.start:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError(f"the server (pid {old.pid}) still runs 60 s after SIGTERM")
        r = self.server.ssh_run(install_command(build, self.install_dir, self.real_install, self.sources[label]),
                                timeout=120)
        if r.returncode != 0 or "REFUSED" in r.stdout:
            raise RuntimeError(f"installing {label}: {r.stdout} {r.stderr} (the server is stopped)")
        bad = installed_problems(parse_sha256(r.stdout), build, self.install_dir, self.sources[label])
        if bad:
            raise RuntimeError(f"installing {label}: {'; '.join(bad)} (the server is stopped and not started)")
        r = self.server.ssh_run(SID.launch_command(self.launcher, self.expect.config), timeout=120)
        if r.returncode != 0:
            raise RuntimeError(f"the launcher: {r.stdout} {r.stderr}")
        deadline, last = time.monotonic() + 90, ""
        while time.monotonic() < deadline:
            try:
                got = SID.fetch(self.server.ssh_run, self.src, self.expect)
                if got.pid != old.pid:
                    self.ident = got
                    break
                last = f"still pid {got.pid}"
            except ValueError as e:
                last = str(e)
            time.sleep(2)
        else:
            raise RuntimeError(f"the server started on {label} cannot be verified: {last}")
        if self.running_build() != label:
            raise RuntimeError(f"the started server is not {label}'s shed-server")
        self.current = label
        while subprocess.run(["shed", "-s", self.server.name, "list"], capture_output=True, timeout=30).returncode != 0:
            if time.monotonic() > deadline + 60:
                raise RuntimeError("the restarted server does not list")
            time.sleep(2)
        self.log(f"server on {label}: pid {self.ident.pid}")


def vz_builds_problem(builds: Mapping[str, str], root: str, digests: Mapping[str, Optional[str]]) -> Optional[str]:
    """Why the Mac scratch server may not be switched between builds (each
    a shed-server binary run in place, never copied): each must be a
    regular file whose real path lies under the scratch root's, and the
    builds must differ by digest."""
    from .serverid_mac import under

    rr = os.path.realpath(root)
    for label, b in builds.items():
        rb = os.path.realpath(b)
        if not under(rb, rr):
            return f"the {label} binary {b} resolves to {rb}, not under the scratch root {rr}"
        if not os.path.isfile(rb):
            return f"the {label} binary {b} is not a regular file"
        if not digests.get(label):
            return f"the {label} binary {b} cannot be read"
    if len(set(digests.values())) != len(digests):
        return "two builds are the same binary (by sha256)"
    return None


def file_sha256(path: str) -> Optional[str]:
    import hashlib

    try:
        with open(path, "rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()
    except OSError:
        return None


class VzSwitcher:
    """Puts the Mac scratch server on one of two shed-server binaries: stop
    the verified server, start the other binary with the same config and
    environment (serverid_mac.start), verify it.

    The builds are not run in place: at construction each is copied, by
    the bytes whose digest vz_builds_problem checked, into a fresh
    directory of the switcher's own under the scratch root, pinned by a
    descriptor (`fixtures/pinstage.py`: created 0700, opened from / with
    O_NOFOLLOW, each copy staged exclusively, read back by digest and
    renamed relative to the descriptor). Before every switch the directory
    must still be the pinned one and the copy its digest (read through the
    descriptor); the started process's binary is checked by digest too."""

    def __init__(self, server_name: str, expect, builds: Mapping[str, str], log: Callable[[str], None] = print) -> None:
        import dataclasses

        from . import pinstage
        from . import serverid_mac as SM

        self.SM, self.dc, self.P = SM, dataclasses, pinstage
        self.server_name = server_name
        self.expect, self.builds, self.log = expect, dict(builds), log
        self.digests = self._check()
        self.ident = SM.verify(expect, tuple(self.builds.values()))
        self.copy_dir = os.path.join(os.path.realpath(expect.private_root), f"measure-builds-{uuid.uuid4().hex[:12]}")
        os.mkdir(self.copy_dir, 0o700)
        self.dfd = pinstage.pin(self.copy_dir, self.copy_dir)
        self.copies: dict[str, str] = {}
        for label, b in self.builds.items():
            name = f"shed-server-{label}"
            data, got = pinstage.read_source(os.path.realpath(b))
            if got != self.digests[label]:
                raise ValueError(f"not switching builds: {label}'s binary changed while it was copied")
            tmp, _ = pinstage.stage(self.dfd, name, data, 0o755, got)
            pinstage.commit(self.dfd, tmp, name)
            self.copies[label] = os.path.join(self.copy_dir, name)
        log(f"the builds' verified copies: {self.copy_dir}")
        real = os.path.realpath(self.ident.exe)
        self.current = next((lab for lab, b in self.builds.items() if os.path.realpath(b) == real), None)

    def _check(self) -> dict[str, str]:
        digests = {lab: file_sha256(os.path.realpath(b)) for lab, b in self.builds.items()}
        problem = vz_builds_problem(self.builds, self.expect.private_root, digests)
        if problem:
            raise ValueError(f"not switching builds: {problem}")
        return digests  # type: ignore[return-value]

    def copy_problem(self, label: str) -> Optional[str]:
        """Why label's copy may not be started now (None: it may): the
        directory swapped away from the pinned one, or the copy (read
        through the descriptor) not the build's digest."""
        if not self.P.same_dir(self.dfd, self.copy_dir):
            return f"{self.copy_dir} is no longer the pinned directory"
        try:
            got = self.P.digest_at(self.dfd, os.path.basename(self.copies[label]))
        except (OSError, ValueError) as e:
            return f"{self.copies[label]}: {e}"
        if got != self.digests[label]:
            return f"{self.copies[label]} is {got}, not {label}'s build"
        return None

    def switch(self, label: str) -> None:
        if label == self.current:
            return
        SM = self.SM
        problem = self.copy_problem(label)
        if problem:
            raise ValueError(f"not switching: {problem}")
        binary = self.copies[label]
        allowed = tuple(self.builds.values()) + tuple(self.copies.values())
        old = SM.verify(self.expect, allowed)
        SM.stop(old)
        expect = self.dc.replace(self.expect, binary=binary)
        SM.start(expect, binary, old.config, old.env)
        self.ident = SM.wait_verified(expect, (binary,), old.pid)
        got = file_sha256(os.path.realpath(self.ident.exe))
        if got != self.digests[label]:
            raise RuntimeError(f"the started server runs {self.ident.exe} ({got}), not {label}'s binary")
        self.expect, self.current = expect, label
        self.wait_ready(label)
        self.log(f"server on {label}: pid {self.ident.pid} ({binary})")

    def wait_ready(self, label: str, timeout: float = 60, sleep: Callable[[float], None] = time.sleep,
                   now: Callable[[], float] = time.monotonic,
                   probe: Optional[Callable[[], bool]] = None) -> None:
        """Waits until the server answers `shed list`; raises RuntimeError
        when it has not by timeout (a measurement against a server that
        never came up is no measurement)."""
        if probe is None:
            def probe() -> bool:
                return subprocess.run(["shed", "-s", self.server_name, "list"],
                                      capture_output=True, timeout=30).returncode == 0
        deadline = now() + timeout
        while not probe():
            if now() >= deadline:
                raise RuntimeError(f"the server on {label} did not answer `shed list` within {timeout:.0f} s")
            sleep(1)


# --- gated creates with and without gate credentials ------------------------------------------


class CredsLegs:
    """alice's gated creates with gate credentials and without them, one of
    each in turn, each with the reference source answering for her (an
    empty answer, plus the two gate credentials on the `with` leg). Enter
    it to enrol the identities and her delivery machine."""

    def __init__(self, server, backend: str, image: str, rules: str, ssh_host: Optional[str], work: str,
                 log: Callable[[str], None] = print) -> None:
        self.server, self.backend, self.image, self.rules = server, backend, image, rules
        self.ssh_host, self.work, self.log = ssh_host, work, log
        self._stack = ExitStack()
        self.users = None
        self.setup = None

    def __enter__(self) -> "CredsLegs":
        from . import gatecred as GC
        from .identity import users_environment

        try:
            self.users = self._stack.enter_context(
                users_environment(self.backend, self.server, reconfigure=False, image=self.image))
            self.setup = self._stack.enter_context(
                GC.alice_source(self.users, self.ssh_host, self.work, GC.new_values()))
        except BaseException:
            self._stack.close()
            raise
        return self

    def __exit__(self, *exc) -> None:
        self._stack.close()

    def create(self, name: str, gate: bool) -> dict:
        alice = self.users.alice
        src = self.setup.start(gate=gate, label="with" if gate else "without")
        try:
            offset = self.server._log_offset()
            args = ["create", name, "--no-sync", "--network", "gated", "--rules", self.rules]
            if self.image:
                args += ["--image", self.image]
            t0 = time.monotonic()
            r = alice.cli(*args, timeout=600)
            wall = round((time.monotonic() - t0) * 1000)
            if r.returncode != 0:
                raise RuntimeError(f"alice: create {name}: exit {r.returncode}: {r.stderr[-600:]}")
            t, _ = self.server._read_timing(name, offset)
            row = row_of(name, t, wall, "gated")
            self.check_state(name, gate)
            return row
        finally:
            src.stop()

    def check_state(self, name: str, gate: bool, timeout: float = 120) -> None:
        """After a timed sample (untimed): with gate credentials both are
        `held`; without, the shed has none. RuntimeError otherwise (the
        sample measured something else)."""
        from . import gatecred as GC

        deadline = time.monotonic() + timeout
        while True:
            r = self.users.alice.cli("--json", "network", "show", name, timeout=60)
            problem = f"shed network show: exit {r.returncode}"
            if r.returncode == 0:
                got = GC.gate_states(json.loads(r.stdout or "{}"))
                problem = GC.states_problem(got, "held") if gate else (
                    f"gate credentials {sorted(got)} on a create without them" if got else None)
            if problem is None:
                return
            if time.monotonic() > deadline:
                raise RuntimeError(f"{name}: {problem}")
            time.sleep(2)

    def delete(self, name: str) -> None:
        r = self.users.alice.cli("delete", name, "-f", timeout=300)
        if r.returncode != 0:
            self.server.delete(name, ignore_missing=True)

    def run(self, n: int, prefix: str) -> dict[str, list[dict]]:
        legs: dict[str, list[dict]] = {"without": [], "with": []}
        for i in range(n):
            for leg in ("without", "with"):
                name = f"{prefix}-{leg[0]}{i}"
                try:
                    row = self.create(name, leg == "with")
                    legs[leg].append(row)
                    self.log(f"{name}: {leg} gate credentials: wall {row['wall_ms']} ms, total {row['total_ms']} ms, "
                             f"delivery {row['delivery_ms']} ms, agent {row['agent_ms']} ms")
                finally:
                    self.delete(name)
        return legs


def missing_samples(rows: Sequence[Mapping], keys: Sequence[str] = CRITERION9_REQUIRED) -> list[str]:
    """The rows missing a sample of keys (an incomplete run)."""
    out = []
    for r in rows:
        missing = [k for k in keys if r.get(k) is None]
        if missing:
            out.append(f"{r.get('name')}: no {', '.join(missing)}")
    return out


def leg_samples(rows: Sequence[Mapping]) -> dict[str, list[float]]:
    return {k: [r[k] for r in rows if r.get(k) is not None] for k in ("wall_ms", "total_ms", "delivery_ms", "agent_ms")}


def creds_table(legs: Mapping[str, Sequence[Mapping]]) -> str:
    rows = []
    for leg in ("without", "with"):
        s = leg_samples(legs.get(leg, ()))
        rows.append([leg, len(legs.get(leg, ())), p50(s["wall_ms"]), p50(s["total_ms"]), p50(s["delivery_ms"]),
                     p50(s["agent_ms"])])
    return render_table(["gate credentials", "creates", "wall_p50", "total_p50", "delivery_p50", "agent_p50"], rows)


def judge_criterion9(legs: Mapping[str, Sequence[Mapping]]) -> tuple[bool, str, list[str]]:
    """Criterion 9 on both legs: (ok, why, problems). A leg with no create,
    or a sample missing any of CRITERION9_REQUIRED (the delivery phase
    included), is a problem and no result, whatever the timings say."""
    problems = []
    for leg in ("without", "with"):
        rows = legs.get(leg) or ()
        if not rows:
            problems.append(f"{leg}: no creates")
        problems += [f"{leg}: {b}" for b in missing_samples(rows)]
    ok, why = criterion9(leg_samples(legs.get("without") or ()), leg_samples(legs.get("with") or ()),
                         metrics=CRITERION9_METRICS)
    if not ok:
        problems.append(f"criterion 9: {why}")
    return ok and not problems, why, problems


def rounds_problem(runs: Sequence[Mapping], labels: Sequence[str] = ("main", "branch"),
                   minimum: int = CRITERION8_MIN_ROUNDS) -> Optional[str]:
    """Why the criterion-8 runs are no result (None: they are): fewer than
    minimum complete runs of a build, or two runs of one build in a row
    (they alternate)."""
    order = [r.get("build") for r in runs]
    for a, b in zip(order, order[1:]):
        if a == b:
            return f"two {a} runs in a row: the builds did not alternate ({order})"
    for lab in labels:
        n = sum(1 for r in runs if r.get("build") == lab and r.get("creates"))
        if n < minimum:
            return f"{n} complete {lab} run(s), not {minimum}: criterion 8 is {minimum} alternating rounds"
    return None


# What a create that sent its user's delivery machine (or the account
# service) a request logs (internal/delivery source.go, hosted.go,
# service.go, values.go: `delivery: request <id> ... for shed "<name>"`;
# a request not sent logs `delivery: request for shed ... not sent`), and a
# request for gate credentials (internal/gatecred/lifecycle).
_SENT_RE = r'delivery: request (?!for shed )\S+ .*for shed {q}'
_GATE_REQ_RE = r'shed {n}: the \w+ request for its gate credentials'
# The gate CA a gated shed's create makes (internal/gatecred KeyFileName,
# in the shed's instance directory) and installs in the guest
# (internal/gatecred CertPath).
CA_KEY_FILE = "gate-ca-key.pem"
GUEST_CA_CERT = "/usr/local/share/ca-certificates/shed-gate.crt"


def open_create_problems(name: str, log_text: str, ca_key_exists: Optional[bool],
                         guest_ca_exists: Optional[bool]) -> list[str]:
    """Plan 045 criterion 8 beyond the timings: an open create made no CA
    (no CA_KEY_FILE in its instance directory, none in the guest) and sent
    no source request (the server's log since the create). None for an
    existence is "could not be read", a problem too."""
    out = []
    q = re.escape(json.dumps(name))
    lines = [ln for ln in log_text.splitlines()
             if re.search(_SENT_RE.format(q=q), ln) or re.search(_GATE_REQ_RE.format(n=re.escape(name)), ln)]
    if lines:
        out.append(f"{name}: the open create sent {len(lines)} source request(s) (server log)")
    if ca_key_exists is None:
        out.append(f"{name}: its instance directory's {CA_KEY_FILE} could not be checked")
    elif ca_key_exists:
        out.append(f"{name}: the open create made a gate CA ({CA_KEY_FILE})")
    if guest_ca_exists is None:
        out.append(f"{name}: the guest's {GUEST_CA_CERT} could not be checked")
    elif guest_ca_exists:
        out.append(f"{name}: the open shed's guest holds the gate CA ({GUEST_CA_CERT})")
    return out


def guest_ca_exists(server, name: str) -> Optional[bool]:
    """Whether the guest holds the gate CA (None: the check did not run)."""
    try:
        r = server.exec(name, ["bash", "-c", f"if [ -e {GUEST_CA_CERT} ]; then echo CA-YES; else echo CA-NO; fi"])
    except Exception:  # noqa: BLE001 - any failure is "not checked"
        return None
    out = (r.stdout or "").split()
    return True if "CA-YES" in out else False if "CA-NO" in out else None


def open_report(path: Optional[str]):
    """The --json report, created now (before anything runs) exclusively in
    a verified output directory (`pinstage.create_exclusive`: an existing
    file or a link is refused); None without --json."""
    if not path:
        return None
    from . import pinstage

    return pinstage.create_exclusive(path)


def unique_prefix(kind: str) -> str:
    return f"measure-{kind}-{uuid.uuid4().hex[:6]}"

