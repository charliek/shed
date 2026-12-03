"""Shed server fixtures: `LocalServer` + `RemoteServer`.

Both classes drive a running `shed-server` via the `shed` CLI:

    shed -s <name> create / exec / delete / list

`shed -s <name>` resolves through `~/.shed/config.yaml` and selects either
a local server (HTTP to `localhost:<port>`) or a remote one (HTTP+SSH to
the named host). Most operations are identical between local and remote;
the only meaningful divergence is *where the server log lives*:

  - brew-installed Mac shed-server: a file at
    `/opt/homebrew/var/log/shed-server.log`. `LocalServer(log_path=...)`.
  - deb-installed Linux shed-server: journald via
    `journalctl -u shed-server`. `RemoteServer(remote_log_path=None)`.
  - parallel-dev shed-server (Mac or Linux, launched via the Makefile's
    `dev-server-up`/`-fc` targets): a known file at
    `~/.shed/dev/server.log` (Mac) or `/tmp/shed-server-dev.log`
    (remote). `LocalServer(log_path=...)` or
    `RemoteServer(remote_log_path=...)`.

That divergence is encapsulated in `_log_offset` + `_read_log_since`.

Fabric is intentionally NOT used here (see §16): for the MVP, plain
`subprocess` + `ssh` covers everything we need. Fabric earns its place
later for deploy-dev-binary-then-capture-logs flows; until then it's
unnecessary surface.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union

import pytest
import yaml

from .timing import PhaseTimings, parse_timing_line


# Budget for finding the PhaseTimer log line for a create. Per-iteration
# subprocess timeouts (LocalServer journalctl: 5 s, RemoteServer ssh:
# 10 s) plus a 200 ms sleep between probes mean a stuck log-reader can
# eat most of this budget on one iteration — that's intentional. We
# bound the WALL CLOCK, not the iteration count, so a single slow
# journalctl call still terminates the probe.
TIMING_LOOKUP_BUDGET_S = 15.0
TIMING_LOOKUP_INTERVAL_S = 0.2


# Default per-backend ceilings for the AGENT-phase timing assertion.
# Calibrated to tolerate normal variance on a moderately-loaded host
# while still flagging a ~300 ms+ regression on a healthy run.
#
# SCOPE: AGENT phase only (vsock dial + healthPoll + first health
# response). This ceiling is structurally identical between dev and
# release builds — `make build` and the brew/deb binary share the same
# agent path. Use `test_create_agent_p50` to gate on regressions here.
#
# OUT OF SCOPE: the ROOTFS phase. The upper-allocation path diverges
# sharply between dev and release builds:
#   - Release builds: pre-formatted template clone, sub-100 ms.
#   - Dev builds without SHED_BUILD_TOOLS_REF: in-guest mkfs.ext4, ~4 s.
# That divergence is intentional — see
# `internal/version/buildtools.go:BuildToolsRefForTag` returning `""`
# for non-release version strings. Rootfs is gated by
# `test_create_rootfs_template_present`, which skips cleanly on dev
# builds rather than firing as a false-positive against THIS ceiling.
# The split is what makes it safe to run the integration suite against
# dev binaries — see the module-level comment in
# `tests/integration/test_smoke.py` for the full rationale.
#
# Keys are the full backend names as reported by the server's PhaseTimer
# line (`backend=vz` / `backend=firecracker`), NOT the short pytest-param
# labels ("vz" / "fc"). Keeping them aligned with the server's own
# identifier avoids a translation layer at the call site.
#
# Calibration data:
#   - VZ (this mac, post-§15 1a healthPoll cut): median ~1551 ms,
#     range ~1450-1700. Ceiling 2200 leaves ~500 ms regression budget.
#   - Firecracker (mini3 v0.5.6 .deb, 19+ day uptime, 2026-05-29):
#     median ~2405 ms agent phase, range ~1955-3005 across 5 isolated
#     samples. Higher than #126's apples-to-apples measurement
#     (median 1804 ms on a fresh dev binary in May 2026) — production
#     variance is wider than a single benchmarking session showed.
#     Ceiling 2900 ms accommodates today's p50 + headroom for normal
#     load drift without crying wolf, while still catching a 500ms+
#     regression. Tighten when Phase 1's healthPoll cut ships to FC
#     users (the next release will bring agent_p50 down on FC too).
DEFAULT_AGENT_P50_MS = {
    "vz": 2200,
    "firecracker": 2900,
}


def resolve_server_entry(name: str, timeout: int = 10, env: Optional[dict] = None) -> Optional[dict]:
    """Return the `~/.shed/config.yaml` entry for `name`, or None.

    Runs `shed --json server list` and finds the dict whose `name`
    matches — the single parser both `LocalServer._resolve_ssh_endpoint`
    and the dev-control primitives (`fixtures/devcontrol.py`) share, so
    the `shed --json server list` shape (and its failure modes) is
    decoded in exactly one place.
    """
    try:
        r = subprocess.run(
            ["shed", "--json", "server", "list"],
            capture_output=True, text=True, timeout=timeout, env=env,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return None
    if r.returncode != 0:
        return None
    try:
        entries = json.loads(r.stdout) or []
    except json.JSONDecodeError:
        return None
    for e in entries:
        if isinstance(e, dict) and e.get("name") == name:
            return e
    return None


def config_entry(name: str, config_path: Optional[Path] = None) -> Optional[dict]:
    """The raw entry `name` of the CLI's config file (`~/.shed/config.yaml`,
    honouring `$HOME`), or None when the file or the entry is missing or
    unreadable. It holds what `shed --json server list` does not report:
    `auth_mode`, `api_url`, `tls_cert_fingerprint` and the client
    certificate's `client_cert_file` and `client_key_file`."""
    path = config_path if config_path is not None else Path.home() / ".shed" / "config.yaml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return None
    servers = data.get("servers") if isinstance(data, dict) else None
    entry = servers.get(name) if isinstance(servers, dict) else None
    return entry if isinstance(entry, dict) else None


def full_server_entry(name: str, timeout: int = 10, env: Optional[dict] = None,
                      config_path: Optional[Path] = None) -> Optional[dict]:
    """The entry for `name` as the CLI reports it (resolve_server_entry),
    with the raw config entry (config_entry) merged under it: the keys the
    JSON list leaves out (auth mode, API URL, TLS pin, client certificate)
    come from the file, and every key the list reports wins. None when the
    CLI does not list `name`."""
    listed = resolve_server_entry(name, timeout=timeout, env=env)
    if listed is None:
        return None
    if config_path is None and env and env.get("HOME"):
        config_path = Path(env["HOME"]) / ".shed" / "config.yaml"
    return {**(config_entry(name, config_path) or {}), **listed}


def client_cert_pair(name: str, config_path: Optional[Path] = None) -> Optional[tuple[str, str]]:
    """The `(cert, key)` file pair the CLI keeps for an mtls entry, or None.

    Read straight from the CLI's config file (config_entry), because
    `shed --json server list` does not report the certificate paths. None
    when the file, the entry or either path is missing: a token or open
    entry has no certificate.
    """
    entry = config_entry(name, config_path)
    if entry is None:
        return None
    cert, key = entry.get("client_cert_file"), entry.get("client_key_file")
    if not cert or not key:
        return None
    return str(cert), str(key)


# A shed-server version string, as `GET /api/info` reports it: goreleaser's
# `X.Y.Z` for a release, `git describe --tags --always --dirty` for a
# `make build` (`vX.Y.Z`, `vX.Y.Z-N-gSHA`, `...-dirty`, or a bare SHA), and
# `dev` for an un-stamped `go build`.
_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(.*)$")
# The only suffixes a RELEASE carries: none, or a prerelease tag's.
_RELEASE_SUFFIX_RE = re.compile(r"^(-(rc|alpha|beta)(\.?\d+)*)?$")


def parse_release_version(version: Optional[str]) -> Optional[tuple[int, int, int]]:
    """Return `(major, minor, patch)` for a RELEASED shed-server version, or
    None for anything that is not a release.

    None means "a source build, or unknown": `dev`, a bare commit SHA, a
    `git describe` build past or on top of its tag (`v0.9.0-3-gabc1234`,
    `v0.9.0-dirty`), a goreleaser snapshot (`0.9.0-SNAPSHOT-abc1234`). Those
    carry the version they name PLUS whatever changed since, so they must
    count as new, never as the old release they name. A clean build exactly at
    a tag (`v0.9.0`) is that release's code and parses as it. A prerelease
    (`0.9.1-rc.1`) parses as its `X.Y.Z`: an rc of 0.9.1 carries 0.9.1's fixes.
    """
    if not version:
        return None
    m = _VERSION_RE.match(version.strip())
    if m is None or not _RELEASE_SUFFIX_RE.match(m.group(4)):
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def released_before(version: Optional[str], minimum: str) -> bool:
    """Whether `version` is a released shed-server older than `minimum`.

    Source builds and unknown versions are never "before" anything: the
    version gate exists to skip released servers that predate a fix, not to
    hide a dev build that should carry it.
    """
    floor = parse_release_version(minimum)
    if floor is None:
        raise ValueError(f"minimum {minimum!r} is not a release version")
    got = parse_release_version(version)
    return got is not None and got < floor


@dataclass
class ShedHandle:
    """A reference to a successfully-created shed.

    `timings` is None when the server is too old to emit PhaseTimer lines
    (pre-v0.5.4) or when the log fetch failed. Tests that need timing data
    should check for None and skip with a clear reason.

    `template_fallback` is True if the server logged
    `[<name>] upper template unavailable ...; formatting in guest` during
    this create — i.e., the VZ upper-template fast path was inactive and
    the writable upper was instead created raw, with the in-guest
    initramfs `mkfs.ext4`'ing it on first boot. This is the canonical
    "dev binary or `SHED_BUILD_TOOLS_REF` unset" signal and is what
    `test_create_agent_p50` / `test_create_rootfs_template_present` use
    to skip cleanly instead of false-positive on the resulting ~4 s
    cost. FC has no host-side template path; this flag stays False on
    FC regardless. See `internal/vz/orchestrator.go:249` for the
    emitter and the module-level comment in
    `tests/integration/test_smoke.py` for the split-gate rationale.
    """

    name: str
    timings: Optional[PhaseTimings] = None
    template_fallback: bool = False


class LocalServer:
    """Drives a shed-server reachable via the local `shed` CLI.

    `name` is the entry in `~/.shed/config.yaml` (e.g. `my-server` for the
    brew-installed mac server, or `mini3` for a remote shed-server). The
    `backend` field is the string the server reports ("vz" or "firecracker"
    today; matches the PhaseTimer `backend=` token).

    `log_path`, when set, points at a file the server writes to (homebrew
    default: /opt/homebrew/var/log/shed-server.log). When None the class
    falls back to journald.
    """

    def __init__(
        self,
        name: str,
        backend: str,
        log_path: Optional[Path] = None,
        env: Optional[dict] = None,
        home: Optional[Path] = None,
    ) -> None:
        self.name = name
        self.backend = backend
        self.log_path = log_path
        # Who the CLI and ssh run as: None is the developer (this process's
        # environment and HOME); a test identity's environment (its own HOME
        # and an ssh shim first on PATH) and HOME make every command this
        # object runs that identity's (`as_person`).
        self.env = env
        self.home = home

    # ------------------------------------------------------------------
    # Availability
    # ------------------------------------------------------------------

    def available(self) -> bool:
        """Whether this server can actually be reached from this host.

        Returns False (not raises) so the calling fixture can skip cleanly.

        Probes via `shed -s NAME list`. This has a minor side effect
        (the CLI may rewrite `~/.shed/config.yaml`'s `sheds:` map on
        completion); a side-effect-free probe via `/api/info` is a
        follow-up, tracked in §16 as a "first big test" improvement.
        """
        if not shutil.which("shed", path=(self.env or os.environ).get("PATH")):
            return False
        try:
            r = subprocess.run(
                ["shed", "-s", self.name, "list"],
                capture_output=True, env=self.env,
                text=True,
                timeout=10,
            )
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            return False
        return r.returncode == 0

    def server_version(self, timeout: float = 5.0) -> Optional[str]:
        """The server's version string from `GET /api/info`, or None.

        Reads the endpoint the CLI itself uses (the entry's `endpoint` in
        `shed --json server list`). A TLS server's certificate is pinned by the
        CLI, not by a CA, so the read skips verification — it only needs the
        version string. An mtls listener refuses a handshake without a client
        certificate, so the entry's own certificate (`client_cert_pair`) is
        presented when it has one; the `available()` probe has just renewed it
        if it was near expiry. Without one the version is unknown (None), as it
        is for any unreachable server.
        """
        info = self.info(timeout)
        version = info.get("version") if isinstance(info, dict) else None
        return version if isinstance(version, str) and version else None

    def info(self, timeout: float = 5.0) -> Optional[dict]:
        """`GET /api/info` as this object's identity sees it, or None
        (`server_version` says how it is read)."""
        entry = resolve_server_entry(self.name, env=self.env)
        endpoint = entry.get("endpoint") if entry else None
        if not endpoint:
            return None
        url = endpoint.rstrip("/") + "/api/info"
        ctx = None
        if url.startswith("https://"):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            pair = client_cert_pair(self.name, (self.home / ".shed" / "config.yaml") if self.home else None)
            if pair is not None:
                try:
                    ctx.load_cert_chain(*pair)
                except OSError:
                    # Unreadable or mismatched files: try without, which an
                    # open or token server still answers.
                    pass
        try:
            with urllib.request.urlopen(url, timeout=timeout, context=ctx) as resp:
                info = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError):
            return None
        return info if isinstance(info, dict) else None

    def features(self) -> list[str]:
        """The feature tokens `/api/info` lists ([] when it cannot be read)."""
        feats = (self.info() or {}).get("features")
        return [f for f in feats if isinstance(f, str)] if isinstance(feats, list) else []

    def skip_if_released_before(self, minimum: str, needs: str) -> None:
        """Skip the calling test when this server is a RELEASED version older
        than `minimum` (see `released_before`); `needs` says what it lacks.

        A source build (`make build`, any `git describe` shape) or an
        unreadable version never skips: the gate is for released servers that
        predate the fix, and a dev server is exactly what should be tested.
        """
        version = self.server_version()
        if released_before(version, minimum):
            pytest.skip(
                f"{self.name} runs released shed-server {version}, older than "
                f"{minimum}: {needs}"
            )

    # ------------------------------------------------------------------
    # Shed lifecycle
    # ------------------------------------------------------------------

    def create(
        self,
        name: str,
        image: Optional[str] = "base",
        repo: Optional[str] = None,
        local_dir: Optional[str] = None,
        add_dirs: Optional[list[str]] = None,
        from_snapshot: Optional[str] = None,
        timeout: int = 180,
        network: Optional[str] = None,
    ) -> ShedHandle:
        """Create a shed and return a handle.

        Captures the server log offset before the create, then attempts to
        find the PhaseTimer line for this shed afterward. Caller MUST
        delete the shed (the `test_shed_name` fixture in conftest.py does
        this automatically).

        `image` and `from_snapshot` are mutually exclusive at the server
        (see `internal/api/handlers.go`); pass `image=None` together with
        `from_snapshot=...` to skip the `--image` flag.
        """
        cmd = ["shed", "-s", self.name, "create", name]
        if image is not None:
            cmd += ["--image", image]
        if repo is not None:
            cmd += ["--repo", repo]
        if local_dir is not None:
            cmd += ["--local-dir", local_dir]
        for d in add_dirs or []:
            cmd += ["--add-dir", d]
        if from_snapshot is not None:
            cmd += ["--from-snapshot", from_snapshot]
        if network is not None:
            cmd += ["--network", network]

        offset = self._log_offset()
        r = subprocess.run(cmd, capture_output=True, env=self.env, text=True, timeout=timeout)
        if r.returncode != 0:
            raise AssertionError(
                f"shed create failed (exit {r.returncode}) on {self.name}: "
                f"stdout={r.stdout!r} stderr={r.stderr!r}"
            )
        timings, template_fallback = self._read_timing(name, offset)
        return ShedHandle(
            name=name, timings=timings, template_fallback=template_fallback,
        )

    def exec(
        self,
        name: str,
        cmd: list[str],
        timeout: int = 60,
    ) -> subprocess.CompletedProcess:
        """Run a command inside the shed via `shed exec`."""
        full = ["shed", "-s", self.name, "exec", name, "--"] + cmd
        return subprocess.run(full, capture_output=True, env=self.env, text=True, timeout=timeout)

    def stop(self, name: str, timeout: int = 60) -> None:
        """Stop a running shed via `shed stop` (fail-loud)."""
        r = subprocess.run(
            ["shed", "-s", self.name, "stop", name],
            capture_output=True, env=self.env, text=True, timeout=timeout,
        )
        if r.returncode != 0:
            raise AssertionError(
                f"shed stop failed (exit {r.returncode}) on {self.name}: "
                f"stdout={r.stdout!r} stderr={r.stderr!r}"
            )

    def start(self, name: str, timeout: int = 120) -> None:
        """Start a stopped shed via `shed start` (fail-loud)."""
        r = subprocess.run(
            ["shed", "-s", self.name, "start", name],
            capture_output=True, env=self.env, text=True, timeout=timeout,
        )
        if r.returncode != 0:
            raise AssertionError(
                f"shed start failed (exit {r.returncode}) on {self.name}: "
                f"stdout={r.stdout!r} stderr={r.stderr!r}"
            )

    def ssh_exec(
        self,
        name: str,
        raw_command: str,
        timeout: int = 60,
    ) -> subprocess.CompletedProcess:
        """Drive the SSH wire directly with a raw command string,
        bypassing the `shed exec` CLI's argv quoter.

        This exercises the server-side `bash -lc` wrap on the same path
        OpenSSH, Zed Remote-SSH, VS Code Remote-SSH, and JetBrains
        Gateway take. The `shed exec` CLI path is covered by
        `exec(...)` above; use *this* helper when you want to assert
        that shell metacharacters in the raw command actually fire on
        the server side. Connection params are resolved by `ssh_argv`.
        """
        return subprocess.run(
            self.ssh_argv(name, raw_command),
            capture_output=True, env=self.env,
            text=True,
            timeout=timeout,
        )

    def ssh_argv(self, name: str, raw_command: str, pty: bool = False) -> list[str]:
        """Build the raw `ssh` argv for `name`'s shed running `raw_command`.

        Shared by `ssh_exec` (text) and `ssh_exec_binary` (bytes), and
        exposed so a test that drives the channel directly lines up with
        the same connection params the CLI would have used.

        Resolves connection params (host, SSH port, known-hosts file) via
        the server entry (`_ssh_connect_params`). Uses `~/.shed/known_hosts`
        with StrictHostKeyChecking=yes when it exists (the file the CLI
        populates at create-time); falls back to StrictHostKeyChecking=no
        for fresh test environments. The integration suite only ever talks
        to known-good test sheds, so the fallback is safe.

        Forces the channel type regardless of the client's `RequestTTY`
        config: `-T` (default) drives the non-PTY exec path — the channel
        shape Zed/VS Code/rsync use and the one issue #222 concerns (a stray
        PTY would line-discipline-mangle a binary round-trip) — while
        `pty=True` passes `-tt` to force the interactive PTY path.
        """
        host, port, known_hosts = self._ssh_connect_params()
        argv = [
            "ssh",
            "-tt" if pty else "-T",
            "-p", str(port),
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
        ]
        if known_hosts is not None:
            argv += [
                "-o", f"UserKnownHostsFile={known_hosts}",
                "-o", "StrictHostKeyChecking=yes",
            ]
        else:
            argv += ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
        argv += [f"{name}@{host}", raw_command]
        return argv

    def ssh_exec_binary(
        self,
        name: str,
        raw_command: str,
        input: bytes,
        timeout: int = 60,
    ) -> "subprocess.CompletedProcess[bytes]":
        """Like `ssh_exec`, but pipes binary `input` to the remote command
        and captures raw stdout BYTES (no text-mode newline translation).

        This drives the non-PTY exec channel as an 8-bit-clean binary pipe
        — the channel shape Zed Remote-SSH uses — so a test can assert
        byte-perfect round-trips through the agent's framed protocol
        (issue #222). `subprocess.run(input=...)` uses `communicate()`
        under the hood, so it writes stdin, drains stdout/stderr, and
        closes cleanly without deadlock; `timeout` bounds the whole call.
        """
        return subprocess.run(
            self.ssh_argv(name, raw_command),
            input=input,
            capture_output=True, env=self.env,
            timeout=timeout,
        )

    def _ssh_connect_params(self) -> tuple[str, int, Optional[Path]]:
        """Return (host, ssh_port, known_hosts) for raw `ssh` invocations.

        For LocalServer the host is the localhost-mapped ssh_port from
        `~/.shed/config.yaml`. Subclasses (RemoteServer) override to
        return the remote host's address. Known-hosts path is
        ~/.shed/known_hosts (per `config.GetKnownHostsPath` — the same
        file `shed console` uses), or None if it doesn't exist yet.
        """
        # The CLI's known-hosts default; only set if it exists so a
        # fresh test environment skips StrictHostKeyChecking rather than
        # failing with "no known-hosts file."
        kh = (self.home or Path.home()) / ".shed" / "known_hosts"
        if not kh.exists():
            kh = None
        host, port = self._resolve_ssh_endpoint()
        return host, port, kh

    def _resolve_ssh_endpoint(self) -> tuple[str, int]:
        """LocalServer: assume the server hosts the shed on localhost.

        Reads the SSH port from the server's config via the `shed`
        CLI's view of the server entry; falls back to 2222 (the brew
        default).
        """
        entry = resolve_server_entry(self.name, timeout=5, env=self.env)
        if entry is not None:
            try:
                return entry.get("host", "localhost"), int(entry.get("ssh_port", 2222))
            except (TypeError, ValueError):
                pass
        return "localhost", 2222

    def delete(self, name: str, ignore_missing: bool = False) -> None:
        """Delete a shed.

        Default is FAIL-LOUD (`ignore_missing=False`): if the delete
        fails (including "shed not found"), the test sees an
        AssertionError. Pass `ignore_missing=True` only from cleanup
        teardown, where you want best-effort delete that doesn't
        confuse a real-bug signal.
        """
        try:
            r = subprocess.run(
                ["shed", "-s", self.name, "delete", name, "-f"],
                capture_output=True, env=self.env,
                text=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            if ignore_missing:
                return
            raise
        if r.returncode != 0 and not ignore_missing:
            raise AssertionError(
                f"shed delete failed: exit={r.returncode} stderr={r.stderr}"
            )

    # How long a clean-up delete may take, and how long a deleted shed may
    # still be listed (a remote delete settles asynchronously). CloudServer
    # widens both.
    CLEANUP_DELETE_TIMEOUT = 120
    CLEANUP_GONE_TIMEOUT = 60
    CLEANUP_POLL_INTERVAL = 2

    def shed_listed(self, name: str) -> Optional[bool]:
        """Whether `shed --json list` on this entry lists `name`; None when
        the list itself failed (so nobody can say the shed is gone)."""
        try:
            r = self.cli("--json", "list", timeout=60)
        except subprocess.TimeoutExpired:
            return None
        if r.returncode != 0:
            return None
        try:
            sheds = json.loads(r.stdout or "[]")
        except json.JSONDecodeError:
            return None
        if not isinstance(sheds, list):
            return None
        return any(isinstance(s, dict) and s.get("name") == name for s in sheds)

    def ensure_deleted(self, name: str, *, earlier: Optional[list[str]] = None) -> None:
        """Clean-up that cannot pass quietly: delete `name` through this CLI
        entry (an admin's, or the implicit user's, so it may delete any
        shed) unless it is already gone, then VERIFY that it is gone,
        polling while a delete settles. Raises AssertionError naming the
        shed and the server, with every failed attempt (`earlier` holds the
        caller's own), when it is still listed or the list cannot be read:
        a shed left behind may be a billed cloud VM.

        A name that was never created is fine: it is simply not listed."""
        problems = list(earlier or [])
        if self.shed_listed(name) is not False:
            try:
                r = self.cli("delete", name, "-f", timeout=self.CLEANUP_DELETE_TIMEOUT)
                if r.returncode != 0:
                    problems.append(
                        f"`shed -s {self.name} delete {name} -f` exited {r.returncode}: "
                        f"{(r.stderr or r.stdout).strip()[-500:]!r}"
                    )
            except subprocess.TimeoutExpired:
                problems.append(
                    f"`shed -s {self.name} delete {name} -f` timed out after {self.CLEANUP_DELETE_TIMEOUT} s"
                )
        deadline = time.monotonic() + self.CLEANUP_GONE_TIMEOUT
        while True:
            listed = self.shed_listed(name)
            if listed is False:
                return
            if time.monotonic() >= deadline:
                break
            time.sleep(self.CLEANUP_POLL_INTERVAL)
        state = "is still listed" if listed else "could not be confirmed gone (`shed --json list` failed)"
        raise AssertionError(
            f"CLEAN-UP FAILED: shed {name!r} on server {self.name!r} {state}; it may still be running "
            f"(and, on a remote backend, billed). Delete it by hand: shed -s {self.name} delete {name} -f. "
            f"Attempts: {'; '.join(problems) or 'none failed'}"
        )

    def list_shed_names(self) -> list[str]:
        """Return the list of shed names known to the server.

        `shed --json list` emits a bare JSON array of `shedJSON`
        objects (see `cmd/shed/shed.go:runList`); we extract the `name`
        field of each. Returns `[]` on any parsing or connectivity
        failure since the primary use is positive assertions in tests
        ("did my create show up?"); a quiet `[]` makes the assertion
        fail with a clear message rather than crash the test runner.
        """
        try:
            r = subprocess.run(
                ["shed", "--json", "-s", self.name, "list"],
                capture_output=True, env=self.env,
                text=True,
                timeout=10,
            )
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return []
        if r.returncode != 0:
            return []
        try:
            sheds = json.loads(r.stdout)
        except json.JSONDecodeError:
            return []
        if not isinstance(sheds, list):
            return []
        return [s["name"] for s in sheds if isinstance(s, dict) and "name" in s]

    def list_images(self) -> list[dict]:
        """Return the server's images (the `GET /api/images` wire shape).

        `shed --json image ls` emits `config.ImagesResponse`
        (`{"images": [...]}`, see `cmd/shed/image.go:runImageList`); we
        return that array of image dicts. Raises on a failed call so a
        misconfigured server surfaces loudly (unlike `list_shed_names`,
        callers here assert on field presence, not just membership).
        """
        r = subprocess.run(
            ["shed", "--json", "-s", self.name, "image", "ls"],
            capture_output=True, env=self.env,
            text=True,
            timeout=15,
        )
        if r.returncode != 0:
            raise AssertionError(
                f"shed image ls failed (exit {r.returncode}) on {self.name}: "
                f"stdout={r.stdout!r} stderr={r.stderr!r}"
            )
        resp = json.loads(r.stdout)
        return resp.get("images") or []

    def list_tunnels(self) -> dict:
        """Return active tunnels keyed by shed name.

        `shed --json tunnels list` emits a bare JSON object mapping shed
        name -> tunnel entry (see `cmd/shed/tunnels.go:runTunnelsList`).
        Raises on a failed call so a misconfigured client surfaces loudly;
        callers assert on the entry's fields (e.g. `pid`). Note: tunnel
        state is client-side (~/.shed/tunnel-state.json) and not actually
        per-server, but we key off the same CLI the suite uses everywhere.
        """
        r = subprocess.run(
            ["shed", "--json", "-s", self.name, "tunnels", "list"],
            capture_output=True, env=self.env,
            text=True,
            timeout=15,
        )
        if r.returncode != 0:
            raise AssertionError(
                f"shed tunnels list failed (exit {r.returncode}) on {self.name}: "
                f"stdout={r.stdout!r} stderr={r.stderr!r}"
            )
        return json.loads(r.stdout or "{}")

    def cli(self, *args: str, timeout: int = 60) -> subprocess.CompletedProcess:
        """Run an arbitrary `shed -s <name> <args...>` client CLI invocation.

        The other helpers on this class (`create`/`exec`/`stop`/...) each wrap
        one specific subcommand with its own parsing. Some behavior is only
        reachable through the client CLI itself; there is no server-side
        create/exec route that exercises the CLI's own flag validation,
        argv-building, and output rendering. `cli()` is the generic escape
        hatch for that: it returns the raw `CompletedProcess` so the caller
        can assert on the exit code and parse stdout/stderr itself.
        """
        return subprocess.run(
            ["shed", "-s", self.name, *args],
            capture_output=True, env=self.env,
            text=True,
            timeout=timeout,
        )

    # ------------------------------------------------------------------
    # Log handling (overridden in RemoteServer)
    # ------------------------------------------------------------------

    def _log_offset(self) -> Union[int, str]:
        """Return an opaque offset that `_read_log_since` understands.

        For file-based logs: byte offset (int). For journald-based logs:
        an ISO-ish timestamp (str). Either way, treat as opaque.
        """
        if self.log_path is not None and self.log_path.exists():
            return self.log_path.stat().st_size
        return time.strftime("%Y-%m-%d %H:%M:%S")

    def _read_log_since(self, offset: Union[int, str]) -> str:
        """Read all log content emitted since `offset`."""
        if self.log_path is not None and self.log_path.exists():
            with self.log_path.open("rb") as f:
                f.seek(int(offset))
                return f.read().decode("utf-8", errors="replace")
        # journald path: requires `sudo -n` to be non-interactive
        # (passwordless). 5 s upper bound — local journalctl over a
        # small time window is fast; if it doesn't return in 5 s,
        # something else is wrong and we shouldn't block the test.
        try:
            r = subprocess.run(
                [
                    "sudo", "-n",
                    "journalctl", "-u", "shed-server",
                    "--since", str(offset),
                    "--no-pager",
                ],
                capture_output=True, env=self.env,
                text=True,
                timeout=5,
            )
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return ""
        return r.stdout if r.returncode == 0 else ""

    def _read_timing(
        self,
        shed_name: str,
        offset: Union[int, str],
    ) -> tuple[Optional[PhaseTimings], bool]:
        """Find the PhaseTimer line for `shed_name`, plus whether the
        VZ upper-template fast path fell back to in-guest mkfs.

        Returns `(timings, template_fallback)`. `template_fallback` is
        True if the server emitted the canonical
        `[<shed_name>] upper template unavailable ...; formatting in
        guest` line (see `internal/vz/orchestrator.go:249`) during this
        create. Both signals come from the same log blob so we only
        pay the journalctl / file-read cost once.

        Polls briefly because the log line may not have flushed before
        `shed create` returns. Bounded by `TIMING_LOOKUP_BUDGET_S` of
        wall-clock time, not by an iteration count — that keeps a
        single slow `_read_log_since` call from blowing past the
        budget.
        """
        marker = f"name={shed_name} "
        # Per `internal/vz/orchestrator.go:249` — emitted from the
        # host-side VZ orchestrator path only. FC has no template
        # fast path and never emits this line.
        fallback_marker = f"[{shed_name}] upper template unavailable"
        deadline = time.monotonic() + TIMING_LOOKUP_BUDGET_S
        # `fallback` is sticky: once we've seen the marker in any blob,
        # keep it set even if a subsequent re-read window misses it.
        fallback = False
        while time.monotonic() < deadline:
            blob = self._read_log_since(offset)
            if fallback_marker in blob:
                fallback = True
            for line in blob.splitlines():
                if "timing: create" in line and marker in line:
                    return parse_timing_line(line), fallback
            time.sleep(TIMING_LOOKUP_INTERVAL_S)
        return None, fallback


class RemoteServer(LocalServer):
    """A shed-server reachable on a remote host (e.g. mini3 over SSH).

    Most operations are identical to LocalServer because the `shed` CLI
    already encapsulates the remote transport. The only divergence is
    log fetching, which goes over SSH:

      - If `remote_log_path` is set (the parallel-dev case), reads the
        remote file directly via `ssh <host> sudo -n cat <path>`.
        The dev shed-server is launched with stdout/stderr redirected to
        a known file owned by root, so this is the cheapest read.
      - Otherwise (the deb-installed case), falls through to
        `ssh <host> sudo -n journalctl -u shed-server --since <when>`
        because the deb's systemd unit captures stdout into journald.

    `remote_log_path` is a str (not Path) because it names a file on the
    REMOTE host; `pathlib.Path` semantics (existence checks, parent
    resolution) would apply to the local filesystem and mislead.
    """

    def __init__(
        self,
        ssh_host: str,
        name: str,
        backend: str,
        remote_log_path: Optional[str] = None,
    ) -> None:
        super().__init__(name=name, backend=backend, log_path=None)
        self.ssh_host = ssh_host
        self.remote_log_path = remote_log_path

    def available(self) -> bool:
        """Verify both the `shed -s NAME` CLI path AND raw SSH access.

        The CLI may go through SSH transparently for some operations,
        but `_read_log_since` shells out to `ssh <host> sudo -n
        journalctl` directly — so a timing-threshold test could fail
        for the wrong reason ("test failed: timing not found") when
        the actual cause is "ssh to mini3 doesn't work non-interactively".
        Catching that here turns it into a clean skip.
        """
        if not super().available():
            return False
        try:
            r = subprocess.run(
                [
                    "ssh",
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    self.ssh_host,
                    "true",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
        return r.returncode == 0

    def ssh_run(self, command: str, timeout: int = 30) -> subprocess.CompletedProcess:
        """Run a shell `command` on the server's HOST (not in a shed) over
        plain ssh, as the ssh user. Returns the CompletedProcess unchecked.

        For tests that need the host side of something the server sees — a
        `--local-dir` that has to exist on the server's host, or a file a
        mount wrote there. Quote any data with `shlex.quote`.
        """
        return subprocess.run(
            [
                "ssh",
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                self.ssh_host,
                command,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def _log_offset(self) -> Union[int, str]:
        """Return an offset opaque to the caller but understood by
        `_read_log_since`. For remote-file mode, that's the current
        byte length of the remote file; for the journald fallback,
        it's an ISO-ish timestamp (the parent class's default).
        """
        if self.remote_log_path is not None:
            try:
                r = subprocess.run(
                    [
                        "ssh",
                        "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=5",
                        self.ssh_host,
                        # `stat -c %s FILE` returns the byte size and
                        # is opened by `stat` (under sudo), so root-only
                        # log files are readable here. We can't use
                        # `wc -c < FILE` because the shell redirect runs
                        # BEFORE sudo and fails to open a root-only
                        # file — leaving us with offset=0 and the suite
                        # reading the entire log every time (stale
                        # PhaseTimer lines from prior tests can then
                        # match a re-used shed name).
                        f"sudo -n stat -c %s {shlex.quote(self.remote_log_path)}",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if r.returncode == 0:
                    return int(r.stdout.strip() or "0")
            except (subprocess.TimeoutExpired, FileNotFoundError, ValueError):
                pass
            return 0
        return super()._log_offset()

    def _read_log_since(self, offset: Union[int, str]) -> str:
        # 10 s upper bound — remote operations are slower than local
        # (SSH handshake + remote process spawn), but a stuck ssh
        # should never block the test loop indefinitely. The wall-clock
        # budget in `_read_timing` is the ultimate safety net.
        if self.remote_log_path is not None:
            # File-backed mode: read everything past the byte offset
            # captured at the start of the operation. `tail -c +N` reads
            # from byte N (1-indexed), so +1 means from the start;
            # +(offset+1) means "past the bytes that existed before".
            try:
                start = int(offset)
            except (TypeError, ValueError):
                start = 0
            try:
                r = subprocess.run(
                    [
                        "ssh",
                        "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=5",
                        self.ssh_host,
                        # No `2>/dev/null || true` — let the SSH
                        # command's stderr surface naturally so a
                        # misconfigured sudo (NOPASSWD missing) or
                        # missing log file reports the real error
                        # rather than silently returning "" (which
                        # the suite would interpret as "no PhaseTimer
                        # found" and skip the test with a misleading
                        # reason).
                        f"sudo -n tail -c +{start + 1} {shlex.quote(self.remote_log_path)}",
                    ],
                    capture_output=True,
                    text=True,
                    # Lenient decode, like the local read (:525): the dev
                    # server log carries raw VM console bytes, and the byte
                    # offset can split a multibyte character.
                    errors="replace",
                    timeout=10,
                )
            except (subprocess.TimeoutExpired, FileNotFoundError):
                return ""
            if r.returncode != 0:
                # Surface the underlying error to pytest's stderr so a
                # misconfigured dev server (wrong log path, sudo NOPASSWD
                # not set) is diagnosable from the test output instead
                # of looking like a flaky timing-test skip.
                print(
                    f"[fixtures.RemoteServer] remote log read failed "
                    f"(exit {r.returncode}) for {self.ssh_host}:"
                    f"{self.remote_log_path}: {r.stderr.strip()!r}",
                    file=sys.stderr,
                )
                return ""
            return r.stdout

        # Journald fallback (deb-installed shed-server).
        try:
            r = subprocess.run(
                [
                    "ssh",
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    self.ssh_host,
                    f"sudo -n journalctl -u shed-server --since '{offset}' --no-pager",
                ],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
            )
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return ""
        return r.stdout if r.returncode == 0 else ""


class CloudServer(LocalServer):
    """A shed-server running `default_backend: remote`, reached through the
    local `shed` CLI (the remote dev server runs on this machine).

    Each shed is a cloud VM, so this class differs from `LocalServer` in two
    places only:

      - Images. A remote server names images by alias (`remote.image_aliases`)
        or falls back to `remote.default_image`; the vz/fc image names the
        suite passes (`base`, `full`) do not exist there. `create`
        therefore sends `--image` only when `image` was set on this object
        (`SHED_REMOTE_IMAGE`), and otherwise boots the server's default.
      - Timeouts. A cloud create takes about a minute, a stop about 30 s and a
        start about 45 s (measured on the dev server), so the stop and start
        defaults are wider than the local ones.

    The log is the dev server's own file (`~/.shed/dev-remote/server.log`),
    read like any `LocalServer` log.
    """

    # A cloud delete takes about a minute and settles asynchronously.
    CLEANUP_DELETE_TIMEOUT = 600
    CLEANUP_GONE_TIMEOUT = 300

    def __init__(
        self,
        name: str,
        log_path: Optional[Path] = None,
        image: Optional[str] = None,
        env: Optional[dict] = None,
        home: Optional[Path] = None,
    ) -> None:
        super().__init__(name=name, backend="remote", log_path=log_path, env=env, home=home)
        self.image = image

    def as_person(self, identity) -> "CloudServer":
        """This server as `identity` (a `fixtures.identity.Identity` with an
        entry for it): every command runs with the identity's environment
        and HOME, so creates, execs and ssh are that person's."""
        return CloudServer(name=identity.entry, log_path=self.log_path, image=self.image,
                           env=identity.env(), home=Path(identity.home))

    def create(self, name: str, image: Optional[str] = "base", **kwargs) -> ShedHandle:
        kwargs.setdefault("timeout", 300)
        return super().create(name, image=self.image, **kwargs)

    def stop(self, name: str, timeout: int = 180) -> None:
        super().stop(name, timeout=timeout)

    def start(self, name: str, timeout: int = 240) -> None:
        super().start(name, timeout=timeout)

    def list_sheds(self) -> list[dict]:
        """`shed --json list` as parsed objects (fail-loud, unlike
        `list_shed_names`): the remote tests assert on `id`, `backend` and
        `status`, which a quiet `[]` would hide."""
        r = self.cli("--json", "list", timeout=30)
        if r.returncode != 0:
            raise AssertionError(
                f"shed --json list failed (exit {r.returncode}) on {self.name}: "
                f"stdout={r.stdout!r} stderr={r.stderr!r}"
            )
        sheds = json.loads(r.stdout)
        assert isinstance(sheds, list), f"shed --json list gave {r.stdout!r}"
        return sheds
