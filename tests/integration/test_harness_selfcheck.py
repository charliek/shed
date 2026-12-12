"""Self-checks for the Phase 0.5 dev-control primitives (`fixtures/devcontrol.py`).

These validate the *mechanism* every later auth/transport phase relies on.
Two kinds, deliberately separated:

  - **Hermetic** guard tests (`assert_dev_target`) — monkeypatched, no
    server, run everywhere. This is the suite's actual write-side safety
    rail, so it gets always-on coverage like `test_framework_meta.py`.
  - **Live** mechanism tests (`dev_config`, `run_preflight`) — these do a
    real VZ dev-server restart, so they gate on the `vz_server_dev`
    fixture (skips cleanly when `SHED_VZ_DEV_SERVER` is unset, exactly
    like every other live dev test) and are marked `vz` + `slow`.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

import fixtures.devcontrol as devcontrol
from fixtures.compute import run_with_tty


# --- Hermetic guard tests (no live server) ---------------------------------


def test_assert_dev_target_rejects_non_dev_name():
    """A name without the '-dev' suffix is refused before any resolve."""
    with pytest.raises(RuntimeError, match="non-dev"):
        devcontrol.assert_dev_target("my-server")


def test_assert_dev_target_rejects_dev_suffixed_production(monkeypatch):
    """A '-dev'-suffixed entry on production ports is caught by the port
    gate — the `localmac-dev`-on-:8080 footgun the suffix alone misses."""
    monkeypatch.setattr(
        devcontrol,
        "resolve_server_entry",
        lambda name, timeout=10: {"name": name, "http_port": 8080, "ssh_port": 2222},
    )
    with pytest.raises(RuntimeError, match="production ports"):
        devcontrol.assert_dev_target("sneaky-dev")


def test_assert_dev_target_accepts_offset_port_dev(monkeypatch):
    """A '-dev' entry on offset ports is accepted and returned."""
    entry = {"name": "x-dev", "http_port": 18080, "ssh_port": 12222}
    monkeypatch.setattr(
        devcontrol, "resolve_server_entry", lambda name, timeout=10: entry
    )
    assert devcontrol.assert_dev_target("x-dev") == entry


def test_assert_dev_target_accepts_https_only_dev_entry(monkeypatch):
    """A '-dev' entry with NO `http_port` at all — the real shape an SSH-first
    `shed server add` now records for an mtls server,
    per `shed --json server list` (see `fixtures/devcontrol.py`'s module
    docstring and `_ports`'s https_port/endpoint fallback) — is still
    accepted via the `https_port` fallback, not misdiagnosed as malformed."""
    entry = {
        "name": "x-dev",
        "host": "localhost",
        "endpoint": "https://localhost:18443",
        "ssh_port": 12222,
        "https_port": 18443,
        "security": "secure",
    }
    monkeypatch.setattr(
        devcontrol, "resolve_server_entry", lambda name, timeout=10: entry
    )
    assert devcontrol.assert_dev_target("x-dev") == entry


def test_assert_dev_target_rejects_malformed_ports(monkeypatch):
    """A '-dev' entry with missing/zero ports fails closed, not defaulted."""
    monkeypatch.setattr(
        devcontrol,
        "resolve_server_entry",
        lambda name, timeout=10: {"name": name, "http_port": 0, "ssh_port": 0},
    )
    with pytest.raises(RuntimeError, match="malformed"):
        devcontrol.assert_dev_target("broken-dev")


def test_config_ports_safe_rejects_prod_and_nonpositive():
    """The config-ports gate refuses prod ports and non-positive ports,
    so a stray override can't make a server bind production."""
    with pytest.raises(RuntimeError, match="production ports"):
        devcontrol._assert_config_ports_safe({"http_port": 8080, "ssh_port": 2222})
    with pytest.raises(RuntimeError, match="non-positive"):
        devcontrol._assert_config_ports_safe({"http_port": 0, "ssh_port": 12222})
    # Offset dev ports pass.
    devcontrol._assert_config_ports_safe({"http_port": 18080, "ssh_port": 12222})


# --- Live mechanism tests (real dev-server restart) ------------------------


@pytest.mark.vz
@pytest.mark.slow
def test_dev_config_roundtrips_override(vz_server_dev, tmp_path):
    """`dev_config` applies an override through a real restart and restores.

    Overrides the server's reported `name` (a cosmetic field surfaced by
    /api/info, with no effect on the CLI entry which resolves by
    host:port) so the change is observable and harmless. The dev server is
    mtls throughout, so every read presents a freshly enrolled certificate
    (`devcontrol.api_info`) — which is also what `dev_config` itself waits on.
    """
    server = vz_server_dev.name
    base_config = devcontrol._merge_config({})

    base_name = devcontrol.api_info(server, base_config, tmp_path / "before")["name"]
    sentinel = "harness-selfcheck-name"
    assert base_name != sentinel

    with devcontrol.dev_config({"name": sentinel}, server):
        assert devcontrol.api_info(server, devcontrol._merge_config({"name": sentinel}), tmp_path / "during")["name"] == sentinel

    # Restored to the committed base config.
    assert devcontrol.api_info(server, base_config, tmp_path / "after")["name"] == base_name


@pytest.mark.vz
@pytest.mark.slow
def test_dev_config_runs_open_mode_on_loopback(vz_server_dev, tmp_path):
    """`dev_config` can run the dev server as an open server on loopback —
    the one other mode shed-server has — and returns it to mtls.

    In open mode `/api/info` answers plain HTTP with no credential and
    reports `open`; back on the base it reports `mtls`, and only to a
    request that presents a certificate."""
    server = vz_server_dev.name
    open_config = devcontrol._merge_config(devcontrol.OPEN_MODE_OVERRIDES)
    assert open_config.get("bind_address") in (None, "", "127.0.0.1", "localhost"), (
        "the committed base must keep the dev server on loopback for open mode to load"
    )

    with devcontrol.dev_config(devcontrol.OPEN_MODE_OVERRIDES, server):
        info = devcontrol.api_info(server, open_config, tmp_path / "open")
        assert info.get("auth_mode") == "open", f"open-mode /api/info: {info!r}"

    info = devcontrol.api_info(server, devcontrol._merge_config({}), tmp_path / "mtls")
    assert info.get("auth_mode") == "mtls", f"restored /api/info: {info!r}"


@pytest.mark.vz
@pytest.mark.slow
def test_run_preflight_captures_startup_failure(vz_server_dev):
    """`run_preflight` captures a non-zero exit + stderr.

    Forces a deterministic, port-bind startup failure by launching a
    second server on the dev server's own (occupied) port. This exercises
    the exact subprocess-launch-and-capture path Phase 6's public-exposure
    preflight will use to assert a refuse-to-start.
    """
    result = devcontrol.run_preflight({})  # base config -> reuses :18443/:12222 -> bind conflict
    assert not result.timed_out, (
        "expected the second server to fail to bind, but it stayed up; "
        f"stderr={result.stderr[-500:]!r}"
    )
    assert result.returncode not in (0, None), (
        f"expected non-zero exit; stdout={result.stdout[-500:]!r} "
        f"stderr={result.stderr[-500:]!r}"
    )
    assert result.stderr.strip(), "expected a diagnostic on stderr"


# --- An open server's CLI entry (plan 047 PR 3, U7) --------------------------
#
# Runs against any open shed-server on loopback, named only by the
# environment (no dev-server name is baked in):
#
#   SHED_OPEN_HTTP_PORT   the open server's plain HTTP port (required)
#   SHED_OPEN_SSH_PORT    its SSH port (required; a dev server's is not 2222)
#   SHED_OPEN_SHED        a running shed on it, for `console` (required)
#   SHED_V015_MTLS_SERVER an entry in this user's ~/.shed/config.yaml that a
#                         v0.15 client wrote for an mtls server (required)
#   SHED_OPEN_HOST        the open server's host (default `localhost`)
#
# The CLI runs with a HOME of its own; ssh reaches the open server through
# the caller's agent (SSH_AUTH_SOCK), which must hold a key it accepts. Setup:
# tests/integration/README.md, "An open server's CLI entry".

OPEN_CLI_REQUIRED = ("SHED_OPEN_HTTP_PORT", "SHED_OPEN_SSH_PORT", "SHED_OPEN_SHED", "SHED_V015_MTLS_SERVER")


def open_cli_settings(environ) -> tuple[dict | None, str]:
    """The open-server case's settings from `environ`, or None and why it
    skips: every variable unset (the agent's SSH_AUTH_SOCK among them), named
    together, or a port that is not a positive number."""
    missing = [k for k in OPEN_CLI_REQUIRED if not environ.get(k, "").strip()]
    if not environ.get("SSH_AUTH_SOCK"):
        missing.append("SSH_AUTH_SOCK")
    if missing:
        return None, (f"the open-server CLI case needs {', '.join(missing)} (unset): an open shed-server on "
                      "loopback with a running shed, a v0.15-written mtls entry, and an ssh agent; see "
                      "tests/integration/README.md, \"An open server's CLI entry\"")
    ports = {}
    for key in ("SHED_OPEN_HTTP_PORT", "SHED_OPEN_SSH_PORT"):
        value = environ[key].strip()
        if not value.isdigit() or int(value) <= 0:
            return None, f"{key}={value!r} is not a port"
        ports[key] = int(value)
    return {
        "host": environ.get("SHED_OPEN_HOST", "").strip() or "localhost",
        "http_port": ports["SHED_OPEN_HTTP_PORT"],
        "ssh_port": ports["SHED_OPEN_SSH_PORT"],
        "shed": environ["SHED_OPEN_SHED"].strip(),
        "mtls_entry": environ["SHED_V015_MTLS_SERVER"].strip(),
    }, ""


def test_saved_mtls_entry_identity_and_creds_dir():
    """Hermetic: a renewal's rewrite of the expiry and the files leaves the
    identity the case compares unchanged, while a changed endpoint does not;
    the credential directory follows the store's escaping."""
    saved = {"auth_mode": "mtls", "api_url": "https://127.0.0.1:18443", "tls_cert_fingerprint": "sha256:aa",
             "host": "127.0.0.1", "ssh_port": 12222, "client_cert_expires_at": "2026-01-01T00:00:00Z"}
    renewed = dict(saved, client_cert_expires_at="2026-01-02T00:00:00Z", client_cert_file="/x/client.pem")
    assert _identity(renewed) == _identity(saved)
    assert _identity(dict(saved, api_url="https://127.0.0.1:1")) != _identity(saved)
    real = Path("/home/pat/.shed")
    assert _creds_dir(real, "dev box/1", {}) == real / "creds" / "dev%20box%2F1"
    assert _creds_dir(real, "..", {}) == real / "creds" / "%2E.."
    assert _creds_dir(real, "x", {"client_cert_file": "/elsewhere/x/client.pem"}) == Path("/elsewhere/x")


def test_open_cli_settings_skip_reasons():
    """Hermetic: the open-server case skips, naming every variable that is
    missing, unless all are set, both ports are numbers and an agent is
    there."""
    full = {
        "SHED_OPEN_HTTP_PORT": "18080", "SHED_OPEN_SSH_PORT": "12222",
        "SHED_OPEN_SHED": "dev", "SHED_V015_MTLS_SERVER": "old", "SSH_AUTH_SOCK": "/tmp/agent",
    }
    got, why = open_cli_settings(full)
    assert why == "" and got == {
        "host": "localhost", "http_port": 18080, "ssh_port": 12222, "shed": "dev", "mtls_entry": "old",
    }
    for key in OPEN_CLI_REQUIRED:
        got, why = open_cli_settings({k: v for k, v in full.items() if k != key})
        assert got is None and key in why, (key, why)
    got, why = open_cli_settings(dict(full, SHED_OPEN_SSH_PORT="22x"))
    assert got is None and "SHED_OPEN_SSH_PORT" in why
    got, why = open_cli_settings({k: v for k, v in full.items() if k != "SSH_AUTH_SOCK"})
    assert got is None and "SSH_AUTH_SOCK" in why
    got, why = open_cli_settings({})
    assert got is None and all(k in why for k in (*OPEN_CLI_REQUIRED, "SSH_AUTH_SOCK")), why
    got, why = open_cli_settings({"SHED_OPEN_HTTP_PORT": "18080", "SSH_AUTH_SOCK": "/tmp/agent"})
    assert got is None and all(k in why for k in OPEN_CLI_REQUIRED[1:]), why
    assert "SHED_OPEN_HTTP_PORT" not in why and "SSH_AUTH_SOCK" not in why, why


# The fields of an entry a certificate renewal never changes: the saved v0.15
# entry must keep them (the renewal may rewrite its expiry and files).
MTLS_IDENTITY_FIELDS = ("auth_mode", "api_url", "tls_cert_fingerprint", "host", "ssh_port", "user", "identity_file")


def _identity(entry: dict) -> dict:
    return {k: entry.get(k) for k in MTLS_IDENTITY_FIELDS}


def _creds_dir(real: Path, name: str, entry: dict) -> Path:
    """The entry's credential directory under the real ~/.shed: its
    certificate's directory when the entry names one, else the store's
    directory for the name (sdk/creds EscapeServerName: url.PathEscape)."""
    cert = entry.get("client_cert_file")
    if cert:
        return Path(cert).parent
    esc = urllib.parse.quote(name, safe="$&+,;=:@~")
    if esc in ("", ".", ".."):
        esc = "%2E" + esc
    return real / "creds" / esc


def _saved_mtls_entry(name: str, home: Path) -> dict:
    """Copy this user's ~/.shed/config.yaml (read only, as the v0.15 client
    wrote it), its known_hosts, and entry `name`'s credential directory into
    `home`, and return the entry as saved there. Paths under the real ~/.shed
    are moved to the copy, so a renewal can never write the real
    credentials; the text is otherwise copied as it is. A certificate that
    has already expired is a skip: re-enrolling it says nothing about this
    client reading a v0.15 entry."""
    real = Path.home() / ".shed"
    text = (real / "config.yaml").read_text(encoding="utf-8")
    entry = ((yaml.safe_load(text) or {}).get("servers") or {}).get(name)
    if not entry:
        pytest.fail(f"SHED_V015_MTLS_SERVER={name!r} is not an entry in {real / 'config.yaml'}")
    if entry.get("auth_mode") != "mtls":
        pytest.fail(f"entry {name!r} records auth_mode {entry.get('auth_mode')!r}, not mtls")
    expires = entry.get("client_cert_expires_at")
    if isinstance(expires, datetime) and expires.tzinfo and expires <= datetime.now(timezone.utc):
        pytest.skip(f"entry {name!r}'s certificate expired at {expires.isoformat()}: use the entry once "
                    "(any shed command) so it holds a valid certificate, then run again")
    dest = home / ".shed"
    dest.mkdir(parents=True, exist_ok=True)
    creds = _creds_dir(real, name, entry)
    if creds.is_dir() and creds.is_relative_to(real):
        shutil.copytree(creds, dest / creds.relative_to(real))
    if (real / "known_hosts").is_file():
        shutil.copy2(real / "known_hosts", dest / "known_hosts")
    (dest / "config.yaml").write_text(text.replace(f"{real}/", f"{dest}/"), encoding="utf-8")
    (dest / "config.yaml").chmod(0o600)
    return _servers(home)[name]


def _servers(home: Path) -> dict:
    return yaml.safe_load((home / ".shed" / "config.yaml").read_text(encoding="utf-8"))["servers"]


def test_dev_config_open_mode_cli_entry(tmp_path):
    """`shed server add` against an open loopback server, given both ports,
    writes `auth_mode: open`; `list --json` and `console` work through the
    entry; and a v0.15 mtls entry saved beside it is used unchanged."""
    settings, why = open_cli_settings(os.environ)
    if settings is None:
        pytest.skip(why)
    home = tmp_path / "home"
    home.mkdir()
    mtls_name = settings["mtls_entry"]
    saved = _saved_mtls_entry(mtls_name, home)
    env = dict(os.environ, HOME=str(home), TERM="dumb")

    def shed(*args: str, timeout: float = 120) -> subprocess.CompletedProcess:
        return subprocess.run(["shed", *args], capture_output=True, text=True, timeout=timeout,
                              env=env, stdin=subprocess.DEVNULL)

    r = shed("server", "add", settings["host"], "--port", str(settings["http_port"]),
             "--ssh-port", str(settings["ssh_port"]), "--name", "open-dev", "--trust-on-first-use")
    assert r.returncode == 0, f"server add: {r.stdout!r} {r.stderr!r}"

    servers = _servers(home)
    entry = servers["open-dev"]
    assert entry.get("auth_mode") == "open", f"open entry: {entry!r}"
    for key in ("client_cert_file", "client_key_file", "control_token", "tls_cert_fingerprint"):
        assert key not in entry, f"an open entry records {key}: {entry!r}"

    r = shed("-s", "open-dev", "list", "--json")
    assert r.returncode == 0, f"list --json: {r.stdout!r} {r.stderr!r}"
    json.loads(r.stdout)

    run = run_with_tty(["shed", "-s", "open-dev", "console", settings["shed"]], env,
                       input=b"echo open-console-$((40+2)); exit\n", resend_every=5)
    assert run.code == 0 and "open-console-42" in run.text(), str(run)

    # The v0.15 mtls entry: never re-added, still answering, still the same.
    r = shed("-s", mtls_name, "list", "--json")
    assert r.returncode == 0, f"v0.15 mtls entry list --json: {r.stdout!r} {r.stderr!r}"
    json.loads(r.stdout)
    servers = _servers(home)
    assert _identity(servers[mtls_name]) == _identity(saved), (
        f"the v0.15 mtls entry changed: {servers[mtls_name]!r}, was {saved!r}"
    )
