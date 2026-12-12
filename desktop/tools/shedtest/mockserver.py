"""A hermetic in-process fake shed-server.

A stdlib ThreadingHTTPServer on 127.0.0.1:<ephemeral> the harness points
the app at (via SHED_TAURI_MOCK_BASE_URL in test mode), so E2E runs
without a real shed-server and nothing leaves the box. State is a plain
dict the test mutates directly (server + test share the pytest process),
then forces a poll via `sheds.refresh`.

Covers M0 (info + list) now; the lifecycle + SSE create routes (M1) land
when that phase does.
"""

from __future__ import annotations

import json
import queue
import re
import secrets
import select
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

# A non-zero GET /api/system/df payload (M7) so the System pane renders real numbers.
_GiB = 1024 ** 3
_DF_FIXTURE = {
    "server_name": "mock", "backend": "vz", "generated_at": "2026-06-01T00:00:00Z",
    "images": [{"name": "base", "docker_ref": "ghcr.io/x/base",
                "size": {"logical_bytes": _GiB, "physical_bytes": _GiB // 2}}],
    "sheds": [{"name": "shed-a", "size": {"logical_bytes": 2 * _GiB, "physical_bytes": _GiB}}],
    "orphans": [],
    "totals": {
        "images": {"logical_bytes": _GiB, "physical_bytes": _GiB // 2},
        "sheds": {"logical_bytes": 2 * _GiB, "physical_bytes": _GiB},
        "snapshots": {"logical_bytes": 0, "physical_bytes": 0},
        "orphans": {"logical_bytes": 0, "physical_bytes": 0},
        "all": {"logical_bytes": 3 * _GiB, "physical_bytes": _GiB + _GiB // 2},
    },
}


# GET /api/images (v0.6.1 shape): a default+aliased image, two more aliases
# (one uncached → "not pulled"), and an unnamed user-pulled blob the picker
# should ignore (no alias).
_IMAGES_FIXTURE = {
    "images": [
        {"name": "ghcr.io/x/shed-vz-full:v0.6.0", "docker_ref": "ghcr.io/x/shed-vz-full:v0.6.0",
         "alias": "full", "is_default": True, "cached": True, "source": "config",
         "digest": "sha256:2d9669bcf0cd25ef7dc0638dc72c7380c716e3e9d336c5d234ffa4888f28713a",
         "size_bytes": 2 * _GiB},
        {"name": "ghcr.io/x/shed-vz-base:v0.6.0", "docker_ref": "ghcr.io/x/shed-vz-base:v0.6.0",
         "alias": "base", "cached": True, "source": "config",
         "digest": "sha256:aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44",
         "size_bytes": _GiB},
        {"name": "registry.example.test/team/devbox:v1", "docker_ref": "registry.example.test/team/devbox:v1",
         "alias": "devbox", "cached": False, "source": "config", "size_bytes": 0},
        {"name": "sha256:ff8800", "cached": True, "source": "dangling",
         "digest": "sha256:ff8800aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc",
         "size_bytes": _GiB // 2},
    ]
}


DEFAULT_INFO = {
    "name": "mock",
    "version": "0.0.0-mock",
    "ssh_port": 2222,
    "http_port": 8080,
    "backend": "vz",
}

# ---------------------------------------------------------------------------
# Provisioning by delivery (plan 039 A6): the shed document's delivery record, the
# delivery transport, the provision route and the activity feed.
#
# Shapes are the server's, pinned against the provision contract
# (`tests/provision-contract/v3/`, `CONTRACT.md` §3-4) and the Go handlers
# (`internal/api/delivery_handlers.go`, `provision.go`, `activity.go`):
#   * the stream: `GET /api/delivery/requests`, `200` with `Content-Type:
#     text/event-stream`, `Cache-Control: no-store` and `X-Shed-Delivery-Stream:
#     <32 hex>`; each request one `event: request` + `data: <request>` event; a
#     `: keepalive` comment while idle; no replay: a request whose stream ended fails;
#   * the answer: `POST /api/delivery/requests/{id}` with the machine headers and the
#     stream's id; `204`, or the contract's refusals in its order (`unknown_request`
#     404, `not_stream_owner` 403, `already_answered` 409, `deadline_passed` 410,
#     `answer_refused` 400 `not_json`), each as `{"error": {"code", "message"}}`;
#   * provision: `POST /api/sheds/{name}/provision`, the create stream's SSE frames
#     (`progress`, then `complete` with the shed document, or `error`);
#   * activity: `GET /api/activity?since=&shed=&limit=` -> `{events, next}`.
# `test_mockserver_delivery.py` holds the record and stream shapes to the contract's
# own fixtures.
#
# Contract v3 (plan 045, P-B): a source names the versions it speaks on the stream's
# GET (`X-Shed-Delivery-Versions`, never on an answer). By default (`delivery_v3 =
# True`, as a v0.15 or v0.16 server) the mock gives a stream whose GET carries exactly
# one well-formed list naming 3 `X-Shed-Delivery-Version: 3` on its `200`, and refuses any
# other stream `426 DELIVERY_VERSION_UNSUPPORTED` before it opens; with
# `delivery_v3 = False` (a server older than v0.15) it echoes nothing, and the app
# closes the stream. Each request carries its own `version` (3 by default).
DELIVERY_STREAM_HEADER = "X-Shed-Delivery-Stream"
DELIVERY_VERSIONS_HEADER = "X-Shed-Delivery-Versions"
DELIVERY_VERSION_HEADER = "X-Shed-Delivery-Version"
_DELIVERY_VERSIONS_RE = re.compile(r"^[1-9][0-9]{0,2}(,[1-9][0-9]{0,2}){0,15}$")


def delivery_versions_name_3(lines: list[str]) -> bool:
    """Whether a v3 server gives a stream whose GET carried these
    `X-Shed-Delivery-Versions` lines v3 (P-B): exactly one line, a comma list of 1 to
    16 numbers (1 to 3 digits, no leading zero, no spaces, none twice), at most 64
    bytes, naming 3."""
    if len(lines) != 1:
        return False
    v = lines[0]
    if len(v.encode()) > 64 or not _DELIVERY_VERSIONS_RE.fullmatch(v):
        return False
    nums = v.split(",")
    return len(set(nums)) == len(nums) and "3" in nums


_DELIVERY_STREAM_PATH = "/api/delivery/requests"
_DELIVERY_ANSWER_RE = re.compile(r"^/api/delivery/requests/([^/]+)$")
_SHED_DOC_RE = re.compile(r"^/api/sheds/([^/]+)$")
_PROVISION_RE = re.compile(r"^/api/sheds/([^/]+)/provision$")
_ACTIVITY_PATH = "/api/activity"

# ---------------------------------------------------------------------------
# A shed's network (plan 043 §3.6, B6): `GET /api/sheds/{name}/network` and
# `GET /api/sheds/{name}/network/log`, served only while `info["features"]` carries
# `network_rules` (an older server has neither route: chi's plain 404). Shapes are the
# server's (`internal/api/network.go`, `internal/config/network_api.go`), pinned by
# `crates/fixtures/network/` (`test_mockserver_network.py` holds the mock to them).
NETWORK_FEATURE = "network_rules"
_NETWORK_RE = re.compile(r"^/api/sheds/([^/]+)/network$")
_NETWORK_LOG_RE = re.compile(r"^/api/sheds/([^/]+)/network/log$")
#: The repo's own network fixtures (the Docker legs carry `crates/` beside `desktop/`).
NETWORK_FIXTURES = Path(__file__).resolve().parents[3] / "crates" / "fixtures" / "network"


def network_rule_sets() -> dict[str, dict]:
    """The rule sets of `crates/fixtures/network/rules.json`, by name."""
    doc = json.loads((NETWORK_FIXTURES / "rules.json").read_text())
    return {s["name"]: s for s in doc["rule_sets"]}

#: The contract's `records/accept/delivered.json` record (byte-equal JSON; pinned).
DELIVERED_RECORD = {
    "state": "delivered",
    "steps": {"stage1": {"state": "done"}, "clone": {"state": "done"},
              "stage2": {"state": "done"}, "install": {"state": "done"}},
    "last": {"at": "2026-11-23T10:00:00Z", "reason": "create", "outcome": "accepted",
             "source": {"kind": "machine", "machine_id": "5f0c6e2a9b8d4c1e7a3f2b6d8e9c0a1b",
                        "machine_name": "ada-laptop"}},
    "items": [
        {"name": "ssh-key", "provider": "ssh-key", "stage": 1, "kind": "file", "base": "home",
         "target": ".ssh/id_ed25519", "fingerprint": "k3y-fp_01",
         "written_at": "2026-11-23T10:00:02Z", "result": "ok"},
        {"name": "ssh-key.pub", "provider": "ssh-key", "stage": 1, "kind": "file",
         "base": "home", "target": ".ssh/id_ed25519.pub", "fingerprint": "k3y-fp_01",
         "written_at": "2026-11-23T10:00:02Z", "result": "ok"},
        {"name": "github", "provider": "github", "stage": 1, "kind": "file", "base": "home",
         "target": ".config/gh/hosts.yml", "fingerprint": "gh-fp-1",
         "expires_at": "2026-12-23T10:00:00Z", "written_at": "2026-11-23T10:00:02Z",
         "result": "ok"},
        {"name": "example-api-key", "provider": "api-keys", "stage": 1, "kind": "env",
         "target": "EXAMPLE_API_KEY", "fingerprint": "api-fp-1",
         "written_at": "2026-11-23T10:00:02Z", "result": "ok"},
        {"name": "project-env", "provider": "files", "stage": 2, "kind": "file",
         "base": "project", "target": ".envrc", "fingerprint": "proj-fp-1",
         "written_at": "2026-11-23T10:00:02Z", "result": "ok"},
    ],
}
#: The shapes the source routes answer for a user the account service answers for (plan
#: 040 §3.2): `GET /api/sources` with the service in the delivery slot (and its
#: `not_delivering` form), and the `409 SOURCE_IS_SERVICE` body. Read from the fixtures the
#: server's API tests and shed-core's `SourceDocument` test also read.
_SOURCE_SHAPES = Path(__file__).resolve().parents[3] / "crates" / "fixtures" / "sources"
SERVICE_SOURCE_DOCUMENT = json.loads((_SOURCE_SHAPES / "service.json").read_text())
SERVICE_NOT_DELIVERING_DOCUMENT = json.loads(
    (_SOURCE_SHAPES / "service-not-delivering.json").read_text())
SOURCE_IS_SERVICE_BODY = json.loads((_SOURCE_SHAPES / "source-is-service.json").read_text())
#: A v0.12 server's document for the same user, as v0.12.0 shipped it: no `machine_source`.
SERVICE_V012_DOCUMENT = json.loads((_SOURCE_SHAPES / "service-v0.12.json").read_text())
#: A person's documents where a machine of theirs may answer (plan 042 §3.5): the account
#: service answering with the remembered machines listed (`machine_source: allowed`), and
#: a machine bound over it (`fallback` naming the service).
SERVICE_MACHINE_ALLOWED_DOCUMENT = json.loads(
    (_SOURCE_SHAPES / "service-machine-allowed.json").read_text())
MACHINE_OVER_SERVICE_DOCUMENT = json.loads(
    (_SOURCE_SHAPES / "machine-over-service.json").read_text())

#: The contract's `records/accept/none.json` record: a shed from before delivery.
NONE_RECORD = {"state": "none"}

#: The activity feed served by default (newest first), shaped as `activity.go`'s
#: `ActivityEvent`.
DEFAULT_ACTIVITY = [
    {"id": "c5", "at": "2026-11-23T10:05:00Z", "kind": "shed.provision.end",
     "shed": {"name": "hello-world", "id": "q6c3g4ymb5m2dkxwe7kyz5hhzu"},
     "actor": {"kind": "user", "implicit": True}, "result": "ok"},
    {"id": "c4", "at": "2026-11-23T10:04:00Z", "kind": "delivery",
     "shed": {"name": "hello-world", "id": "q6c3g4ymb5m2dkxwe7kyz5hhzu"},
     "actor": {"kind": "system"}, "delivery": {"state": "delivered"}},
    {"id": "c3", "at": "2026-11-23T10:03:00Z", "kind": "shed.provision.start",
     "shed": {"name": "hello-world", "id": "q6c3g4ymb5m2dkxwe7kyz5hhzu"},
     "actor": {"kind": "user", "implicit": True}},
    {"id": "c2", "at": "2026-11-23T10:02:00Z", "kind": "shed.stop",
     "shed": {"name": "callbell"}, "actor": {"kind": "user", "implicit": True}, "result": "ok"},
    {"id": "c1", "at": "2026-11-23T10:01:00Z", "kind": "shed.create",
     "shed": {"name": "hello-world", "id": "q6c3g4ymb5m2dkxwe7kyz5hhzu"},
     "actor": {"kind": "user", "implicit": True}, "result": "ok"},
]


def _api_error(code: str, message: str, **extra) -> dict:
    body = {"error": {"code": code, "message": message}}
    body.update(extra)
    return body


DEFAULT_SHEDS = [
    {
        "name": "hello-world",
        "id": "q6c3g4ymb5m2dkxwe7kyz5hhzu",
        "delivery": DELIVERED_RECORD,
        "status": "running",
        "created_at": "2026-05-31T13:33:00.884935839-05:00",
        "container_id": "fc-hello-world",
        "backend": "firecracker",
        "ip_address": "172.30.0.2",
        "cpus": 2,
        "memory_mb": 4096,
        "started_at": "2026-05-31T18:33:02.364547927Z",
        # Created from an aliased image → label + digest (the `<label> (sha256:short)` path).
        "image": "full",
        "image_digest": "sha256:2d9669bcf0cd25ef7dc0638dc72c7380c716e3e9d336c5d234ffa4888f28713a",
    },
    {
        "name": "callbell",
        "status": "stopped",
        "backend": "vz",
        # Created from the server default → no `image`, only `image_digest`
        # (the common v0.6.0 shape: the badge falls back to the short digest).
        "image_digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    },
]


# ---------------------------------------------------------------------------
# Cloud sheds (plan 041): a remote server whose sheds are machines of an account
# service, each with a lease (`serve_cloud`). The rows are the record shed-server's
# own handlers answered (`crates/fixtures/cloud/sheds.json`, recorded over the
# reference compute service by `internal/remote/client_fixtures_test.go`), renamed and
# with their `cloud` set relative to now:
#   * `POST /api/sheds/{name}/extend {"hours", "request_id"?}` -> 200 the shed with its
#     lease moved, or a refusal `{"error": {"code", "message", "reason"?}}` by the
#     server's codes (`refuse_extend` scripts the next ones); a repeated `request_id`
#     answers its first answer again and moves nothing (a 5xx is not kept: it decided
#     nothing); `lose_extend_replies` decides the next ones as usual and loses each
#     reply (a 502 in its place), as a gateway that drops the answer would, and
#     `drop_extends` answers the next ones 502 deciding nothing (`move_lease` then
#     moves a lease as an extend applied late would);
#   * `GET /api/cloud/usage` -> `{person, org}`; `501 FEATURE_UNSUPPORTED` on a server
#     without compute (the default).
_CLOUD_SHAPES = Path(__file__).resolve().parents[3] / "crates" / "fixtures" / "cloud"
_CLOUD_RECORD = next(s for s in json.loads((_CLOUD_SHAPES / "sheds.json").read_text())["sheds"]
                     if s["name"] == "widgets")
#: `GET /api/cloud/usage` as recorded for a person.
CLOUD_USAGE = json.loads((_CLOUD_SHAPES / "usage-person.json").read_text())
_EXTEND_RE = re.compile(r"^/api/sheds/([^/]+)/extend$")
# The server's `config.ValidUUID`: 8-4-4-4-12 hex digits, either case (`fullmatch`).
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_CLOUD_USAGE_PATH = "/api/cloud/usage"
#: The `data:` of the recorded create stream's refusal (`create-refused.sse`): a local
#: admin's create, COMPUTE_POLICY_REFUSED (person), as shed-server's handlers wrote it.
CREATE_REFUSED_DATA = next(
    line[len("data: "):] for line in (_CLOUD_SHAPES / "create-refused.sse").read_text().splitlines()
    if line.startswith("data: "))
#: `/api/info` of a remote server with leases.
CLOUD_INFO = {**DEFAULT_INFO, "backend": "remote",
              "features": ["overview", "async_lifecycle", "delivery", "lease"]}
#: The extend refusals and their statuses (`internal/config/types.go`).
EXTEND_REFUSALS = {
    "EXTEND_NOT_ALLOWED": 403,
    "LEASE_AT_CAP": 409,
    "LEASE_ENDED": 409,
    "PERSON_INACTIVE": 403,
    "COMPUTE_DELETING": 409,
    "COMPUTE_UNAVAILABLE": 503,
}
#: The message every mock refusal carries: what a client must NOT show for a code
#: that has fixed words.
EXTEND_REFUSAL_MESSAGE = "MOCK SERVER TEXT"
_H = 3600


def _utc(at: datetime) -> str:
    return at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(raw: str) -> datetime | None:
    try:
        return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def cloud_shed(name: str, status: str, *, left_s: int | None, cap_s: int = 5 * 24 * _H,
               size: tuple[str, int, int] = ("standard", 2, 8192), extendable: bool = True,
               presets: list[int] | None = None, warn_s: int | None = 7200,
               owner: str | None = None, ran_s: int = 3 * _H + 120) -> dict:
    """A cloud shed's record: the recorded remote row, renamed, its `cloud` set from
    now: the lease ends `left_s` from now (None: the lease is not known yet) with its
    cap `cap_s` from now; `warn_s` None leaves it absent (2 h)."""
    now = datetime.now(timezone.utc)
    rec = json.loads(json.dumps(_CLOUD_RECORD))
    rec.pop("delivery", None)
    name_, cpus, mem = size
    # Each row its own shed: a fresh 26-character id, as the server's are.
    rec.update({"name": name, "id": secrets.token_hex(13), "status": status, "cpus": cpus,
                "memory_mb": mem})
    if owner:
        rec["owner"] = owner
    cloud = rec["cloud"]
    cloud["size"] = {"name": name_, "cpus": cpus, "memory_mb": mem}
    cloud["created_at"] = _utc(now - timedelta(seconds=ran_s + 600))
    cloud["started_at"] = _utc(now - timedelta(seconds=ran_s))
    cloud.pop("stopped_at", None)
    if status == "stopped":
        cloud["stopped_at"] = _utc(now - timedelta(seconds=60))
    if left_s is None:
        cloud.pop("lease", None)
        cloud.pop("provider", None)
    else:
        lease = {"expires_at": _utc(now + timedelta(seconds=left_s)),
                 "max_expires_at": _utc(now + timedelta(seconds=cap_s)),
                 "extendable": extendable,
                 "presets_h": [6, 12, 24, 48] if presets is None else presets}
        if warn_s is not None:
            lease["warn_s"] = warn_s
        cloud["lease"] = lease
    return rec


def cloud_sheds() -> list[dict]:
    """The remote fixture: a lease well within (ok), one under its warning time
    (soon), one ended, one not known yet, a stopped one, and a service client's machine
    (not extendable), on two sizes."""
    return [
        cloud_shed("cloud-ok", "running", left_s=5 * _H + 600),
        cloud_shed("cloud-soon", "running", left_s=_H + 20 * 60, size=("large", 8, 32768)),
        cloud_shed("cloud-ended", "stopped", left_s=-600),
        cloud_shed("cloud-unknown", "starting", left_s=None),
        cloud_shed("cloud-stopped", "stopped", left_s=30 * _H),
        cloud_shed("nocturn-cloud", "running", left_s=20 * _H, cap_s=30 * _H,
                   extendable=False, presets=[], owner="nocturn"),
    ]


# The machine pin (plan 035 §3.4): the identity headers a delivery stream and its
# answers carry, and the binding a pinning server judges them against.
MACHINE_ID_HEADER = "X-Shed-Machine-Id"
MACHINE_NAME_HEADER = "X-Shed-Machine-Name"
NOT_SOURCE_ACTIVE = {
    "machine_id": "fedcba9876543210fedcba9876543210",
    "machine_name": "desk",
}

# Credential sources (plan 035 §3.4): `GET /api/sources`, `POST /api/sources/use` and
# `POST /api/sources/unbind`. Unarmed (the default) the mock is a server older than the
# feature: every route answers
# chi's plain 404 for an unrouted path (labelled JSON by the server's middleware, no API
# error body) and every delivery stream is served, so every cell that does not arm it is
# unchanged. Armed (`arm_source`) it holds one binding: a delivery stream (or answer)
# whose machine id is not the bound one is refused 403 SOURCE_NOT_BOUND naming the bound
# machine, a matching one is served, and a move answers the document and ends every
# other machine's stream — the server's contract as the desktop is built against it. With
# no machine bound (after an unbind), the first machine whose stream arrives is bound, as
# on the server. A user the account service answers for (`serve_service_source`, plan
# 040 §3.2) is refused `409 SOURCE_IS_SERVICE` (the shared fixture's body) on the stream,
# the answer, the move and the unbind routes. A person where a machine of theirs may
# answer instead (`serve_person_source`, plan 042 §3.3) has each stream remembered and,
# while none is bound, refused `409 SOURCE_IS_SERVICE`; a move binds, and an unbind
# clears the binding and keeps the machines. An unbind naming a `machine_id` is a
# compare-and-clear, as on the server: while another machine is bound it is refused
# `409 SOURCE_MOVED` and nothing changes (`unbind_like_v011` makes it a v0.11 server,
# which refuses the field `400 INVALID_REQUEST`).
_SOURCES_PATH = "/api/sources"
_SOURCES_USE_PATH = "/api/sources/use"
_SOURCES_UNBIND_PATH = "/api/sources/unbind"
_PLAIN_404 = "404 page not found\n"
# Used with `fullmatch` only: `$` also matches before a final newline, so an id with
# one appended would pass a `match` (the real server refuses it 400).
_MACHINE_ID_RE = re.compile(r"[0-9a-f]{32}")
# The answers a scripted move (`source_use_script`) gives, by status — the codes the
# server's `handleUseSource` (`internal/api/source_handlers.go`) writes.
_SOURCE_USE_REFUSALS: dict[int, dict] = {
    404: {"error": {"code": "SOURCE_MACHINE_NOT_FOUND",
                    "message": "this server has not seen that machine"}},
    403: {"error": {"code": "FORBIDDEN",
                    "message": "a script key cannot see or move a credential source"}},
    500: {"error": {"code": "INTERNAL_ERROR",
                    "message": "the move was not confirmed: the server could not save it. The "
                               "current credential source stays in use for now, but the move "
                               "may still take effect when the server restarts; check with "
                               "'shed source ls' before retrying"}},
}


def _source_is_service() -> dict:
    """The `409 SOURCE_IS_SERVICE` body every source route answers for a user the
    account service answers for (a fresh copy of the shared fixture)."""
    return json.loads(json.dumps(SOURCE_IS_SERVICE_BODY))


def _not_source_body(machine_id: str, machine_name: str) -> dict:
    """The 403 SOURCE_NOT_BOUND body naming the bound machine (the pinned
    "not-source" shape, with this binding's machine in it)."""
    return {
        "error": {
            "code": "SOURCE_NOT_BOUND",
            "message": f'credential source for this server is "{machine_name}"; '
            "run 'shed source use <this machine>' to move it",
        },
        "source": {"machine_id": machine_id, "machine_name": machine_name},
    }


# How often an idle SSE loop re-checks the shutdown flag while waiting to push.
_SSE_POLL = 0.1

# The longest a held `GET /api/sheds` waits for its release (see
# `hold_sheds_list`) before it answers anyway — under shed-core's 8 s GET timeout,
# so a cell that forgets to release still gets an answer rather than a transport
# error. A held request that hits it is counted (`sheds_hold_expired`), so the
# cell can tell a released list from one that merely timed out.
_SHEDS_HOLD_MAX = 6.0


class MockShedServer:
    def __init__(self, require_auth: bool = False):
        # When set, every /api/* route answers 401 unless the request carried an
        # Authorization header (plan 006 D6): the AUTH-SHAPED refusal a secure
        # shed-server gives a client that presented nothing. It is what lets the
        # harness observe a failed control-credential mint as a per-host failure
        # instead of a silently-successful open-mode request. Constructor-only —
        # `reset()` must not clear it (the instance IS the secure server).
        self.require_auth = require_auth
        # The app's background poller reads this state from handler threads
        # concurrently with test setup mutating it, so all access is guarded.
        self._lock = threading.Lock()
        self.info = dict(DEFAULT_INFO)
        self._network_init()
        # `sheds` may be a list or None (the real server returns
        # `{"sheds": null}` when empty — a decoding path we must exercise).
        self.sheds: list | None = [dict(s) for s in DEFAULT_SHEDS]
        # ---- cloud sheds (plan 041): see `serve_cloud` ----
        self.cloud_usage: dict | None = None  # None: 501, a server without compute
        self._extend_refusals: list[tuple[str, str]] = []
        # (caller, shed incarnation, lowercased request id) -> the answer kept for it.
        self._extend_answers: dict[tuple[str, str, str], tuple[int, dict]] = {}
        self._extend_requests: list[dict] = []
        # The next extends whose reply is lost (`lose_extend_replies`), and those
        # answered 502 with nothing decided (`drop_extends`).
        self._extend_lost = 0
        self._extend_dropped = 0
        # Set: the next create streams this `error` event data (`refuse_create`).
        self.create_error_data: str | None = None
        # The next deletes refused with this status, nothing deleted (`refuse_deletes`).
        self._delete_refusals: list[int] = []
        # Holds (`hold_extend` / `hold_usage`): the next request of each waits for its
        # gate before it is answered; the counters say how many arrived and were answered.
        self._extend_hold: threading.Event | None = None
        self._usage_hold: threading.Event | None = None
        self._extend_arrived = 0
        self._usage_arrived = 0
        self._usage_answered = 0
        self._holds: list[threading.Event] = []  # every hold made, set again by `reset`
        # Create-stream controls.
        self.create_should_fail = False
        self.create_progress = ["resolving image", "starting VM", "provisioning workspace"]
        # The body of the most recent POST /api/sheds, so a test can assert
        # the image picker's chosen alias reached the create request.
        self.last_create_body: dict | None = None
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        # ---- the one-shot sheds-list hold (plan 026 §3.4, shed#400) ----
        # Armed → every GET /api/sheds waits on this Event until the release.
        self._sheds_hold: threading.Event | None = None
        self._sheds_waiting = 0  # requests waiting on the hold right now
        self._sheds_hold_expired = 0  # requests that gave up at _SHEDS_HOLD_MAX
        # ---- streams: shutdown and the held SSE handler threads ----
        self._shutdown = threading.Event()
        self._sse_threads: set[threading.Thread] = set()
        # ---- provisioning by delivery (plan 039 A6) and the source binding; one
        # Condition guards both (the stream handler threads touch them
        # concurrently with the test thread) ----
        self._dlv_cond = threading.Condition()
        # Set while `pause()` has the server down; the port it serves (kept across one).
        self._paused = False
        self._port = 0
        # ---- credential sources (plan 035 §3.4); all under _dlv_cond ----
        self._src_armed = False
        # The account service answers (None: machines do): "" or "not_delivering", or
        # "v0.12" (a v0.12 server's document, with no `machine_source`).
        self._src_service: str | None = None
        # A person on a server where a machine of theirs may answer instead of the
        # account service (plan 042 §3.1's `service_or_machine`): the service answers
        # until a machine is bound by a move, a stream is never bound by arriving, and
        # an unbind keeps the remembered machines.
        self._src_person = False
        # The user the documents name: "" is a server with no user list (its implicit
        # user, as `crates/fixtures/sources/local-implicit.json` pins it).
        self._src_user = "mock-user"
        self._src_bound: str | None = None  # the bound machine's id
        self._src_generation = 0
        # id -> {"name", "first_seen", "connected" (None: its live slots decide)}
        self._src_machines: dict[str, dict] = {}
        self._src_use_requests: list[dict] = []  # every POST /api/sources/use body
        self._src_unbind_requests: list[dict] = []  # every POST /api/sources/unbind body
        # Machines a stream attempt admits just after the next unbinds, one per unbind
        # (`admit_after_unbind`): the late admission an unbind can race.
        self._src_late_admits: list[tuple[str, str]] = []
        # Per next unbind, a machine the source moves to just before it is applied
        # (`move_before_unbind`; None: no move): another machine taking over in the
        # window between the app's last read and its unbind.
        self._src_pre_unbind: list[tuple[str, str] | None] = []
        self._src_unbind_v011 = False  # unbind refuses "machine_id", as v0.11 did
        self._src_use_script: list[int] = []  # statuses the next moves answer first
        self._src_use_delay = 0.0  # seconds every move waits before it is applied
        # The next GETs answer 503 SOURCE_BUSY (with this Retry-After) this many times.
        self._src_busy_left = 0
        self._src_busy_retry_after = "1"
        self._src_busy_skip = 0  # GETs answered as usual before the busy ones
        # The next GETs that take their document on arrival and answer it this many
        # seconds later (a read overtaken in transit), one entry per GET.
        self._src_late_reads: list[float] = []
        self._src_gets = 0  # GET /api/sources answered (busy and late ones included)
        self._src_late_answered = 0  # late GETs whose (old) answer has been written
        # ---- provisioning by delivery (plan 039 A6); all under _dlv_cond ----
        # machine id -> the live stream {"id", "end", "queue"} it holds (one per machine).
        self._dlv_live: dict[str, dict] = {}
        # every stream opened: {"id", "machine_id", "machine_name", "at"}.
        self._dlv_streams: list[dict] = []
        # every GET of the stream route, refused or not (machine id, decoded name).
        self._dlv_attempts: list[tuple[str | None, str | None]] = []
        # the monotonic time of each of those GETs (what proves a woken stream came
        # sooner than its backoff would have allowed).
        self._dlv_attempt_times: list[float] = []
        # request id -> {"stream", "machine_id", "deadline" (epoch), "request"}: sent, unanswered.
        self._dlv_pending: dict[str, dict] = {}
        # request id -> {"stream", "machine_id"}: answered (a repeat is already_answered).
        self._dlv_done: dict[str, dict] = {}
        # request ids written on a stream (what proves one was sent).
        self._dlv_written: list[str] = []
        # every answer POST: {"id", "stream", "machine_id", "machine_name", "status",
        # "code", "body" (the parsed answer, or None)}.
        self._dlv_answers: list[dict] = []
        # the next stream GETs answer these (status, body) first.
        self._dlv_refuse: list[tuple[int, dict]] = []
        # seconds between keepalive comments on an idle stream (the contract's 15).
        self.delivery_keepalive = 15.0
        # echo `X-Shed-Delivery-Version: 3` to a GET naming 3 (P-B), as a v0.15 or
        # later server; False: a server older than v0.15, which echoes nothing.
        self.delivery_v3 = True
        # provision controls and the activity feed.
        self.provision_progress = ["stage1: delivered", "clone: done", "stage2: delivered",
                                  "install: done"]
        self.provision_warning: str | None = None
        self.provision_should_fail = False
        self.provision_record = DELIVERED_RECORD
        self.provisions: list[str] = []
        # Set: every `GET /api/sheds/{name}` is refused with this (status, code, message).
        self.shed_doc_refusal: tuple[int, str, str] | None = None
        # Per shed name: members laid over `GET /api/sheds/{name}`'s document alone (the
        # listing keeps the old row), as a shed deleted and created again under its name
        # looks to a dashboard that has not listed it since.
        self.shed_doc_patch: dict[str, dict] = {}
        # Armed (`hold_provisions`): each provision waits, after its progress, for
        # `release_provisions` (at most 30 s), so a cell can act while one is in flight.
        self._provision_gate: threading.Event | None = None
        self.activity_events: list[dict] = [dict(e) for e in DEFAULT_ACTIVITY]
        self.activity_queries: list[dict] = []
        # The server's view of the feed: ids of events this user may not see (they
        # are scanned but never sent), and how many events one page may scan
        # (`activity.go`'s bound) — past it the page ends where the scan stopped,
        # possibly EMPTY, with a cursor. None: unbounded.
        self.activity_hidden: set[str] = set()
        self.activity_scan_budget: int | None = None

    @property
    def base_url(self) -> str:
        assert self._port, "start() first"
        return f"http://127.0.0.1:{self._port}"

    def snapshot(self) -> tuple[dict, list | None]:
        # Deep-copy the shed dicts under the lock so a GET never encodes a
        # dict that a concurrent lifecycle POST is mutating.
        with self._lock:
            sheds = None if self.sheds is None else [dict(s) for s in self.sheds]
            return dict(self.info), sheds

    def set_sheds(self, sheds: list | None) -> None:
        with self._lock:
            self.sheds = sheds

    def add_shed(self, shed: dict) -> None:
        """Append a shed to the served GET /api/sheds fixture, mimicking a shed
        created OUTSIDE the app (e.g. `shed create` from the CLI). Used by the
        dashboard auto-refresh cell to prove the open UI picks it up on its own."""
        self._add(dict(shed))

    def reset(self) -> None:
        with self._lock:
            self.info = dict(DEFAULT_INFO)
            self.sheds = [dict(s) for s in DEFAULT_SHEDS]
            self.create_should_fail = False
            self.last_create_body = None
            self.provision_progress = ["stage1: delivered", "clone: done",
                                       "stage2: delivered", "install: done"]
            self.provision_warning = None
            self.provision_should_fail = False
            self.provision_record = DELIVERED_RECORD
            self.provisions = []
            self.shed_doc_refusal = None
            self.shed_doc_patch = {}
            self.cloud_usage = None
            self._extend_refusals = []
            self._extend_answers = {}
            self._extend_requests = []
            self._extend_lost = 0
            self._extend_dropped = 0
            self.create_error_data = None
            self._delete_refusals = []
            holds, self._holds = self._holds, []
            self._extend_hold = self._usage_hold = None
            self._extend_arrived = self._usage_arrived = self._usage_answered = 0
            gate, self._provision_gate = self._provision_gate, None
        for h in holds:
            h.set()
        if gate is not None:
            gate.set()
        with self._lock:
            self._network_init()
        with self._lock:
            self.activity_events = [dict(e) for e in DEFAULT_ACTIVITY]
            self.activity_queries = []
            self.activity_hidden = set()
            self.activity_scan_budget = None
        self.release_sheds_list()  # never leave a handler thread parked

    # -- a shed's network (plan 043 B6) ----------------------------------
    def _network_init(self) -> None:
        """The network state, as a new mock has it (callers hold the lock or own the
        instance): the fixture's rule sets, audit off, every running gated shed's gate
        `loaded`, no log lines, no reads seen."""
        self.network_rule_sets: dict[str, dict] = network_rule_sets()
        self.network_audit = False
        #: name -> {"state", "reason"?}: a running gated shed's gate, when not loaded.
        self.network_gate: dict[str, dict] = {}
        #: name -> {"state", "reason"?}: a running guarded shed's fence, when not open.
        self.network_fence: dict[str, dict] = {}
        #: (name, created_at) -> lines, OLDEST first (`push_network_line` appends).
        self.network_log: dict[tuple[str, str], list[dict]] = {}
        #: Every status and log read, `{route, shed, query}` (the query's first values).
        self.network_reads: list[dict] = []
        #: The next this-many log reads answer 429 NETWORK_LOG_BUSY.
        self.network_log_busy = 0
        #: The next this-many log reads wait this long before answering: (count, s).
        self.network_log_delay: tuple[int, float] = (0, 0.0)
        #: Log reads answer `truncated: true` (the server's scan stopped early).
        self.network_log_truncated = False
        #: route ("status" / "log") -> {"name"?, "created_at"?}: a 200 that names
        #: another shed or incarnation than the one asked for (a server bug, or a
        #: name taken again between two reads), which the client must call gone.
        self.network_answer_as: dict[str, dict] = {}
        #: A server linked to an account service (plan 047): each set carries its
        #: `origin`, and a status may carry `outside_settings` / `ca_missing`. Off, the
        #: answers are a standalone server's, byte for byte.
        self.network_linked = False
        #: Names of the sets the organisation published (their origin is `organization`).
        self.network_org_sets: set[str] = set()
        #: Sheds whose status says `outside_settings` / `ca_missing` (linked only).
        self.network_outside_settings: set[str] = set()
        self.network_ca_missing: set[str] = set()

    def set_network_linked(self) -> None:
        """Answer as a linked server: origins on every set, and the organisation's sets
        of `rules-linked.json` (`corp`) published beside the others."""
        doc = json.loads((NETWORK_FIXTURES / "rules-linked.json").read_text())
        org = {x["name"]: {k: v for k, v in x.items() if k != "origin"}
               for x in doc["rule_sets"] if x.get("origin") == "organization"}
        with self._lock:
            self.network_linked = True
            self.network_org_sets = set(org)
            self.network_rule_sets = {**self.network_rule_sets, **org}

    def _network_set_view(self, st: dict) -> dict:
        out = dict(st)
        if self.network_linked:
            if st["name"] in self.network_org_sets:
                out["origin"] = "organization"
            elif st.get("built_in"):
                out["origin"] = "built_in"
            else:
                out["origin"] = "operator"
        return out

    def set_network_feature(self, on: bool) -> None:
        """Advertise `network_rules` (a server with the network routes) or not (an older
        one), keeping the rest of `/api/info`."""
        with self._lock:
            feats = [f for f in self.info.get("features") or [] if f != NETWORK_FEATURE]
            if on:
                feats += [NETWORK_FEATURE]
            self.info = {**self.info, "features": feats}

    def push_network_line(self, shed: str, created_at: str, line: dict) -> None:
        """One more line of the gate's log for the incarnation `(shed, created_at)`: the
        newest."""
        with self._lock:
            self.network_log.setdefault((shed, created_at), []).append(dict(line))

    def network_log_reads(self, shed: str | None = None) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.network_reads
                    if r["route"] == "log" and (shed is None or r["shed"] == shed)]

    def network_status_reads(self, shed: str | None = None) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.network_reads
                    if r["route"] == "status" and (shed is None or r["shed"] == shed)]

    def _network_shed(self, name: str, q: dict) -> tuple[dict | None, tuple[int, dict] | None]:
        """The shed `name` names now, checked against the request's `created_at` (by
        instant), or the refusal: 400 for a `created_at` that is not a time, 404
        SHED_NOT_FOUND for no such shed or another incarnation."""
        shed = self.shed(name)
        if "created_at" in q:
            want = _parse_utc(q["created_at"][0])
            if want is None:
                return None, (400, _api_error("INVALID_REQUEST", "created_at must be a time in RFC 3339 form (the shed's created_at)"))
            if shed is not None and _parse_utc(shed.get("created_at") or "") != want:
                return None, (404, _api_error(
                    "SHED_NOT_FOUND",
                    f"shed not found: {name} created at {q['created_at'][0]} (the name now has another shed)"))
        if shed is None:
            return None, (404, _api_error("SHED_NOT_FOUND", f"shed not found: {name}"))
        return shed, None

    def network_status(self, shed: dict) -> dict:
        """`GET /api/sheds/{name}/network` as `internal/api/network.go:shedNetwork`
        builds it: the mode, and — running and not open — the fence; a gated shed's sets
        the server has (in name order), the names it no longer has, audit, and — running
        — the gate."""
        mode = shed.get("network_profile") or "open"
        out: dict = {"name": shed["name"], "created_at": shed.get("created_at") or "", "mode": mode}
        with self._lock:
            sets, audit = self.network_rule_sets, self.network_audit
            gate = self.network_gate.get(shed["name"])
            fence = self.network_fence.get(shed["name"])
        if shed.get("status") == "running" and mode != "open":
            out["fence"] = dict(fence) if fence else {"state": "open"}
        if mode != "gated":
            with self._lock:
                out.update(self.network_answer_as.get("status", {}))
            return out
        names = sorted(set(shed.get("network_rules") or []))
        have = [sets[n] for n in names if n in sets]
        missing = [n for n in names if n not in sets]
        if have:
            with self._lock:
                out["rule_sets"] = [self._network_set_view(x) for x in have]
        if missing:
            out["missing_rule_sets"] = missing
        if audit:
            out["audit"] = True
        if shed.get("status") == "running":
            out["gate"] = dict(gate) if gate else {"state": "loaded"}
        with self._lock:
            if self.network_linked and shed["name"] in self.network_outside_settings:
                out["outside_settings"] = True
            if self.network_linked and shed["name"] in self.network_ca_missing:
                out["ca_missing"] = True
            out.update(self.network_answer_as.get("status", {}))
        return out

    def network_log_answer(self, shed: dict, q: dict) -> dict:
        """`GET /api/sheds/{name}/network/log` (no follow): the incarnation's newest
        lines whose verdict is asked for, newest first, at most `limit` (default 100,
        at most 1000). As the server's matcher (`internal/gate/gatelog`): with a
        `verdict`, only decisions match (a `close` line never does), and the limit
        counts matches only."""
        verdicts = {v.strip() for raw in q.get("verdict", []) for v in raw.split(",") if v.strip()}
        try:
            limit = int(q.get("limit", ["100"])[0])
        except ValueError:
            limit = 100
        limit = max(1, min(limit, 1000))
        key = (shed["name"], shed.get("created_at") or "")
        with self._lock:
            lines = [dict(x) for x in reversed(self.network_log.get(key, []))]
        if verdicts:
            lines = [x for x in lines
                     if x.get("event") == "decision" and x.get("verdict") in verdicts]
        with self._lock:
            truncated, answer_as = self.network_log_truncated, dict(self.network_answer_as.get("log", {}))
        return {"name": shed["name"], "created_at": shed.get("created_at") or "",
                "lines": lines[:limit], "truncated": truncated, **answer_as}

    # -- the one-shot sheds-list hold (plan 026 §3.4, shed#400) ------------
    def hold_sheds_list(self) -> None:
        """Arm a ONE-SHOT hold on `GET /api/sheds`: from now until
        `release_sheds_list()`, every sheds list waits for that one release (or
        `_SHEDS_HOLD_MAX`) before it answers. The release consumes the arming,
        so nothing is held after it. Arm it BEFORE the app launches and the app's
        first shed list is held, whichever request is first: the shell's own
        `list_sheds` and a background listing fan out to the same route.

        The cell it exists for (`test_tauri_downhost.py`) holds that first list
        until the UI has already published a real `hosts: 2` report — the exact
        interleaving in which the bridge's initial report used to land a zero
        seed over it."""
        with self._lock:
            if self._sheds_hold is None:
                self._sheds_hold = threading.Event()
            self._sheds_hold_expired = 0

    def release_sheds_list(self) -> None:
        """Answer every held sheds list now, and disarm the hold. Idempotent."""
        with self._lock:
            hold, self._sheds_hold = self._sheds_hold, None
        if hold is not None:
            hold.set()

    def sheds_waiting(self) -> int:
        """How many sheds lists are parked on the hold right now — what proves the
        app's first list really is still in flight."""
        with self._lock:
            return self._sheds_waiting

    def sheds_hold_expired(self) -> int:
        """How many held sheds lists answered at `_SHEDS_HOLD_MAX` instead of at
        the release (since the hold was last armed)."""
        with self._lock:
            return self._sheds_hold_expired

    def _await_sheds_release(self) -> None:
        """Called by the handler before it answers `GET /api/sheds`: park on the
        hold if one is armed. The snapshot is taken AFTER, so the held list
        answers with the state at the release."""
        with self._lock:
            hold = self._sheds_hold
            if hold is None:
                return
            self._sheds_waiting += 1
        released = hold.wait(timeout=_SHEDS_HOLD_MAX)
        with self._lock:
            self._sheds_waiting -= 1
            if not released:
                self._sheds_hold_expired += 1

    def last_create(self) -> dict | None:
        with self._lock:
            return None if self.last_create_body is None else dict(self.last_create_body)

    def hold_provisions(self) -> None:
        """From now on each provision waits, after its progress, for the release."""
        with self._lock:
            self._provision_gate = threading.Event()

    def release_provisions(self) -> None:
        with self._lock:
            gate, self._provision_gate = self._provision_gate, None
        if gate is not None:
            gate.set()

    def shed(self, name: str) -> dict | None:
        with self._lock:
            for s in (self.sheds or []):
                if s["name"] == name:
                    return dict(s)
        return None

    # -- cloud sheds (plan 041) ---------------------------------------------
    def serve_cloud(self, sheds: list[dict] | None = None,
                    usage: dict | None = CLOUD_USAGE) -> None:
        """Become a remote server with leases: `CLOUD_INFO`, the cloud fixture's rows
        (`cloud_sheds()`, or `sheds`), and `usage` for `GET /api/cloud/usage` (None:
        501)."""
        with self._lock:
            self.info = dict(CLOUD_INFO)
            self.sheds = cloud_sheds() if sheds is None else sheds
            self.cloud_usage = None if usage is None else json.loads(json.dumps(usage))

    def refuse_extend(self, code: str, reason: str = "") -> None:
        """The next extend is refused with `code` (one of `EXTEND_REFUSALS`), at its
        status, with `reason` when given. Several calls queue in order."""
        assert code in EXTEND_REFUSALS, code
        with self._lock:
            self._extend_refusals.append((code, reason))

    def lose_extend_replies(self, n: int) -> None:
        """The next `n` extends are decided as usual (applied, refused or answered
        again for a repeated request id) and each reply is lost: a 502 with no API
        error goes back instead, as from a gateway that dropped the answer."""
        with self._lock:
            self._extend_lost = n

    def drop_extends(self, n: int) -> None:
        """The next `n` extends are answered 502 with nothing decided (no lease moves,
        no answer kept)."""
        with self._lock:
            self._extend_dropped = n

    def move_lease(self, name: str, hours: int) -> None:
        """Move `name`'s lease end `hours` later, as an extend the service applied
        late would."""
        with self._lock:
            shed = next(s for s in (self.sheds or []) if s["name"] == name)
            lease = shed["cloud"]["lease"]
            end = _parse_utc(lease["expires_at"])
            assert end is not None, lease
            lease["expires_at"] = _utc(end + timedelta(hours=hours))

    def refuse_deletes(self, n: int, status: int = 503) -> None:
        """The next `n` deletes are answered `status` with an API error and delete
        nothing."""
        with self._lock:
            self._delete_refusals.extend([status] * n)

    def _delete_refusal(self) -> int | None:
        with self._lock:
            return self._delete_refusals.pop(0) if self._delete_refusals else None

    def refuse_create(self, data: str = CREATE_REFUSED_DATA) -> None:
        """Every create streams one `error` event with `data` (by default the recorded
        refusal, `create-refused.sse`) and no shed, until `reset`."""
        with self._lock:
            self.create_error_data = data

    def hold_extend(self) -> threading.Event:
        """The next extend that arrives waits, before anything is decided, until the
        returned event is set (`reset` sets it too)."""
        gate = threading.Event()
        with self._lock:
            self._extend_hold = gate
            self._holds.append(gate)
        return gate

    def hold_usage(self) -> threading.Event:
        """The next usage read takes its answer when it arrives, then waits to send it
        until the returned event is set (`reset` sets it too)."""
        gate = threading.Event()
        with self._lock:
            self._usage_hold = gate
            self._holds.append(gate)
        return gate

    def cloud_counts(self) -> dict:
        """`{extend_arrived, usage_arrived, usage_answered}`: the extends that reached
        the mock (held ones included) and the usage reads that arrived and were sent."""
        with self._lock:
            return {"extend_arrived": self._extend_arrived, "usage_arrived": self._usage_arrived,
                    "usage_answered": self._usage_answered}

    def _arrive_extend(self) -> None:
        with self._lock:
            self._extend_arrived += 1
            gate, self._extend_hold = self._extend_hold, None
        if gate is not None:
            gate.wait(30)

    def _note_usage_answered(self) -> None:
        with self._lock:
            self._usage_answered += 1

    def extend_requests(self) -> list[dict]:
        """Every extend body received, with the shed's name under `name`."""
        with self._lock:
            return [dict(r) for r in self._extend_requests]

    def _extend(self, name: str, body: object, caller: str = "") -> tuple[int, dict]:
        """`POST /api/sheds/{name}/extend` as the server answers it (`handleExtendShed`):
        the body's shape, `hours` and a `request_id` that is a UUID when given are
        checked first (400 `INVALID_REQUEST`, nothing recorded). An answer is kept for
        its caller, shed and request id together, as the server derives the service's
        id from all three: the same id from another caller or for another shed is a
        new extend, and so is the same id for a shed created again under the name."""
        if not isinstance(body, dict) or set(body) - {"hours", "request_id"}:
            return 400, _api_error("INVALID_REQUEST", 'the body must be {"hours": N}')
        hours = body.get("hours")
        if not isinstance(hours, int) or isinstance(hours, bool) or not 1 <= hours <= 720:
            return 400, _api_error("INVALID_REQUEST", "hours must be 1 to 720")
        rid = body.get("request_id")
        if rid is None:  # JSON null decodes to the empty id, as in Go
            rid = ""
        if not isinstance(rid, str):
            return 400, _api_error("INVALID_REQUEST", 'the body must be {"hours": N}')
        if rid and not _UUID_RE.fullmatch(rid):
            return 400, _api_error("INVALID_REQUEST", "request_id must be a UUID")
        with self._lock:
            self._extend_requests.append({"name": name, **body})
            if "lease" not in self.info.get("features", []):
                return 501, _api_error("FEATURE_UNSUPPORTED", "extend is not supported")
            # The shed is resolved first, and the answer kept for this incarnation of
            # it (its id, else its name and creation time, as the server's
            # `ExtendRequestID` falls back): a shed created again under its name is
            # another shed. The id is a UUID in either case, compared lowercased.
            shed = next((s for s in (self.sheds or []) if s["name"] == name), None)
            if shed is None:
                return 404, _api_error("SHED_NOT_FOUND", f"shed {name!r} not found")
            incarnation = shed.get("id") or f"{name}@{shed.get('created_at', '')}"
            key = (caller, incarnation, rid.lower())
            if self._extend_dropped > 0:
                self._extend_dropped -= 1
                return 502, {}
            if rid and key in self._extend_answers:
                answer = self._extend_answers[key]
            else:
                answer = self._extend_locked(name, hours)
                # An answer is kept, as the account service keeps it; a 5xx (the
                # service not reached) decided nothing, so a retry is a new try.
                if rid and answer[0] < 500:
                    self._extend_answers[key] = answer
            if self._extend_lost > 0:
                self._extend_lost -= 1
                return 502, {}
            return answer

    def _extend_locked(self, name: str, hours: int) -> tuple[int, dict]:
        def refusal(code: str, reason: str = "") -> tuple[int, dict]:
            err = {"code": code, "message": EXTEND_REFUSAL_MESSAGE}
            if reason:
                err["reason"] = reason
            return EXTEND_REFUSALS[code], {"error": err}

        if self._extend_refusals:
            return refusal(*self._extend_refusals.pop(0))
        shed = next((s for s in (self.sheds or []) if s["name"] == name), None)
        if shed is None:
            return 404, _api_error("SHED_NOT_FOUND", f"shed {name!r} not found")
        lease = (shed.get("cloud") or {}).get("lease")
        if lease is None:
            return refusal("COMPUTE_UNAVAILABLE")
        end, cap = _parse_utc(lease["expires_at"]), _parse_utc(lease["max_expires_at"])
        now = datetime.now(timezone.utc)
        if end is None or cap is None or end <= now:
            return refusal("LEASE_ENDED")
        if not lease.get("extendable"):
            return refusal("EXTEND_NOT_ALLOWED")
        new_end = end + timedelta(hours=hours)
        if new_end > cap:
            return refusal("LEASE_AT_CAP")
        lease["expires_at"] = _utc(new_end)
        lease["extendable"] = new_end + timedelta(hours=1) <= cap
        return 200, json.loads(json.dumps(shed))

    def _usage(self) -> tuple[int, dict]:
        with self._lock:
            self._usage_arrived += 1
            gate, self._usage_hold = self._usage_hold, None
            if self.cloud_usage is None:
                answer = 501, _api_error("FEATURE_UNSUPPORTED", "cloud usage is not supported")
            else:
                answer = 200, json.loads(json.dumps(self.cloud_usage))
        if gate is not None:
            gate.wait(30)
        return answer

    # -- mutations the request handlers call (under lock) -----------------
    def _set_status(self, name: str, status: str) -> bool:
        with self._lock:
            for s in (self.sheds or []):
                if s["name"] == name:
                    s["status"] = status
                    return True
        return False

    def _delete(self, name: str) -> bool:
        with self._lock:
            if not self.sheds:
                return False
            before = len(self.sheds)
            self.sheds = [s for s in self.sheds if s["name"] != name]
            return len(self.sheds) != before

    def _add(self, shed: dict) -> None:
        with self._lock:
            if self.sheds is None:
                self.sheds = []
            self.sheds.append(shed)

    # -- plugin message-bus: test-facing helpers (leg 3a.2) ---------------
    def arm_source(self, machine_id: str = NOT_SOURCE_ACTIVE["machine_id"],
                   machine_name: str = NOT_SOURCE_ACTIVE["machine_name"],
                   connected: bool = True) -> None:
        """Become a pinning server whose binding names `machine_id` (shown as
        `machine_name`, `connected` as given). Call before the app launches."""
        assert _MACHINE_ID_RE.fullmatch(machine_id), machine_id
        with self._dlv_cond:
            self._src_armed = True
            self._src_bound = machine_id
            self._src_generation = 1
            self._src_machines[machine_id] = {
                "name": machine_name, "first_seen": "2026-11-16T09:00:00Z",
                "connected": connected}

    def serve_implicit_user(self) -> None:
        """Name the user of every local document and unbind answer `""`: a server with
        no user list, whose only user is the implicit one."""
        with self._dlv_cond:
            self._src_user = ""

    def arm_source_unbound(self) -> None:
        """Become a pinning server with no machine bound yet: the first machine whose
        delivery stream arrives is bound (the server's first-connect rule)."""
        with self._dlv_cond:
            self._src_armed = True
            self._src_bound = None

    def serve_service_source(self, state: str = "") -> None:
        """Become a directory server on which the account service answers for this user
        (plan 040 §3.2): `GET /api/sources` answers the fixture's document, with
        `"state": "not_delivering"` when `state` says so (`"v0.12"`: a v0.12 server's
        document, with no `machine_source`), and the stream, answer, move and unbind routes
        answer `409 SOURCE_IS_SERVICE`. As the server does when it starts so, no machine
        is bound and none is remembered, and every live stream ends."""
        assert state in ("", "not_delivering", "v0.12"), state
        with self._dlv_cond:
            self._src_armed = True
            self._src_service = state
            self._src_person = False
            self._src_bound = None
            self._src_machines.clear()
            self._dlv_end_all_locked()

    def serve_person_source(self) -> None:
        """Become a directory server on which a machine of this person's may answer
        instead of the account service (plan 042 §3.3, policy `service_or_machine`).
        `GET /api/sources` is the account service's document with the remembered
        machines and `machine_source: allowed` while none is bound, else the machine's
        with `fallback` naming the service. A stream is remembered and, with no machine
        bound, refused `409 SOURCE_IS_SERVICE` (never bound by arriving); a move binds a
        remembered machine; an unbind clears the binding, keeps the machines and ends
        the streams. Starts with nothing remembered or bound, every live stream ended."""
        with self._dlv_cond:
            self._src_armed = True
            self._src_person = True
            self._src_service = None
            self._src_bound = None
            self._src_machines.clear()
            self._dlv_end_all_locked()

    def forget_machines(self) -> None:
        """The server forgets every remembered machine and the binding (what an upgrade
        under a running app, or an eviction, looks like to the app)."""
        with self._dlv_cond:
            self._src_bound = None
            self._src_machines.clear()
            self._dlv_cond.notify_all()

    def remembered_machines(self) -> list[str]:
        with self._dlv_cond:
            return list(self._src_machines)

    def stop_service_source(self) -> None:
        """The account service no longer answers for this user (the name moved to the
        server's local admins): machines do again, with none bound, so the first
        machine whose stream arrives is bound."""
        with self._dlv_cond:
            assert self._src_service is not None, "serve_service_source first"
            self._src_service = None
            self._dlv_cond.notify_all()

    def know_machine(self, machine_id: str, machine_name: str) -> None:
        """Record a machine as seen for this user — what a delivery stream from it
        does on the real server (a move to an unseen machine is 404)."""
        with self._dlv_cond:
            self._src_machines.setdefault(machine_id, {
                "name": machine_name, "first_seen": "2026-11-16T09:30:00Z",
                "connected": None})

    def move_source(self, machine_id: str, machine_name: str) -> None:
        """Another machine takes the source (what its `shed source use` does on the
        real server): the binding moves, and this machine's streams end."""
        assert _MACHINE_ID_RE.fullmatch(machine_id), machine_id
        with self._dlv_cond:
            assert self._src_armed, "arm_source first"
            self._src_machines.setdefault(machine_id, {
                "name": machine_name, "first_seen": "2026-11-16T09:45:00Z",
                "connected": True})
            self._src_move_locked(machine_id)

    def source_busy(self, times: int, retry_after: str = "1", skip: int = 0) -> None:
        """Answer the next `times` source reads 503 SOURCE_BUSY with `Retry-After`, after
        `skip` reads answered as usual."""
        with self._dlv_cond:
            self._src_busy_left = times
            self._src_busy_retry_after = retry_after
            self._src_busy_skip = skip

    def source_reads_late(self, *delays: float) -> None:
        """The next source reads each take the document as they arrive and answer it
        `delay` seconds later — a read overtaken by newer ones in transit."""
        with self._dlv_cond:
            self._src_late_reads = list(delays)

    def source_gets(self) -> int:
        with self._dlv_cond:
            return self._src_gets

    def source_late_answered(self) -> int:
        with self._dlv_cond:
            return self._src_late_answered

    def delay_source_use(self, seconds: float) -> None:
        """Every following move waits this long (outside the lock) before it is
        applied — so two can be in flight at once."""
        with self._dlv_cond:
            self._src_use_delay = seconds

    def source_bound(self) -> str | None:
        with self._dlv_cond:
            return self._src_bound

    def admit_after_unbind(self, machine_id: str, machine_name: str, times: int = 1) -> None:
        """The next `times` unbinds are each followed at once by a late admission of
        `machine_id`: a stream attempt the server received before the unbind and admits
        after it, which binds that machine again (its stream long gone)."""
        assert _MACHINE_ID_RE.fullmatch(machine_id), machine_id
        with self._dlv_cond:
            self._src_late_admits.extend([(machine_id, machine_name)] * times)

    def move_before_unbind(self, machine_id: str, machine_name: str, skip: int = 0) -> None:
        """Just before the unbind after the next `skip` ones is applied, the source moves
        to `machine_id` (another machine's `shed source use` landing between the app's
        last read and its unbind)."""
        assert _MACHINE_ID_RE.fullmatch(machine_id), machine_id
        with self._dlv_cond:
            self._src_pre_unbind.extend([None] * skip + [(machine_id, machine_name)])

    def unbind_like_v011(self) -> None:
        """The unbind route refuses a `machine_id` field `400 INVALID_REQUEST`, as a
        v0.11 server's strict decoder does."""
        with self._dlv_cond:
            self._src_unbind_v011 = True

    def source_unbind_requests(self) -> list[dict]:
        """Every `POST /api/sources/unbind` body received, refused ones included."""
        with self._dlv_cond:
            return [dict(b) for b in self._src_unbind_requests]

    def source_use_requests(self) -> list[dict]:
        """Every `POST /api/sources/use` body received, refused ones included."""
        with self._dlv_cond:
            return [dict(b) for b in self._src_use_requests]

    def source_use_script(self, statuses: list[int]) -> None:
        """Answer the next moves with these statuses (pinned bodies) first."""
        for status in statuses:
            assert status in _SOURCE_USE_REFUSALS, f"no pinned body for {status}"
        with self._dlv_cond:
            self._src_use_script = list(statuses)

    def _src_document(self) -> dict:
        """The GET/POST answer (caller holds _dlv_cond)."""
        if self._src_service is not None:
            doc = {"": SERVICE_SOURCE_DOCUMENT, "not_delivering": SERVICE_NOT_DELIVERING_DOCUMENT,
                   "v0.12": SERVICE_V012_DOCUMENT}[self._src_service]
            return json.loads(json.dumps(doc))
        if self._src_person and self._src_bound is None:
            doc = json.loads(json.dumps(SERVICE_MACHINE_ALLOWED_DOCUMENT))
            doc["user"] = "mock-user"
            doc["machines"] = self._src_machine_list()
            return doc
        binding = None
        if self._src_bound is not None:
            ref = [{"kind": "machine", "id": self._src_bound}]
            binding = {"delivery": ref, "signing": list(ref),
                       "bound_at": "2026-11-16T10:00:00Z", "bound_by": "mock-user",
                       "generation": self._src_generation}
        doc = {"user": self._src_user, "binding": binding, "machines": self._src_machine_list()}
        if self._src_person:
            doc["machine_source"] = "allowed"
            doc["fallback"] = dict(MACHINE_OVER_SERVICE_DOCUMENT["fallback"])
        return doc

    def _src_machine_list(self) -> list[dict]:
        """The remembered machines as the document lists them (caller holds _dlv_cond)."""
        machines = []
        for mid, m in self._src_machines.items():
            connected = m["connected"]
            if connected is None:
                connected = mid in self._dlv_live
            machines.append({"id": mid, "name": m["name"], "key_fingerprint": "SHA256:mock",
                             "first_seen": m["first_seen"], "connected": connected,
                             "namespaces": []})
        return machines

    def _src_move_locked(self, mid: str) -> None:
        """Bind `mid` (caller holds _dlv_cond). As the real server's move, and at
        once rather than when the old stream's handler gets round to closing: every
        other machine's delivery stream is unregistered and told to end, and its
        pending requests fail. So only the new source holds a stream, a request can
        never be pushed onto an ended one, the old machine's later answers are
        refused SOURCE_NOT_BOUND, and after a move away and back its answer on the
        old stream names a request that no longer waits (`unknown_request`)."""
        if mid == self._src_bound:
            return
        self._src_bound = mid
        self._src_generation += 1
        for owner, live in list(self._dlv_live.items()):
            if owner != mid:
                live["end"].set()
                del self._dlv_live[owner]
                for rid in [r for r, p in self._dlv_pending.items() if p["stream"] == live["id"]]:
                    del self._dlv_pending[rid]
        self._dlv_cond.notify_all()

    def _src_get(self) -> tuple[str, object, float] | None:
        """A read: None when unarmed (a plain 404), else `("busy", retry_after, 0)` or
        `("doc", document, delay)` — the document as it stands NOW, to be answered
        after `delay` seconds."""
        with self._dlv_cond:
            if not self._src_armed:
                return None
            self._src_gets += 1
            self._dlv_cond.notify_all()
            if self._src_busy_skip > 0:
                self._src_busy_skip -= 1
            elif self._src_busy_left > 0:
                self._src_busy_left -= 1
                return "busy", self._src_busy_retry_after, 0.0
            delay = self._src_late_reads.pop(0) if self._src_late_reads else 0.0
            return "doc", self._src_document(), delay

    def _src_late_done(self) -> None:
        with self._dlv_cond:
            self._src_late_answered += 1
            self._dlv_cond.notify_all()

    def _src_use(self, body: dict) -> tuple[int, dict] | None:
        """A move: (status, body), or None when unarmed (a plain 404)."""
        with self._dlv_cond:
            if not self._src_armed:
                return None
            self._src_use_requests.append(dict(body))
            self._dlv_cond.notify_all()
            if self._src_service is not None:
                return 409, _source_is_service()
            delay = self._src_use_delay
        if delay:
            time.sleep(delay)
        with self._dlv_cond:
            if self._src_use_script:
                status = self._src_use_script.pop(0)
                return status, _SOURCE_USE_REFUSALS[status]
            mid = body.get("machine_id")
            if not isinstance(mid, str) or not _MACHINE_ID_RE.fullmatch(mid):
                return 400, {"error": {"code": "INVALID_REQUEST",
                                       "message": "machine_id must be a machine's full id, 32 "
                                                  "lowercase hex digits ('shed source ls --json' "
                                                  "lists them)"}}
            if mid not in self._src_machines:
                return 404, {"error": {"code": "SOURCE_MACHINE_NOT_FOUND",
                                       "message": "this server has not seen that machine"}}
            self._src_move_locked(mid)
            return 200, self._src_document()

    def _src_unbind(self, body: object) -> tuple[int, dict] | None:
        """An unbind (`shed source unbind`): (status, body), or None when unarmed (a
        plain 404). As the server's `handleUnbindSource`: the binding and every
        remembered machine are forgotten and every stream of the user ends (its pending
        requests fail); nothing bound is `"unbound": false`. A `machine_id` makes it a
        compare-and-clear: another machine bound is `409 SOURCE_MOVED`, nothing
        changed."""
        with self._dlv_cond:
            if not self._src_armed:
                return None
            self._src_unbind_requests.append(dict(body) if isinstance(body, dict) else {})
            self._dlv_cond.notify_all()
            fields = {"user"} if self._src_unbind_v011 else {"user", "machine_id"}
            if not isinstance(body, dict) or set(body) - fields:
                return 400, _api_error("INVALID_REQUEST",
                                       'the body must be {} or {"user":"<name>"}')
            want = body.get("machine_id")
            if want is not None and (not isinstance(want, str)
                                     or not _MACHINE_ID_RE.fullmatch(want)):
                return 400, _api_error("INVALID_REQUEST", "machine_id must be a machine's "
                                       "full id, 32 lowercase hex digits")
            if self._src_service is not None:
                return 409, _source_is_service()
            moved = self._src_pre_unbind.pop(0) if self._src_pre_unbind else None
            if moved is not None:
                mid, name = moved
                self._src_machines.setdefault(mid, {
                    "name": name, "first_seen": "2026-11-16T09:45:00Z", "connected": True})
                self._src_move_locked(mid)
            if want and self._src_bound is not None and self._src_bound != want:
                return 409, _api_error("SOURCE_MOVED", "the credential source of your "
                                       "user is not that machine any more: nothing was "
                                       "cleared")
            bound = self._src_bound
            previous = None
            if bound is not None:
                previous = {"id": bound,
                            "name": self._src_machines.get(bound, {}).get("name", "")}
            forgotten = 0 if self._src_person else len(self._src_machines)
            if bound is not None:
                self._src_bound = None
                self._src_generation += 1
                if not self._src_person:  # a person's unbind keeps their machines
                    self._src_machines.clear()
                self._dlv_end_all_locked()
            if self._src_late_admits and not self._src_person:
                mid, name = self._src_late_admits.pop(0)
                self._src_machines[mid] = {"name": name, "connected": False,
                                           "first_seen": "2026-11-16T09:30:00Z"}
                self._src_bound = mid
                self._src_generation += 1
            return 200, {"user": self._src_user, "unbound": bound is not None,
                         "previous": previous,
                         "forgotten_machines": forgotten if bound is not None else 0}

    def _src_admit(self, identity: tuple[str | None, str | None]) -> tuple[int, object] | None:
        """The pin on a delivery stream (caller holds _dlv_cond): None to serve it,
        else the refusal. Unarmed: always None. The stream route has checked the
        machine headers already. With no machine bound, this one is bound (the
        server's first-connect rule)."""
        if not self._src_armed:
            return None
        if self._src_service is not None:
            return 409, _source_is_service()
        mid, name = identity
        if mid not in self._src_machines:
            self._src_machines[mid] = {"name": name or "", "connected": None,
                                       "first_seen": "2026-11-16T09:30:00Z"}
        if self._src_person and self._src_bound is None:
            # Remembered, never bound by arriving: the account service answers.
            self._dlv_cond.notify_all()
            return 409, _source_is_service()
        if self._src_bound is None:
            self._src_bound = mid
            self._src_generation += 1
        if mid != self._src_bound:
            bound = self._src_machines.get(self._src_bound or "", {})
            return 403, _not_source_body(self._src_bound or "", bound.get("name", ""))
        return None

    # -- provisioning by delivery (plan 039 A6): test-facing helpers -------
    def _dlv_wait(self, what: str, cond, timeout: float):
        """Wait (under _dlv_cond) until `cond()` is truthy; return it."""
        deadline = time.monotonic() + timeout
        with self._dlv_cond:
            while True:
                got = cond()
                if got:
                    return got
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError(f"mock: timed out waiting for {what}")
                self._dlv_cond.wait(left)

    def delivery_streams(self) -> list[dict]:
        """Every delivery stream opened, in order: `{id, machine_id, machine_name, at,
        versions, version}` (`versions`: each `X-Shed-Delivery-Versions` line its GET
        carried; `version`: 3 when it was given the echo, else 2)."""
        with self._dlv_cond:
            return [dict(s) for s in self._dlv_streams]

    def delivery_attempts(self) -> list[tuple[str | None, str | None]]:
        """Every GET of the stream route, refused ones too."""
        with self._dlv_cond:
            return list(self._dlv_attempts)

    def delivery_attempt_times(self) -> list[float]:
        """The monotonic time of every GET of the stream route, in order."""
        with self._dlv_cond:
            return list(self._dlv_attempt_times)

    def live_delivery_stream(self, timeout: float = 10.0, after: int = 0) -> dict:
        """The live stream once one is open and at least `after` + 1 were opened."""
        def find():
            if len(self._dlv_streams) <= after:
                return None
            for live in self._dlv_live.values():
                return {"id": live["id"], "machine_id": live["machine_id"]}
            return None
        return self._dlv_wait("a live delivery stream", find, timeout)

    def refuse_delivery_stream(self, status: int, code: str, message: str = "refused",
                               times: int = 1) -> None:
        """The next `times` stream GETs answer `status` with the API error `code`."""
        with self._dlv_cond:
            self._dlv_refuse.extend([(status, _api_error(code, message))] * times)

    def push_delivery_request(self, *, shed: str = "widgets", backend: str = "vz",
                              repo: str | None = None, reason: str = "create",
                              user: str = "", local_dir: str | None = None,
                              project_dir: str | None = None, deadline_s: int = 60,
                              timeout: float = 10.0, version: int = 3) -> dict:
        """Send a request (CONTRACT.md §1) on the live stream; returns it. `repo` is an
        `owner/name`; its URL is `git@git.example.test:<repo>.git`. `version` is the
        request's own (3, the only one the app answers)."""
        req_shed = {"name": shed, "id": "q6c3g4ymb5m2dkxwe7kyz5hhzu", "backend": backend}
        if repo:
            req_shed["repo"] = {"url": f"git@git.example.test:{repo}.git", "name": repo}
            req_shed["project_dir"] = f"/home/shed/{repo.split('/')[1]}"
        if local_dir:
            req_shed["local_dir"] = local_dir
        if project_dir:
            req_shed["project_dir"] = project_dir
        deadline = time.time() + deadline_s
        req = {"version": version, "id": secrets.token_hex(16), "reason": reason,
               "deadline": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(deadline)),
               "user": user, "shed": req_shed}
        live = self.live_delivery_stream(timeout)
        with self._dlv_cond:
            stream = next((l for l in self._dlv_live.values() if l["id"] == live["id"]), None)
            if stream is None:
                raise RuntimeError("mock: the delivery stream ended before the push")
            self._dlv_pending[req["id"]] = {"stream": stream["id"],
                                            "machine_id": stream["machine_id"],
                                            "deadline": deadline, "request": req}
            stream["queue"].put(json.dumps(req, separators=(",", ":")))
        return req

    def wait_delivery_written(self, request_id: str, timeout: float = 10.0) -> None:
        """Until `request_id` was written on its stream."""
        self._dlv_wait(f"request {request_id} written",
                       lambda: request_id in self._dlv_written, timeout)

    def end_delivery_stream(self) -> None:
        """End every live delivery stream (the server closes it): its pending requests
        fail at once and are never sent again."""
        with self._dlv_cond:
            for live in list(self._dlv_live.values()):
                live["end"].set()
            self._dlv_cond.notify_all()

    def _dlv_end_all_locked(self) -> None:
        """Unregister and end every live stream now, failing its pending requests
        (caller holds _dlv_cond) — what an unbind or a move does on the server."""
        for owner, live in list(self._dlv_live.items()):
            live["end"].set()
            del self._dlv_live[owner]
            for rid in [r for r, p in self._dlv_pending.items() if p["stream"] == live["id"]]:
                del self._dlv_pending[rid]
        self._dlv_cond.notify_all()

    def await_delivery_answer(self, request_id: str, timeout: float = 10.0) -> dict:
        """The answer to `request_id` the mock accepted (`204`)."""
        return self._dlv_wait(
            f"an accepted answer to {request_id}",
            lambda: next((a for a in self._dlv_answers
                          if a["id"] == request_id and a["status"] == 204), None),
            timeout)

    def delivery_answers(self) -> list[dict]:
        with self._dlv_cond:
            return [dict(a) for a in self._dlv_answers]

    def _dlv_open(self, mid: str, name: str,
                  versions: list[str] | None = None) -> tuple[int, dict] | dict:
        """Admit a stream for machine `mid`: a scripted refusal, the duplicate refusal,
        or the new stream's record (`version` 3; a stream whose `versions` name no 3 is
        refused 426, and a `delivery_v3 = False` mock plays a server older than v0.15,
        which echoes nothing)."""
        with self._dlv_cond:
            self._dlv_attempts.append((mid, name))
            self._dlv_attempt_times.append(time.monotonic())
            self._dlv_cond.notify_all()
            if self._dlv_refuse:
                return self._dlv_refuse.pop(0)
            versions = list(versions or [])
            if self.delivery_v3 and not delivery_versions_name_3(versions):
                # Version 3 only: a stream whose GET names no 3 is refused before
                # it opens and nothing of the machine is remembered (the contract's
                # `refused-*` stream fixtures).
                return (426, _api_error(
                    "DELIVERY_VERSION_UNSUPPORTED",
                    "this server speaks delivery version 3 only: upgrade the shed app to v0.15 or later"))
            pinned = self._src_admit((mid, name))
            if pinned is not None:
                return pinned
            if mid in self._dlv_live:
                return (409, _api_error(
                    "SOURCE_DUPLICATE_STREAM",
                    "this machine already holds its delivery stream on this server; it is retried"))
            version = 3 if self.delivery_v3 else 2
            live = {"id": secrets.token_hex(16), "machine_id": mid, "end": threading.Event(),
                    "queue": queue.Queue(), "version": version}
            self._dlv_live[mid] = live
            self._dlv_streams.append({"id": live["id"], "machine_id": mid,
                                      "machine_name": name, "at": time.monotonic(),
                                      "versions": versions, "version": version})
            self._dlv_cond.notify_all()
            return live

    def _dlv_close(self, live: dict) -> None:
        """The stream ended: unregister it and fail its pending requests."""
        with self._dlv_cond:
            if self._dlv_live.get(live["machine_id"]) is live:
                del self._dlv_live[live["machine_id"]]
            for rid in [r for r, p in self._dlv_pending.items() if p["stream"] == live["id"]]:
                del self._dlv_pending[rid]
            self._dlv_cond.notify_all()

    def _dlv_mark_written(self, frame: str) -> None:
        with self._dlv_cond:
            self._dlv_written.append(json.loads(frame)["id"])
            self._dlv_cond.notify_all()

    def _dlv_answer(self, rid: str, stream: str | None, mid: str, name: str,
                    raw: bytes, versions: list[str] | None = None) -> tuple[int, dict | None]:
        """Judge one answer in the contract's order — the binding first — and record it."""
        with self._dlv_cond:
            known = self._dlv_pending.get(rid) or self._dlv_done.get(rid)
            bound = self._src_bound if self._src_armed else None
            if self._src_armed and (self._src_service is not None
                                    or (self._src_person and bound is None)):
                status, body = 409, _source_is_service()
            elif bound is not None and mid != bound:
                status, body = 403, _not_source_body(
                    bound, self._src_machines.get(bound, {}).get("name", ""))
            elif known is None:
                status, body = 404, _api_error("unknown_request", "no such request is waiting")
            elif known["stream"] != stream or known["machine_id"] != mid:
                status, body = 403, _api_error(
                    "not_stream_owner", "the answer did not come on the request's stream")
            elif rid in self._dlv_done:
                status, body = 409, _api_error("already_answered", "answered already")
            elif time.time() > known["deadline"]:
                del self._dlv_pending[rid]
                self._dlv_done[rid] = known
                status, body = 410, _api_error("deadline_passed", "the deadline passed")
            else:
                del self._dlv_pending[rid]
                self._dlv_done[rid] = known
                try:
                    parsed = json.loads(raw)
                    status, body = 204, None
                except ValueError:
                    parsed = None
                    status, body = 400, _api_error("answer_refused",
                                                   "the answer breaks the rule not_json",
                                                   rule="not_json")
            self._dlv_answers.append({
                "id": rid, "stream": stream, "machine_id": mid, "machine_name": name,
                "status": status, "code": (body or {}).get("error", {}).get("code"),
                "body": parsed if status == 204 else None,
                # The body as text (a record a cell may dump as JSON).
                "raw": raw.decode("utf-8", "replace") if status == 204 else None,
                "versions": list(versions or [])})
            self._dlv_cond.notify_all()
            return status, body

    def _activity_page(self, since: str, shed: str, limit: int) -> dict:
        with self._lock:
            self.activity_queries.append({"since": since, "shed": shed, "limit": limit})
            events = [dict(e) for e in self.activity_events]
            hidden = set(self.activity_hidden)
            budget = self.activity_scan_budget
        if since:
            ids = [e["id"] for e in events]
            events = events[ids.index(since) + 1:] if since in ids else []
        page: list[dict] = []
        scanned = 0
        for e in events:
            if budget is not None and scanned >= budget:
                # The scan budget ran out: the page ends here, a cursor at the last
                # event scanned, whatever it holds (possibly nothing).
                return {"events": page, "next": events[scanned - 1]["id"]}
            scanned += 1
            if e["id"] in hidden or (shed and e.get("shed", {}).get("name") != shed):
                continue
            page.append(e)
            if len(page) == limit:
                more = scanned < len(events)
                return {"events": page, "next": e["id"] if more else ""}
        return {"events": page, "next": ""}

    def _register_sse_thread(self) -> None:
        with self._dlv_cond:
            self._sse_threads.add(threading.current_thread())

    def _unregister_sse_thread(self) -> None:
        with self._dlv_cond:
            self._sse_threads.discard(threading.current_thread())

    def start(self) -> None:
        state = self
        assert not self._paused

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):  # silence default stderr logging
                pass

            def _send(self, code: int, body: dict):
                payload = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def _identity(self) -> tuple[str | None, str | None]:
                """The machine id and percent-DECODED name this request carried."""
                mid = self.headers.get(MACHINE_ID_HEADER)
                name = self.headers.get(MACHINE_NAME_HEADER)
                return mid, (unquote(name, errors="strict") if name is not None else None)

            def _send_raw(self, code: int, body: object, headers: dict | None = None):
                """A pinned refusal: a dict as compact JSON, a str as is (under 1024
                bytes, as the server's are)."""
                raw = (json.dumps(body, separators=(",", ":")) if isinstance(body, dict)
                       else str(body)).encode()
                assert len(raw) < 1024, len(raw)
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def _plain_404(self):
                """What a shed-server older than a route answers: chi's NotFound text,
                labelled JSON by the server's middleware — no API error body."""
                raw = _PLAIN_404.encode()
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _unauthorized(self) -> bool:
                """A secure-server 401 for an unauthenticated /api request (the
                mock's whole auth model: presented something, or did not)."""
                if not state.require_auth:
                    return False
                if not urlsplit(self.path).path.startswith("/api/"):
                    return False
                if self.headers.get("Authorization"):
                    return False
                self._send(401, {"error": "unauthorized"})
                return True

            def _body(self) -> dict:
                length = int(self.headers.get("Content-Length", 0))
                if not length:
                    return {}
                return json.loads(self.rfile.read(length) or b"{}")

            def do_GET(self):
                if self._unauthorized():
                    return
                path = urlsplit(self.path).path
                if path == _SOURCES_PATH:
                    read = state._src_get()
                    if read is None:
                        self._plain_404()
                    elif read[0] == "busy":
                        self._send_raw(503, {"error": {
                            "code": "SOURCE_BUSY",
                            "message": "the credential source is being changed or saved "
                                       "right now; retry in a moment"}},
                            {"Retry-After": read[1]})
                    else:
                        _kind, doc, delay = read
                        if delay:
                            time.sleep(delay)
                        self._send(200, doc)
                        if delay:
                            state._src_late_done()
                    return
                # -- provisioning by delivery (plan 039 A6) --
                if path == _DELIVERY_STREAM_PATH:
                    self._serve_delivery_stream()
                    return
                if path == _ACTIVITY_PATH:
                    q = parse_qs(urlsplit(self.path).query)
                    one = lambda k: (q.get(k) or [""])[0]  # noqa: E731
                    try:
                        limit = int(one("limit") or 100)
                    except ValueError:
                        limit = 100
                    self._send(200, state._activity_page(one("since"), one("shed"),
                                                         max(1, min(limit, 500))))
                    return
                mn, ml = _NETWORK_RE.match(path), _NETWORK_LOG_RE.match(path)
                if mn or ml:
                    self._serve_network(unquote((mn or ml).group(1)), "status" if mn else "log")
                    return
                m = _SHED_DOC_RE.match(path)
                if m:
                    doc = state.shed(unquote(m.group(1)))
                    if doc is not None:
                        doc.update(state.shed_doc_patch.get(doc["name"], {}))
                    refusal = state.shed_doc_refusal
                    if refusal is not None:
                        self._send(refusal[0], _api_error(refusal[1], refusal[2]))
                    elif doc is None:
                        self._send(404, _api_error("SHED_NOT_FOUND", "no such shed"))
                    else:
                        self._send(200, doc)
                    return
                if path == _CLOUD_USAGE_PATH:
                    self._send(*state._usage())
                    state._note_usage_answered()
                    return
                if self.path == "/api/sheds":
                    state._await_sheds_release()
                info, sheds = state.snapshot()
                if self.path == "/api/info":
                    self._send(200, info)
                elif self.path == "/api/sheds":
                    self._send(200, {"sheds": sheds})
                elif self.path == "/api/system/df":
                    self._send(200, _DF_FIXTURE)
                elif self.path == "/api/images":
                    self._send(200, _IMAGES_FIXTURE)
                else:
                    self._send(404, {"error": "not found"})

            def _serve_network(self, name: str, route: str):
                """A shed's network status or log (plan 043 B6); an older server (no
                `network_rules`) has neither route."""
                info, _ = state.snapshot()
                if NETWORK_FEATURE not in (info.get("features") or []):
                    self._plain_404()
                    return
                q = parse_qs(urlsplit(self.path).query)
                with state._lock:
                    state.network_reads.append({"route": route, "shed": name,
                                                "query": {k: v[0] for k, v in q.items()}})
                    busy = route == "log" and state.network_log_busy > 0
                    if busy:
                        state.network_log_busy -= 1
                    left, delay = state.network_log_delay
                    slow = route == "log" and left > 0
                    if slow:
                        state.network_log_delay = (left - 1, delay)
                if slow:
                    time.sleep(delay)
                if busy:
                    self._send_raw(429, _api_error(
                        "NETWORK_LOG_BUSY",
                        "too many reads of network logs at once; try again shortly"),
                        {"Retry-After": "1"})
                    return
                shed, refusal = state._network_shed(name, q)
                if refusal is not None:
                    self._send(*refusal)
                elif route == "status":
                    self._send(200, state.network_status(shed))
                else:
                    self._send(200, state.network_log_answer(shed, q))

            # -- provisioning by delivery (plan 039 A6) ------------------
            def _delivery_machine(self) -> tuple[str, str] | None:
                """The machine headers, valid (32 lowercase hex; a name of 1 to 63
                bytes decoded, no control character), or None."""
                mid = self.headers.get(MACHINE_ID_HEADER) or ""
                raw = self.headers.get(MACHINE_NAME_HEADER)
                try:
                    name = unquote(raw, errors="strict") if raw is not None else ""
                except UnicodeDecodeError:
                    return None
                if not _MACHINE_ID_RE.fullmatch(mid):
                    return None
                if not 1 <= len(name.encode()) <= 63 or any(ord(c) < 0x20 or ord(c) == 0x7f
                                                            for c in name):
                    return None
                return mid, name

            def _machine_required(self):
                self._send_raw(403, _api_error(
                    "SOURCE_MACHINE_ID_REQUIRED",
                    "this server needs to know which machine is asking"),
                    {"Cache-Control": "no-store"})

            def _serve_delivery_stream(self):
                machine = self._delivery_machine()
                if machine is None:
                    with state._dlv_cond:
                        state._dlv_attempts.append(self._identity())
                        state._dlv_attempt_times.append(time.monotonic())
                        state._dlv_cond.notify_all()
                    self._machine_required()
                    return
                opened = state._dlv_open(
                    *machine, versions=self.headers.get_all(DELIVERY_VERSIONS_HEADER) or [])
                if isinstance(opened, tuple):
                    status, body = opened
                    self._send_raw(status, body, {"Cache-Control": "no-store"})
                    return
                live = opened
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header(DELIVERY_STREAM_HEADER, live["id"])
                    if live["version"] == 3:
                        self.send_header(DELIVERY_VERSION_HEADER, "3")
                    self.end_headers()
                    self.wfile.flush()
                except OSError:
                    state._dlv_close(live)
                    return
                state._register_sse_thread()
                quiet_since = time.monotonic()
                try:
                    while not state._shutdown.is_set() and not live["end"].is_set():
                        if self._peer_gone():
                            break
                        try:
                            frame = live["queue"].get(timeout=_SSE_POLL)
                        except queue.Empty:
                            if time.monotonic() - quiet_since >= state.delivery_keepalive:
                                self.wfile.write(b": keepalive\n\n")
                                self.wfile.flush()
                                quiet_since = time.monotonic()
                            continue
                        if frame is None:
                            break
                        self.wfile.write(f"event: request\ndata: {frame}\n\n".encode())
                        self.wfile.flush()
                        quiet_since = time.monotonic()
                        state._dlv_mark_written(frame)
                except OSError:
                    pass
                finally:
                    state._dlv_close(live)
                    state._unregister_sse_thread()

            def _serve_delivery_answer(self, rid: str):
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                machine = self._delivery_machine()
                if machine is None:
                    self._machine_required()
                    return
                status, body = state._dlv_answer(
                    rid, self.headers.get(DELIVERY_STREAM_HEADER), machine[0], machine[1], raw,
                    versions=self.headers.get_all(DELIVERY_VERSIONS_HEADER) or [])
                if body is None:
                    self.send_response(204)
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self._send_raw(status, body, {"Cache-Control": "no-store"})

            def _serve_provision(self, name: str):
                doc = state.shed(name)
                with state._lock:
                    state.provisions.append(name)
                    progress = list(state.provision_progress)
                    warning = state.provision_warning
                    fail = state.provision_should_fail
                    record = state.provision_record
                if doc is None:
                    self._send(404, _api_error("SHED_NOT_FOUND", "no such shed"))
                    return
                if doc.get("status") != "running":
                    self._send(409, _api_error("SHED_NOT_RUNNING",
                                               f"shed {name} is not running"))
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()

                def frame(event: str, data: dict):
                    self.wfile.write(f"event: {event}\ndata: {json.dumps(data)}\n\n".encode())
                    self.wfile.flush()

                for msg in progress:
                    frame("progress", {"phase": "provision", "message": msg})
                with state._lock:
                    gate = state._provision_gate
                if gate is not None:
                    gate.wait(30)
                if warning:
                    frame("progress", {"phase": "provision", "message": warning, "warning": True})
                if fail:
                    frame("error", _api_error("BACKEND_ERROR", f"could not provision {name}"))
                    return
                with state._lock:
                    for s in (state.sheds or []):
                        if s["name"] == name:
                            s["delivery"] = record
                            doc = dict(s)
                frame("complete", doc)

            def _peer_gone(self) -> bool:
                """Whether the client closed its side (EOF readable), consuming nothing."""
                try:
                    readable, _, _ = select.select([self.connection], [], [], 0)
                    if not readable:
                        return False
                    return self.connection.recv(1, socket.MSG_PEEK) == b""
                except (OSError, ValueError):
                    return False

            def do_POST(self):
                if self._unauthorized():
                    return
                path = urlsplit(self.path).path
                m = _DELIVERY_ANSWER_RE.match(path)
                if m:
                    self._serve_delivery_answer(unquote(m.group(1)))
                    return
                m = _PROVISION_RE.match(path)
                if m:
                    self._serve_provision(unquote(m.group(1)))
                    return
                m = _EXTEND_RE.match(path)
                if m:
                    try:
                        body = self._body()
                    except ValueError:
                        body = None
                    # The mock's only notion of who asks: the credential presented.
                    caller = self.headers.get("Authorization") or ""
                    state._arrive_extend()
                    self._send(*state._extend(unquote(m.group(1)), body, caller))
                    return
                if path == _SOURCES_USE_PATH:
                    try:
                        body = self._body()
                    except ValueError:
                        body = {}
                    answer = state._src_use(body if isinstance(body, dict) else {})
                    if answer is None:
                        self._plain_404()
                    else:
                        self._send(*answer)
                    return
                if path == _SOURCES_UNBIND_PATH:
                    try:
                        body = self._body()
                    except ValueError:
                        body = None
                    answer = state._src_unbind(body)
                    if answer is None:
                        self._plain_404()
                    else:
                        self._send(*answer)
                    return
                parts = self.path.strip("/").split("/")  # api/sheds[/name/action]
                if self.path == "/api/sheds":
                    self._create()
                elif len(parts) == 4 and parts[:2] == ["api", "sheds"]:
                    name, action = parts[2], parts[3]
                    status = {"start": "running", "stop": "stopped", "reset": "running"}.get(action)
                    if status and state._set_status(name, status):
                        self._send(200, {"ok": True})
                    else:
                        self._send(404, {"error": "no such shed/action"})
                else:
                    self._send(404, {"error": "not found"})

            def do_DELETE(self):
                if self._unauthorized():
                    return
                parts = self.path.strip("/").split("/")
                if len(parts) == 3 and parts[:2] == ["api", "sheds"]:
                    refused = state._delete_refusal()
                    if refused is not None:
                        self._send(refused, _api_error("COMPUTE_UNAVAILABLE", "SERVER TEXT"))
                        return
                    self._send(200 if state._delete(parts[2]) else 404, {"ok": True})
                else:
                    self._send(404, {"error": "not found"})

            def _create(self):
                body = self._body()
                with state._lock:
                    state.last_create_body = dict(body)
                name = body.get("name", "new-shed")
                # Stream SSE progress, then a complete (or error) event.
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()

                def frame(event: str, data: dict):
                    self.wfile.write(f"event: {event}\ndata: {json.dumps(data)}\n\n".encode())
                    self.wfile.flush()

                for msg in state.create_progress:
                    frame("progress", {"message": msg})
                    time.sleep(0.02)
                if state.create_error_data is not None:
                    self.wfile.write(f"event: error\ndata: {state.create_error_data}\n\n".encode())
                    self.wfile.flush()
                    return
                if state.create_should_fail:
                    frame("error", {"code": "create_failed", "message": f"could not create {name}"})
                    return
                shed = {
                    "name": name, "status": "running",
                    "backend": body.get("backend") or "vz",
                    "cpus": body.get("cpus") or 2,
                    "memory_mb": body.get("memory_mb") or 4096,
                    "started_at": "2026-05-31T18:33:02.364547927Z",
                }
                if body.get("repo"):
                    shed["repo"] = body["repo"]
                if body.get("image"):
                    shed["image"] = body["image"]
                state._add(shed)
                frame("complete", shed)

        self._handler = Handler
        self._serve(0)

    def _serve(self, port: int) -> None:
        self._httpd = ThreadingHTTPServer(("127.0.0.1", port), self._handler)
        self._port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def pause(self) -> None:
        """Take the server down — its port refuses connections and every live stream
        ends — keeping what a real server keeps on disk (sheds, the binding) and losing
        what it keeps in memory (the pending requests): what a shed-server restart looks
        like to the app. `resume()` brings it back on the same port."""
        assert self._httpd is not None and not self._paused
        self._paused = True
        self._httpd.shutdown()  # no new connection is served
        self._httpd.server_close()  # the port refuses
        self._shutdown.set()  # every held stream ends
        with self._dlv_cond:
            threads = list(self._sse_threads)
        for t in threads:
            t.join(timeout=2)
        if self._thread is not None:
            self._thread.join(timeout=2)
        self._httpd = None
        self._thread = None
        self._shutdown.clear()

    def resume(self) -> None:
        """Serve again, on the port `pause()` closed."""
        assert self._paused
        self._paused = False
        self._serve(self._port)

    def stop(self) -> None:
        # Unblock + join any live SSE handler threads first (a held stream), so no
        # socket lingers past shutdown (ResourceWarning-safe).
        self._shutdown.set()
        self.release_sheds_list()
        with self._dlv_cond:
            threads = list(self._sse_threads)
        for t in threads:
            t.join(timeout=2)
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
