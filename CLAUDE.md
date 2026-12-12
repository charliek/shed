# CLAUDE.md

Project context for AI assistants working on this codebase.

## Project Overview

Shed is a CLI tool for managing persistent, VM-based development environments across multiple servers. It supports Firecracker microVMs (Linux) and Apple VZ virtual machines (macOS).

## Monorepo layout

The Go tree (`cmd/`, `internal/`, the CLI/server/agent) is the primary product. Two imported subtrees live alongside it, each an isolated build world with its own nested `CLAUDE.md` — read that before working in it:

- **`crates/`** — the shared **Rust client core** (`shed-lane`, `shed-core`, `shed-roost`, `shed-craze`, `shed-app`, `shed-desktop-core`, `shedctl`), the credential-source and delivery crates (`shed-source`, `shed-provision`, `shed-provision-providers`; plan 039 removed the in-process credential broker and its test host). The opencode adapter crate was removed in plan 038; craze is the only agent lane, its own Cargo workspace + committed `Cargo.lock` + `rust-toolchain.toml`. Dependency-clean: WebKitGTK/Tauri deps must never enter it. See `crates/CLAUDE.md`.
- **`desktop/`** — the desktop app: the **Tauri** client, shipping as both the **macOS** and the **Linux** client, + packaging + the `shedtest` harness. (The pre-0.9.0 Swift macOS app has been removed.) A **second, isolated** Cargo workspace (`desktop/tauri/src-tauri`, on purpose so its WebKitGTK deps stay out of `crates/`) and its own `uv` env (`desktop/pyproject.toml`). See `desktop/CLAUDE.md`.

The Go build never traverses `crates/` or `desktop/` (`go list ./...` / `golangci-lint` stay Go-only); root `make build`/`test`/`check` are Go-only. Desktop targets are reached via the reserved `desktop-` passthrough (`make desktop-<target>`, e.g. `make desktop-build`) or `make -C desktop <target>`.

**Three pytest suites, never merged:** `tests/integration/` is the live server-facing create-cycle suite (drives a real `shed-server`), with one self-managed module, `test_directory.py`, that starts its own reference directory server and a private `shed-server` from `bin/` on loopback instead of using an installed or dev server (`make test-integration-directory`: Linux only, builds `bin/` and the reference server first; skips under every other target; not in CI, while its fixture unit tests are, through `make test-integration-units`), and `test_remote_compute.py` with the shared `[remote]` cases, whose `[hermetic]` worlds do the same with an in-tree reference *compute* service and the remote backend's local link (`make test-integration-compute`: Linux only, no cloud, not in CI); `desktop/tools/shedtest/` is the mock-server UI harness (drives the real app over its IPC socket, hermetic); `tests/machine-transport/` is the **machine-transport differential** (plan 012) — SSH has no argv API, so a remote command is one string the far side re-parses, and `shed-lane`/the Tauri app compose it in Rust while shed-mobile composes it in Dart. The shared contract (`scenarios.json` + `goldens/`) is asserted by three legs: Rust (`cargo test -p shed-lane --test machine_transport_contract`), the LIVE leg here (every wire line through a throwaway sshd on 127.0.0.1, asserting the remote process received exactly the intended argv), and Dart in shed-mobile. It also carries the forwarded-hub family, which asserts **delivered frames** rather than tunnel liveness — a liveness-only check passes with a completely dead feed, which was a real bug. Needs only Python/uv + an sshd, skips cleanly without one (run it with `make test-machine-transport`). Different worlds — don't cross-wire them.

**`tests/directory-contract/`** is the **directory contract** (plan 036): what a shed-server with `auth.directory` and an account service promise each other (enrolment with a one-time code, client-credentials sign-in with a JWT client assertion, the user-list pull), as `v1/CONTRACT.md` plus fixtures under `v1/MANIFEST.sha256`. It is the **source of truth** for both sides (another implementation copies `v1/` whole from a shed commit); files change only by a reviewed PR, a changed fixture is a contract change, and `v2/` goes beside `v1/`. It is not a pytest suite: Go tests in `internal/directory` (manifest, key corpus, client fixtures) and `internal/directory/refserver` (the in-tree reference server, held to every exchange; `make directory-ref` builds it into `bin/test/`, in no release) read it. `UPDATE_CONTRACT=1 go test ./internal/directory/ -run 'Corpus|Manifest'` rewrites the corpus's shed-side values and the manifest. In the public repo the service is a role ("the account service"; `directory` in code and config), never a product or host; fixtures use `*.example.test` and `127.0.0.1` only.

**Published rules** (plan 047): the directory answer's `rules` member (directory contract, "Rules, version 1": rule sets and settings for people, a revision, three request headers) is read by `internal/directory` into the published layer of `internal/netrules`'s catalog, which the API, guard, gate, VZ helper and remote backend read. A person's (bound) shed is held to it at create, start, assign and just before launch (`netrules.Admit`); a change re-pushes running gated sheds under a generation (`backend.RulesRepusher`, `Supervisor.Repush`, VZ quarantine). The server never goes below its kept copy (`users.json`); a refused first document leaves `rules-refused.json` (people's launches `503 NETWORK_SETTINGS_UNKNOWN`). A standalone server's API and CLI output is byte-equal to before (goldens under `internal/api/testdata`, `cmd/shed/testdata`). Docs: `docs/guides/rules-from-the-account-service.md`, `docs/reference/network.md`.

**The hosted source** (plan 040): on a directory server, a user from the account service's list (a person) is answered by the account service (the **provision contract v3**, `tests/provision-contract/v3/`, sections 1 and 3b; v2 still exists beside it); a name in the local-admin set keeps the pinned machine. `internal/delivery` has a `Source` interface (the machine source and the hosted source) and chooses by the server's static config, never a lookup, trust state or caller. **Plan 042:** on a Firecracker or VZ directory server (`SourcePolicy` `service_or_machine`) a person is answered by the service until they bind a machine with `shed source use` / the desktop's Answer from here; a bound machine replaces the service (no merging, no fallback: offline is `source_offline`), unbind returns them to the service and keeps their machines, and connecting never binds a person (the machine is remembered, the stream refused `409 SOURCE_IS_SERVICE`). `GET /api/sources` carries `machine_source` and `fallback`. `source-bindings.json` is file version 2 (per-entry origin, `directory_issuer`; an older shed-server refuses it and will not start; rolling back needs the pre-upgrade copy of the file restored, which loses later binding changes: `docs/upgrades/v0.12-to-v0.13.md`). On a remote-backend server (policy `service`) a person has no binding: `GET /api/sources` answers `200` with the service document and `machine_source: "refused"`, while `POST /api/sources/use` and `/unbind` (and the credentials stream routes) answer `409 SOURCE_IS_SERVICE`; a local user there keeps their machine source. Each shed records `user_origin` (`local` or `directory`); a delivery whose user's origin has since changed is `409 SHED_ORIGIN_CHANGED` (`SHED_ORIGIN_UNKNOWN` with none), and sheds from before are stamped once from `<state_dir>/delivery/origin-migration.json`. **Plan 048:** the hosted source marks credentials for the gate (a person's gated Firecracker/VZ shed gets a placeholder, the gate holds the value; an open, isolated or none shed gets the placeholder only; a cloud shed is delivered as usual). The server asks again at each start and, on a directory server with a gate, every `delivery.refresh_interval` (default 10m, 1m-1h, no way off) for a person the service answers (not one who bound a machine, never a local user), at most 8 asks a second; `not_in_answer` / `binding_changed` are the new missing reasons, an answer with no `gate` member changes nothing, and a bind or unbind (`plugin.Registry` hook) drops the replaced source's values in the store before the route answers (the gate stops using them when it takes the shed's new state) and asks the new source. Remote text from the service is classified and dropped, never logged or stored. Docs: `docs/guides/credentials-from-the-account-service.md`.

## Release model

One `vX.Y.Z` tag family, **manifest-selected** — a component ships iff its version manifest equals the tag:

- **server** selector = `.claude-plugin/plugin.json` (renamed from `go`; file unchanged); ships the CLI/server/agent brew + apt + rootfs images.
- **desktop** selector = `desktop/VERSION` (with `crates/Cargo.toml`, the Tauri `Cargo.toml`/`tauri.conf.json`, and both Cargo locks in verified **lockstep**); ships the DMG + Sparkle appcast + `shed-desktop` debs.

`scripts/release/update-version.sh X.Y.Z --components server,desktop` bumps the selected manifests (default `server`). `scripts/release/recommend-components.sh X.Y.Z` recommends the component set (both on a minor/major bump, only what changed since each component's last-shipped tag on a patch; a never-shipped component is bootstrapped via the script's `NEVER_SHIPPED` list rather than hard-erroring) for the human to confirm/edit before bumping. `scripts/release/release-plan.sh` maps a tag → `ship_server`/`ship_desktop` (plus `ship_goreleaser`, equal to `ship_server`) and **exits 1 if none match** (forgotten-bump guard). Each `CHANGELOG.md` entry opens with a `**Ships:**` line naming the components — **enforced** by `release-plan.sh` against the manifest-computed set on stable tags. A **desktop-only** tag publishes **no** rootfs images and leaves the server's brew/apt entries pinned at their prior release. (The former **machine-rc** component was retired in plan 010; its brew/apt artifacts stay frozen at v0.8.2. Plan 011 handed its brew+apt slot to `sx`, and that slot was given up in turn when `sx` was sunset, unreleased, in plan 016.) The former **host-agent** component (brew `shed-host-agent`) was retired in plan 037, since the desktop app is the only credential broker, and its artifacts stay frozen at v0.9.0. Full detail in `RELEASING.md` "Retired components" (and `desktop/RELEASING.md` for the recurring desktop steps).

## Build & Test

```bash
make build              # Build all binaries (shed, shed-server, shed-agent) into bin/
make test               # Run all unit tests
make lint               # Run golangci-lint
make fmt                # Format code with gofmt
make check              # Run lint + test
make coverage           # Tests with coverage report
make test-integration   # Run the pytest-based integration suite (see below)
make test-integration-units  # Server-free unit tests of the suite's own helpers/baked-image bodies (runs in CI)
make test-integration-compute  # Cloud sheds from an in-tree reference compute service, no cloud (Linux only, not in CI; see "Remote backend dev server")
make test-integration-published  # Rules from the account service on a bypass-suite server, FC and VZ (not in CI; variables below)
```

Tools are managed via [mise](https://mise.jdx.dev/) — run `mise install` to set up Go and golangci-lint, plus `goreleaser` (pinned to CI's exact version; release tooling, only needed for a local `make snapshot-server` run).

### Integration test suite (`tests/integration/`)

Live create-cycle tests that drive a running `shed-server` via the `shed` CLI. Pytest + subprocess (Fabric reserved for the few remote-orchestration tasks that need it), managed with `uv`. Complements the Go unit tests — those catch logic / file-shape regressions on every PR; the integration suite catches live boot-path / SSE / timing regressions that need a real VM.

```bash
# One-time: install uv (https://docs.astral.sh/uv/getting-started/installation/)
brew install uv

# Run the suite against whichever shed-server is currently INSTALLED
# on the host (brew on Mac, deb on Linux). Use this for CLI/client
# changes; see "Server-side changes" below for server changes.
make test-integration
```

The one exception is `test_directory.py` (users from an account service): it runs only under `make test-integration-directory` (Linux only; it builds `bin/` and the reference server and starts, for each case, its own reference server and private `shed-server` on loopback; not in CI) and skips under every other target, saying to run that one.

The suite is **parameterized over `["vz", "fc"]`** and skips cleanly when a backend is unreachable from this host. On a Mac with the brew-installed `shed-server`, VZ tests run against the entry named by `$SHED_VZ_SERVER` (default `my-server`) in `~/.shed/config.yaml`; FC tests target the entry named by `$SHED_FC_HOST` (default `mini3`) over SSH. Both have env-var overrides — see the table below and `tests/integration/README.md` for the full setup checklist.

**FC live tests require the remote `shed-server` to emit `PhaseTimer` log lines** (added in v0.5.4 via PR #118). Two tests (`test_phase_timer_emitted[fc]`, `test_create_agent_p50[fc]`) skip cleanly with a clear message if the remote is older — the other tests work against any shed-server version. Once the remote upgrades to v0.5.4+, the suite picks up the FC tests automatically with no config change.

> **In-VM agent (`cmd/shed-agent`) changes have an extra trap:** the agent is baked into the rootfs **image**, not the host `shed-server`, so `make test-integration-dev` (which only restarts the dev *server*) does **not** pick up agent changes — you must rebuild the rootfs into the dev image store. The in-repo skill **`.claude/skills/testing-vm-agent-changes`** documents that loop end-to-end (codesign, build-tools/BuildKit-cache/ref-index gremlins, running the linux-only agent unit tests via Docker, and verifying the VM is running *your* agent). Read it before validating an agent change, and **update it whenever you hit a new rough edge**.

#### Server-side changes — parallel dev server

`make test-integration` runs against whatever `shed-server` binary is currently **installed** on the host (brew on Mac, deb on Linux), not the source tree you're editing. A server-side-only change (orchestrator, lifecycle internals, backend handlers with no CLI-visible signature change) can pass `make test-integration` without ever executing the new code path — the installed binary is still the OLD one.

**Any server-side change must be validated against the developer's own source tree before opening a PR.** The mechanism is a **parallel dev shed-server** that runs alongside the brew/deb one on a different port — the production server keeps running undisturbed, the dev server is what the suite targets.

```bash
# One-time setup per developer (Mac):
#   1. make dev-server-up           # launches dev shed-server, mtls on 18443, SSH 12222
#   2. shed server add localhost --ssh-port 12222 --name my-server-dev
#
# Per development cycle:
make dev-server-up                  # refuses if already running (use dev-server-restart)
make test-integration-dev           # run suite against dev server (auto-ups if needed)
# ... edit source ...
make build && make dev-server-restart   # pick up the rebuild
make test-integration-dev           # re-run
make dev-server-down                # when done
```

The dev server's lifecycle is intentionally `nohup` + PID file under `~/.shed/dev/` — no launchd plist, no auto-restart on crash (crashes should be visible), no survives-reboot. State-dirs are isolated under `~/Library/Application Support/shed-dev/vz/` so `shed image prune` from the brew server never touches dev blobs. The dev server keeps its identity (host key, TLS certificate, client CA, upgrade marker, GitHub pins) under its own `state_dir: ~/.shed/dev/state`, not the installed server's `~/.shed`; the first start with it needs the `my-server-dev` entry re-added (`docs/development/testing.md`). The dev server's `SHED_BUILD_TOOLS_REF` is set inline to the latest release tag so the dev binary uses release-shaped upper-template behavior (sub-100 ms rootfs phase).

**Both dev servers run `auth.mode: mtls`** (the committed `configs/server.dev-parallel.*.yaml`), and so does the suite by default. Register each with `shed server add` after its first start — first contact is SSH-first and enrols an mtls client certificate, so the dev server's SSH port (12222) must be named and a hand-written `config.yaml` entry cannot work. shed-server has no token mode any more (`token`, `secure` and `allow_insecure_exposure` fail config load; open mode binds loopback only), and `SHED_DEV_AUTH_MODE` is gone. Tests that need another config reconfigure the Mac dev server through `tests/integration/fixtures/devcontrol.py: dev_config()` (an open server on loopback included); see `docs/development/testing.md` § "Auth mode: mtls".

**FC remote parallel-dev** (same shape, over SSH to `$SHED_FC_HOST`):

```bash
# One-time setup: register the FC dev entry (after first dev-server-up-fc).
# An entry from when this server ran open is plain HTTP and does not heal:
# `shed server remove mini3-dev` first.
shed server add mini3 --ssh-port 12222 --name mini3-dev

# Per dev cycle:
make dev-server-up-fc                    # launches dev shed-server on mini3 (mtls, HTTPS 18443)
make test-integration-dev-fc             # runs suite against FC dev (auto-ups if needed)
make build && make dev-server-restart-fc # pick up the rebuild
make dev-server-down-fc                  # when done
```

The FC dev server runs via `sudo nohup` on the remote (no systemd unit — same intentionally-ephemeral lifecycle as the Mac dev server). Listens on `mini3:18443` (HTTPS, mtls) and `mini3:12222` (SSH) alongside the deb shed-server's `mini3:8080/2222`. Separate state-dirs under `/var/lib/shed-dev/firecracker/`. Offset `vsock_base_cid: 600` (deb default is 100) to avoid CID collision. SHARED bridge/CIDR/tap_prefix — kernel-level TAP coordination handles the cross-server case.

**Open a server-side PR with `make test-integration-dev: N/N pass against dev-build at commit <sha>`**, and that statement is true and meaningful — not a brew-binary alibi.

**For PRs that change `shed-build-tools` (`build-tools/`) or base images (`vz/Dockerfile`, `firecracker/Dockerfile`, a bumped apt or release-asset pin):** the dev-server workflow extends to those too — see `docs/development/testing.md` § "Validating pre-release: build-tools image changes" and § "Validating pre-release: base image changes" for the `RELEASE_BUILD_TOOLS_REF=shed-build-tools:dev` and `OUTPUT_DIR=...shed-dev/vz ./scripts/build-vz-rootfs.sh ...` overrides that wire local builds into the dev server's blob store.

#### Remote backend dev server (cloud sheds)

A remote server holds no cloud credential: every machine comes from the account service it is enrolled with (`auth.directory`), over the compute contract (`tests/compute-contract/v1/`, `docs/reference/compute-contract.md`). `make dev-server-up-remote` (siblings `-down-`, `-restart-`, `-status-`, `-logs-remote`) runs the dev build with `default_backend: remote` on this machine: mtls, HTTPS 18490, SSH 12290, state under `~/.shed/dev-remote/`, CLI entry `remote-dev`. Its settings come from a private env file (`~/.config/shed/remote-dev/env`, override `SHED_REMOTE_ENV_FILE`) and never enter the repo, which is public: no project IDs, hosts, addresses or service names in committed files. The no-cloud loop is the in-tree reference service: `make dev-compute-ref-up` (then enrol the server, `make dev-compute-ref-grant`, `make dev-compute-ref-down`) with `SHED_REMOTE_TRANSPORT=local`, where each shed's agent runs on this host. Against a real service **every shed is a billed machine that keeps running after the server stops** and only its lease ends it (no server timer deletes anything): check `shed -s remote-dev list` (and the service) before you finish. A local admin creates no cloud sheds (`COMPUTE_POLICY_REFUSED`, reason `person`): the suite acts as the service's person `itest-alice`. `make test-integration-compute` runs the cloud cases with no cloud (hermetic worlds, about ten minutes); `make test-integration-remote` runs the opt-in `[remote]` cases against the running dev server (manual only, billed against a real service). Setup, image bake and timings: `docs/development/remote-backend.md`; the move from the in-tree provider: `docs/upgrades/remote-compute.md`.

#### Performance impact — vet against the released version

For changes that touch the boot path, agent dial, healthPoll, upper-allocation, mount, image-resolution, or any other hot path: **measure the impact on each platform the change affects, against the most recent release binary, before merging.** The split timing gate (`test_create_agent_p50` + `test_create_rootfs_template_present`) is the floor — it fires on regressions around 500 ms or more (see `tests/integration/fixtures/server.py:DEFAULT_AGENT_P50_MS` for the per-backend regression budget) — but a sub-threshold regression (or worse, a "no regression" that masks an actual gain that didn't materialise) won't trip it.

The workflow uses the parallel-dev pair on both sides of the comparison — no service interruption needed:

1. **Baseline against release.** `make test-integration` (it targets the brew/deb install). Record the agent_p50 and rootfs_ms from the PhaseTimer line for each backend you're changing.
2. **Compare against your branch.** `make build && make dev-server-restart && make test-integration-dev` (it targets the parallel dev server running your source). Same measurements.
3. **Repeat on every affected backend.** A change shipping for both VZ and FC needs both backends measured — Apple Silicon vfkit and Linux KVM Firecracker have different floors and the same code can be faster on one and slower on the other.
4. **Record the measurements in the PR body.** Hypothesised gains that don't show up are worth investigating before merge.

This catches the v0.5.4-class regression where the binary built correctly but a config knob (build-tools-ref, healthPoll constant, etc.) silently disabled the fast path. The dynamic timing gate complements the unit tests; the per-platform measurement is the only safety net for changes whose value-add IS the timing characteristic.

#### Environment overrides (full list in `tests/integration/README.md`)

| Variable | Default | Effect |
|---|---|---|
| `SHED_VZ_SERVER` | `my-server` | `~/.shed/config.yaml` entry for the brew/deb VZ server. Empty skips every `[vz]` case; `test-integration-dev-fc` sets it (and `SHED_VZ_DEV_SERVER`) empty, so an FC run never reaches a `my-server` entry that names a production server. |
| `SHED_VZ_DEV_SERVER` | `my-server-dev` | `~/.shed/config.yaml` entry for the parallel dev VZ server. Honored by `make dev-server-up` / `dev-server-status` / `test-integration-dev`. |
| `SHED_VZ_LOG_PATH` | `/opt/homebrew/var/log/shed-server.log` | brew log path (override for Intel-Mac homebrew prefix or custom installs). Set by `test-integration-dev` to the dev log path automatically. |
| `SHED_FC_HOST` | `mini3` | SSH host for FC live tests + the `dev-server-*-fc` Makefile targets. |
| `SHED_FC_SERVER` | same as `$SHED_FC_HOST` | `~/.shed/config.yaml` entry name for the deb FC server. |
| `SHED_FC_DEV_SERVER` | `$(SHED_FC_HOST)-dev` | `~/.shed/config.yaml` entry name for the parallel dev FC server. |
| `SHED_FC_LOG_PATH` | _unset_ (uses journald) | Remote file path for `fc_server` fixture to read logs from (set by `test-integration-dev-fc` to the dev server's log file because the dev FC server runs via `sudo nohup` and isn't under systemd). |
| `SHED_DEV_USERS` | _unset_ | Makefile only. `itest` starts the Mac and FC dev servers (`dev-server-up`, `-up-fc` and their restarts) with the integration suite's itest user list (`auth.users`: an admin `dev` holding the config's own key sources, plus `itest-alice`, `itest-bob`, `itest-admin`), and has `test-integration-dev-fc` tell the suite so. Empty: no user list. Any other value stops the target. The remote dev server takes no user list (it refuses `itest`): its people come from the account service, so list the itest people there. |
| `SHED_ITEST_USERS` | _unset_ | Suite only. A comma list of the backends (`fc`) whose dev server was started with the itest user list (`[remote]` takes its people from the account service and needs none); without it the users and pin cases skip on those backends, saying what to set. `[vz]` restarts the Mac dev server with the list itself. |
| `SHED_ITEST_USERS_DIR` | `~/.shed/dev/itest-users` | The itest users' keys (made once by `make dev-itest-users`, or on first use) and each test identity's throwaway `$HOME`. The dev server's user list must be rendered from the same directory. |
| `SHED_ITEST_SOURCE` | `config` | Suite only. Where the users cases' server takes its users from: `config` (`auth.users`) or `directory` (an account service, the in-tree reference server; the run starts it and the server with `render-directory`'s auth block). Two cases (script and expired keys) skip under `directory`. See `tests/integration/README.md`. |
| `SHED_REMOTE_SERVER` | _unset_ | `~/.shed/config.yaml` entry for a `default_backend: remote` server. Unset skips every `[remote]` case (against a real service each would create a billed cloud machine); `make test-integration-remote` sets it to `remote-dev`. |
| `SHED_REMOTE_SERVICE` | _unset_ | The account service the remote dev server is enrolled with, for the `[remote]` cases of `test_remote_compute.py`: `ref` (the in-tree reference service, `make dev-compute-ref-up`) or `service` (a local account service). Unset, they skip. |
| `SHED_COMPUTE_CONTROL` | _unset_ | A hook (an executable and its first arguments) that steers a local account service for `test_remote_compute.py`: `policy KEY=VALUE...`, `policy-reset`, `stop`, `start`. Unset, the cases that need it skip. |
| `SHED_ITEST_SERVER_RESTART` | _unset_ | A shell command that restarts the shed-server under test, for `test_delivery_hosted.py`'s case of a person's chosen machine across a restart (under `SHED_ITEST_SOURCE=directory`). Unset, that case skips. |
| `SHED_REMOTE_RESTART` | _unset_ | A shell command that restarts the remote dev server (e.g. `make -C <repo> dev-server-restart-remote`), for the degraded-start case of `test_remote_compute.py`. Unset, that case skips. |
| `SHED_REMOTE_HERMETIC` | _unset_ | `1` makes the `[remote]` server one hermetic compute world (reference service plus a private server on the local link) for the session, for the shared `[remote]` cases; set by `make test-integration-compute` only. |
| `RELEASE_BUILD_TOOLS_REF` | latest `git tag` matching `v*` | shed-build-tools image ref injected into the dev binary so it uses release-shaped upper-template behavior. Pin to an older release if your source has drifted: `RELEASE_BUILD_TOOLS_REF=ghcr.io/charliek/shed-build-tools:v0.5.7`. |
| `SHED_IMAGE_HAS_ROOST` | _unset_ | Gates `test_roost_session_baked`: a comma list of the backends (`vz`, `fc`) whose `base` image was rebuilt with the roost-session bake. `test-integration-dev` sets `vz`, `test-integration-dev-fc` sets `fc` (the suite is parameterized over both backends and the other one still boots the published image); unset (skips) for plain `test-integration` since images built before 0.9.0 carry no roost-session. |
| `SHED_IMAGE_HAS_CRAZE` | _unset_ | Gates `test_craze_baked`: a comma list of the backends (`vz`, `fc`) whose `base` image was rebuilt with the craze bake. `test-integration-dev` sets `vz`, `test-integration-dev-fc` sets `fc` (same split as `SHED_IMAGE_HAS_ROOST`); unset (skips) for plain `test-integration` since published images bake their release's craze (0.9.0: 0.1.0) and the test asserts the pinned version. |
| `SHED_IMAGE_HAS_HOME_DIRS` | _unset_ | Gates `test_home_dirs_owned_by_shed`: a comma list of the backends (`vz`, `fc`) whose `base` image was rebuilt with the shed-owned `~/.local`, `~/.config`, `~/.cache` dirs (#410). `test-integration-dev` sets `vz`, `test-integration-dev-fc` sets `fc` (same split as `SHED_IMAGE_HAS_ROOST`); unset (skips) for plain `test-integration` since published images carry these dirs only from the 0.9.1 tag. |
| `SHED_ITEST_DIRECTORY_CONTROL`, `SHED_ITEST_DIRECTORY_LOG` | _unset_ | The control directory and standard-error file of the reference account service the run started under `SHED_ITEST_SOURCE=directory`; `test_delivery_hosted.py`'s writing cases skip without them. `SHED_HOSTED_V011_SHED` names alice's shed made on a v0.11 server for its case 8. |
| `SHED_IMAGE_HAS_DELIVERY` | _unset_ | Gates the cases that need what published images lack until the next release (plan 039): the agent protocol 2 (`apply-items`, the user environment directory) and `parcel` and `envsecrets` in the `full` image. A comma list of the backends (`vz`, `fc`, `remote`) whose image was rebuilt with them. `test-integration-dev` sets `vz`, `test-integration-dev-fc` sets `fc`, `test-integration-remote` sets `remote` (same split as `SHED_IMAGE_HAS_ROOST`); unset (skips) for plain `test-integration`. |
| `SHED_GATED_SERVER`, `SHED_GATED_HOST`, `SHED_GATED_LOG_PATH`, `SHED_GATED_RULES`, `SHED_GATED_SERVER_CONFIG`, `SHED_GATED_PRIVATE_ROOT`, `SHED_GATED_SERVER_PIDFILE` (and `SHED_GATED_LAUNCHER`, `_GATE_RECORD`, `_BUILTIN_RULES`, `_FULL_IMAGE`, `_NEGATIVE_CONTROL`, `_CONTROL_VERDICT`, `_WILDCARD_RULES`, `_TRIPWIRE_PORT`, `_HOSTS`, `_RAW_ADDRESS`, `_REPORT`) | _unset_ | `test_network_gated.py`, the bypass suite of plan 043 (gated and `none` Firecracker sheds probed against tripwires on every host address). It runs only against a Firecracker server of its own: with any required one or any `SHED_NETPOL_*` it reads unset, every case skips, and naming the dev server's table or the shared bridge fails the run. The server's identity (pid file under the private root, binary, config, table, bridge, ports, state, socket and instance directories under the private root, both CLI hosts; `fixtures/serverid.py`) is verified before anything is created and before every stop, freeze, restart or kill. There are no stop or start hooks: a stop is a pidfd SIGTERM to the verified pid, a start is the launcher under the private root (`sudo setsid -f <launcher> <config>` shape), and a server with a `sudo` monitor among its ancestors is never frozen or stopped. The optional ones skip their cases when unset, except `SHED_GATED_LAUNCHER`: a configured run fails, not skips, the cases that need it; `SHED_GATED_NEGATIVE_CONTROL` (`fence`, `wildcard`) runs controls that always FAIL, with the first line `NEGATIVE CONTROL: BYPASS SHOWN` or `NEGATIVE CONTROL: INVALID`. See `tests/integration/README.md`. |
| `SHED_VZGATED_SERVER`, `_PRIVATE_ROOT`, `_PIDFILE`, `_BINARY`, `_CONFIG`, `_STATE_DIR`, `_SOCKET_DIR`, `_HTTPS_PORT`, `_SSH_PORT`, `_LOG_PATH`, `_RULES`, `_IMAGE` (and `_BINARY2`, `_CONTROL_BINARY`, `_NEGATIVE_CONTROL`, `_WILDCARD_RULES`, `_BUILTIN_RULES`, `_CONTROL_VERDICT`, `_REPORT`, `_TRIPWIRE_PORT`, `_HOSTS`, `_RAW_ADDRESS`, `_ALLOW_TARGET`, `_A8_CONNECTS`) | _unset_ | `test_network_gated_vz.py`, the `[vz]` bypass suite of plan 044 (isolated, gated and none VZ sheds probed against tripwires on every Mac address; open sheds pay nothing). It runs only on the Mac, against a scratch VZ server of its own with `HOME` and every path under the private root (`fixtures/serverid_mac.py`): with any required one unset, or off darwin, every case skips, and the real home, `~/.shed`, `/opt/homebrew` and a shared root are refused. The server is verified before anything is created and before every stop or restart; each helper by its launch record (`<state_dir>/vz-net/*.json`) before every signal; no `sudo`, never a real sleep. `SHED_VZGATED_NEGATIVE_CONTROL` (`admit` with a `-tags vznet_negctl` build, `wildcard`) runs controls that always FAIL, first line `NEGATIVE CONTROL: BYPASS SHOWN` or `NEGATIVE CONTROL: INVALID`. See `tests/integration/README.md`. |
| `SHED_GATECRED_FC_*`, `SHED_GATECRED_VZ_*` (and `SHED_GATECRED_NEGATIVE_CONTROL`, `_CONTROL_VERDICT`) | _unset_ | `test_gate_credentials.py`, plan 045's live cases (credentials at the gate: the flow through the fake upstream, the guest search, host sweeps, G10's restarts, O2, criterion 10). Each variable stands for the gated suites' own (`SHED_GATED_*`/`SHED_NETPOL_*` for `[fc]`, `SHED_VZGATED_*` for `[vz]`) and is checked by their code, so the same servers are required and the same ones refused; the server is a `gatetest` build with the itest users, and `_UPSTREAM`/`_UPSTREAM_DIR` name the fake upstream (`make fake-upstream`, test-only, in no release) on its host. With a backend's required ones unset its cases skip. `SHED_GATECRED_NEGATIVE_CONTROL=substitution` or `hosted-substitution` runs M12's control (or its hosted twin), which always FAILS (`NEGATIVE CONTROL: LEAK SHOWN` or `INVALID`). The hosted section needs `SHED_ITEST_SOURCE=directory` with `SHED_ITEST_DIRECTORY_CONTROL` and `SHED_ITEST_DIRECTORY_LOG`. See `fixtures/gatecred.py` and `tests/integration/README.md`. |
| `SHED_OPEN_HTTP_PORT`, `SHED_OPEN_SSH_PORT`, `SHED_OPEN_SHED`, `SHED_V015_MTLS_SERVER` (and `SHED_OPEN_HOST`) | _unset_ | `test_harness_selfcheck.py::test_dev_config_open_mode_cli_entry`, plan 047's open-entry case: an open shed-server on loopback (its HTTP and SSH ports), a running shed on it, and an entry in `~/.shed/config.yaml` that a v0.15 CLI wrote for an mtls server (copied into the case's own `HOME`, never written); `SHED_OPEN_HOST` defaults to `localhost`. It also needs `SSH_AUTH_SOCK` (an agent holding a key the open server accepts). With any unset the case skips, naming each one. Setup: `tests/integration/README.md`, "An open server's CLI entry". |
| `SHED_PUBRULES_CONTROL`, `SHED_PUBRULES_ISSUER`, `SHED_PUBRULES_SERVER_NAME` | _unset_ | `test_published_rules.py`, plan 047's live cases (rules from the account service), run by `make test-integration-published` (not in CI; every installed, dev and remote server variable set empty): the in-tree reference account service's control directory (`<dir>/control`, its output, errors and pid file beside it in `<dir>`), its loopback URL (`http://127.0.0.1:<port>`, the server's `auth.directory.url`) and the name it enrolled the server under. It runs on the server's own host: `[fc]` the gated suite's third server (`SHED_GATED_*`/`SHED_NETPOL_*`), `[vz]` the Mac scratch server (`SHED_VZGATED_*`), each verified by its suite's identity checks with the link to that service before anything is written; the itest people come from `SHED_ITEST_USERS_DIR`. With any unset every case skips, saying which. Setup (`python -m fixtures.pubrules start`, `auth-block`, `enrol`, `rules-write`): `fixtures/pubrules.py` and `tests/integration/README.md`. |

See `docs/development/testing.md` for the full operator guide — adding a test, the per-backend timing ceilings, the fixture conventions, the dev-server lifecycle.

## Project Structure

- `cmd/shed/` — CLI binary (command handlers split across `shed.go`, `console.go`, `attach.go`, `sessions.go`, `tunnels.go`, `sync.go`, `ssh_config.go`, etc.)
- `cmd/shed-server/` — Server daemon binary
- `cmd/shed-agent/` — In-VM agent binary (Firecracker/VZ)
- `internal/api/` — HTTP API handlers (Chi router)
- `internal/config/` — Configuration types and validation
- `internal/firecracker/` — Firecracker backend (Linux only, `//go:build linux`)
- `internal/vz/` — VZ backend (macOS only, `//go:build darwin`)
- `internal/vmutil/` — Shared VM agent communication (no build tags)
- `internal/agentproto/` — Binary protocol for vsock communication
- `internal/sshd/` — SSH server implementation
- `internal/source/` — Credential source bindings: which machine answers each user's credential-bus requests (`source-bindings.json`); `fake/` is the test double
- `internal/users/` — User seam (`users.Lookup`: which user owns a key, list users); `ConfigLookup` holds the SSH key allowlist with each key's source; `userstest/` has the test doubles
- `internal/directory/` — Users from an account service (`auth.directory`): the directory contract's client (enrolment, sign-in, pull, per-entry decoding), the state files (`enrolment.json`, the kept copy `users.json`), `Lookup` (the `users.Lookup` of local admins plus the pulled list, one snapshot per call) and `Runtime` (pulls, schedule, trust time, `shed users refresh`/`status`); `refserver/` is the reference server for tests (`make directory-ref`). `cmd/shed-server/directory_enroll.go` is `shed-server directory enroll`
- `internal/backend/` — Backend interface all backends implement
- `internal/remote/` — Remote (cloud VM) backend: async jobs, record cache, start-up reconcile, limits; `provider/` (the compute seam: `service/` is the HTTP client of the compute contract, `fake/` the test double, `providertest/` the conformance suite), `transport/` (SSH link to the VM, `sshlink/`, `locallink/`), `guest/` (guest layout contract)
- `gce/` — Remote machine image provisioning for the Compute Engine reference image (provision, identity and agent units, verify, seal, bake), run by `scripts/build-gce-image.sh` (`make gce-image`)
- `scripts/remote/` — `gce-setup.sh --print`: the one-time Google Cloud setup the image bake needs (prints `gcloud` commands, runs none). The server holds no cloud credential
- `tests/compute-contract/` — the **compute contract** (plan 041): what a shed-server's remote backend and an account service that supplies compute promise each other (`v1/CONTRACT.md`, fixtures, `MANIFEST.sha256`). The source of truth, like the directory contract: changed only by a reviewed PR; `UPDATE_CONTRACT=1 go test ./internal/remote/provider/service/ -run Manifest` rewrites the manifest. Go tests in `internal/remote/provider/service` and `internal/directory/refserver` (the reference compute service) read it
- `crates/` — shared Rust client core workspace (see `crates/CLAUDE.md` and "Monorepo layout" above)
- `desktop/` — Tauri desktop app (macOS + Linux) + `shedtest` harness (see `desktop/CLAUDE.md`)
- `docs/` — Zensical documentation site (desktop docs under `docs/desktop/`)

## In-repo skills

In-repo skills under `.claude/skills/` (`testing-vm-agent-changes`, `shedtest-mac`, `shedtest-linux`) are **living docs**. Whenever you use one during a debugging loop and hit a rough edge it doesn't cover, **update the skill in the same PR** — that's what keeps the next session from re-losing the hour. (These are repo-local dev skills, distinct from the plugin skills under `skills/` that `scripts/validate-plugin.sh` gates.)

## Key Conventions

- **Go version**: 1.24+ (see `go.mod`)
- **Formatting**: `gofmt` — run `make fmt` before committing
- **Linting**: `golangci-lint` — run `make lint`
- **Tests**: Table-driven tests with `t.Run()`. Place `_test.go` files alongside source.
- **Build tags**: `linux` for Firecracker code, `darwin` for VZ code, `e2e` for Firecracker VM tests (requires KVM)
- **Config types**: All in `internal/config/types.go`
- **Home-rooted workspaces**: everything lives under the shed user's home dir `/home/shed` (`config.HomePath`). `--repo` clones into `~/<reponame>`; `--local-dir` mounts a host dir at `~/<basename>` and becomes the landing dir; `--add-dir` (repeatable, requires `--local-dir`) mounts additional host dirs at `~/<basename>` each. Interactive logins land in the shed's `LandingDir` (project dir, or `~` by default). There is no `/workspace` (removed in the home-rooted-workspaces change).
- **VM user**: `shed` (UID 1000) with passwordless sudo

## `shed exec` semantics and the SSH command channel

`shed exec` ships argv literally. The CLI single-quote-wraps each argv element before SSH (`cmd/shed/console.go:shellQuoteArgs`), and the server reparses the SSH command through `bash -lc` (`internal/sshd/wrap.go:wrapCommand`). Because bash treats single-quoted text as literal data, `shed exec name -- echo '$HOME'` echoes the literal `$HOME` — argv is preserved, shell metacharacters in user-supplied data don't escape.

Raw SSH (`ssh shed-name 'cmd | pipe'`) gets the full shell, because the client sends a raw command string and the server's `bash -lc` wrap interprets it. This matches Docker, Codespaces, devcontainers, and every other hosted-shell product, and is what Zed Remote-SSH, VS Code Remote-SSH, JetBrains Gateway, raw `ssh`, and `rsync` assume.

Implications when writing code or docs:

- `shed exec <name> -- mytool` runs `mytool` direct-argv via `bash -lc "'mytool'"` server-side — `mytool` must be on the shed user's login PATH (`/etc/profile.d/*.sh` and `/etc/environment.d/` defaults are sourced by the `-l`).
- Anything needing shell features inside `shed exec` still goes through `bash -c '…'` explicitly, as before; the difference is that `bash` is now also implicit on the SSH-server side, so direct argv elements get the same login-shell PATH treatment.
- Provisioning hooks are a separate path (`internal/vmutil/provisioning.go`) — they still run as `bash --login -c` and bypass the sshd wrap entirely.
- The CLI quoter (`cmd/shed/console.go:validateAndQuoteArgs`) is the **security gate**. It single-quotes each argv element and rejects empty elements + NUL bytes. The Go-level bash round-trip test (`cmd/shed/console_test.go:TestShellQuoteBashRoundTrip`) is the unit audit; the integration suite (`tests/integration/test_exec_shell.py`) is the live wire audit.
- The legacy idiom `shed exec name "cmd | with | pipes"` still doesn't work — the CLI strips the pipe by single-quoting; rewrite as `shed exec name -- bash -c 'cmd | with | pipes'`.

This convention is documented end-user-style in `docs/reference/cli.md` under `shed exec`.

## Backends

| Backend | Platform | Isolation | Workspace |
|---------|----------|-----------|-----------|
| Firecracker | Linux (KVM) | microVM | Rootfs ext4 image |
| VZ | macOS (Apple Silicon) | VM via vfkit | Overlay rootfs; host dirs via VirtioFS (`--local-dir`/`--add-dir`) |
| Remote | any (server); machines from the account service the server is enrolled with (`auth.directory`), whichever cloud is behind it | one cloud machine per shed, with a lease the service enforces; isolated by network topology | machine boot disk; no host dirs, mounts, snapshots, reset, image store or `shed assign` (422/501 `FEATURE_UNSUPPORTED`) |

The server config `default_backend` supports `vz`, `firecracker`, `remote`, or `detect` (auto-selects `vz` or `firecracker` by platform; never `remote`). The remote backend's lifecycle is asynchronous (`starting`/`stopping` statuses, `async_lifecycle` feature token); see `docs/reference/remote-backend.md`. The server holds no cloud credential and makes no cloud call: the account service does, deleting each machine at its lease's end (`shed extend` moves it, `cloud` on the shed record carries it, and a one-line banner warns at an interactive login; `SHED_LEASE_BANNER=0` as an SSH environment request opts a session out). A local admin lists, stops, deletes and extends cloud sheds but creates none.

## VM Images

VZ and Firecracker use multi-stage Dockerfiles (`vz/Dockerfile`, `firecracker/Dockerfile`) to build rootfs OCI images. There are **two variants**, `base` and `full` (the `extensions` variant, its Dockerfile stage, publish jobs and synthesized alias were removed in plan 039; `--image extensions` is an unknown alias). The in-VM credential helpers (an SSH agent, an AWS credential endpoint, a Docker credential helper), the `guest/extensions/etc/` overlay and `scripts/stage-guest-binaries.sh` are gone too: credentials reach a shed by delivery, as files and environment variables (see `docs/reference/delivery.md`). `base` is the shed infrastructure plus basic dev tools, and bakes `/usr/bin/roost-session` — the standalone headless roost daemon (roost v0.0.26, session protocol 6: the last roost release that speaks it; roost v0.0.27 and later speak 7, which shed does not speak yet) — from the GitHub release asset, checksum-verified in-tree and asserted via a build-time `identify` check; no systemd unit is enabled, and the CLI/desktop/phone start it on first contact. Its version/protocol are kept in lockstep with `crates/shed-roost/src/bootstrap/source.rs`'s `RELEASE_PIN` and `RELEASE_PIN_PROTOCOL` by `make check-roost-pin`. `base` also bakes `/usr/bin/craze` — [craze](https://github.com/charliek/craze), the agent-lane CLI the desktop and phone drive (the desktop's create sheet starts a remote hub), craze v0.5.0 — from its own GitHub release asset, folded into the same `RUN` as the roost-session bake so the layer count is unchanged; checksum-verified in-tree and asserted via a `craze --version` equality check; no systemd unit is enabled. Pinned to a NAMED release, never "latest" (plan 025 §3.9, O2/O4): the version and per-arch digests are kept in lockstep with `craze-pin.env`'s `CRAZE_RELEASE` by `make check-craze-pin`, and at a shed release that ships `server`, `craze-pin.env`'s `CRAZE_TEST_SHA` must equal `CRAZE_RELEASE`'s tag commit (`scripts/release/check-craze-pin.sh`, run by `release-plan.sh`). `full` follows `base` and adds Docker, mise, bun, the coding agents and the stridelabs apt tools `strix`, `prox`, `parcel` and `envsecrets` (unpinned). (The guest RC helper and the RC hub it backed were retired in plan 022/S6 — shed#328. An existing shed built from a pre-0.9.0 image keeps an inert copy that nothing calls.) The cloud (remote) image has no Dockerfile: `gce/provision.sh` and `gce/verify.sh` give it the same two variants, `full` the default, in the family `shed-<variant>-<arch>`.

Since v0.5.2 the read-only rootfs **erofs is built at image-publish time** by `mkfs.erofs` running inside the `ghcr.io/charliek/shed-build-tools:vX.Y.Z` container (pinned `erofs-utils` version, tagged in lockstep with shed releases). The resulting erofs ships as a content-addressed OCI blob referenced by the `io.shed.rootfs.erofs.digest` manifest annotation. Hosts pull the blob and mount it directly — no on-host `mkfs.erofs` invocation. Pre-v0.5.2 images lack the annotation and are rejected at boot with a clear "rebuild against current tooling" error (see `internal/vmimage/manager.go:resolveManifestLower`).

- Build locally: `./scripts/build-vz-rootfs.sh --variant base` (or `full`)
- Local dev iterating on the build-tools image: `make build-tools && ./scripts/build-{vz,firecracker}-rootfs.sh --build-tools-version dev`
- See `docs/reference/images.md`, `docs/reference/build-tools.md`, and the [v0.5.1 → v0.5.2 upgrade guide](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.1-to-v0.5.2.md) for full docs.

## Storage Model

Images are stored content-addressed under `{images_dir}/blobs/sha256/<digest>` (flat files, one per blob — manifests, configs, layer tar.gz, kernel, initrd, rootfs erofs). Since v0.6.0 an image's identity is its **Docker ref** (the `io.shed.source-ref` annotation value), resolved O(1) through a ref-index at `{images_dir}/refs/<sha256(ref)>.json` (ref → manifest digest, written as the final commit of every pull/build). `shed create` resolves the configured ref (`default_image`, or `--image <alias|ref|/abs/path|label>`) through this index per `pull_policy` (missing|always|never). Tags (`{images_dir}/tags/<tag>.json`) are now optional cosmetic labels, decoupled from resolution; the internal `_base` tag was removed. Each shed and snapshot pins the manifest digest in metadata; `shed image prune` walks reachability (sheds, snapshots, every tag, and the configured `default_image`/`image_aliases` digests are protective). See `docs/reference/storage-model.md` for the full layout and lifecycle commands (`shed image ls/inspect/tag/pull/rm/prune`).

## Documentation

Docs use [Zensical](https://zensical.org) with the shared
[stridelabs-docs-theme](https://github.com/charliek/stridelabs-docs-theme) package
(pinned by tag in `pyproject.toml`; palette/fonts/features live there, not here).
See `zensical.toml` for style guidelines (top comment block). Key rules:
- Professional, direct tone
- Tables for CLI options and config fields
- Code blocks with language hints
- Examples should be copy-pasteable
- One topic per page

```bash
make docs-serve     # Serve docs at http://127.0.0.1:7070
```
