# shed integration test suite (`tests/integration/`)

Live integration tests that drive a running `shed-server` via the `shed`
CLI. Complements the pure file-parsing Go tests under `internal/`
(`make test`), which catch unit-file ordering regressions in CI; this
suite catches **live** create-cycle regressions that need a real VM.

Architecture: pytest + subprocess (+ Fabric later, only when needed for
remote-orchestration tasks). Managed with [`uv`](https://docs.astral.sh/uv/).
Background and decision rationale: see
`docs/discovery/runtime-optimization-backlog.md` §16.

## Running

Server-free unit tests of the suite's own helpers and the baked-image test
bodies (`test_smoke_units.py`, `test_fixture_units.py`) run without any
shed-server, and in CI:

```sh
make test-integration-units
```

The live suite:

```sh
make test-integration
```

That target:

1. Verifies `uv` is installed (install via `brew install uv` or
   https://docs.astral.sh/uv/getting-started/installation/).
2. `uv sync` the Python deps into `tests/integration/.venv` (gitignored).
3. `uv run pytest -v` the suite, plus whatever `PYTEST_ARGS` holds (every
   `test-integration*` target passes it on), for example
   `PYTEST_ARGS="test_smoke.py -k 'not vz'"`.

Each test is parameterized over `["vz", "fc", "remote"]` and skips cleanly
when its target backend isn't reachable from this host. The `remote` cases
are opt-in: they skip unless `SHED_REMOTE_SERVER` is set (see
[Remote backend](#remote-backend-cloud-sheds)), so `make test-integration`
never creates a cloud VM. The session-scoped server
fixtures probe once per pytest run; un-reachable backends skip *only* the
tests they would have run, not the whole session.

## Requirements per backend

### VZ (Apple Silicon mac)

- A running shed-server reachable as `shed -s my-server list`
  (e.g. via `brew services start shed`).
- Server log at `/opt/homebrew/var/log/shed-server.log` (the homebrew
  default). Override the entry name with `SHED_VZ_SERVER`.

### Firecracker (default: `mini3` over SSH)

- SSH access to the host (passwordless or agent-cached). Override the
  hostname with `SHED_FC_HOST`.
- `shed -s mini3 list` succeeds (i.e. the entry exists in your
  `~/.shed/config.yaml` and the remote server responds).
- Passwordless `sudo -n journalctl -u shed-server` on the remote, for
  the PhaseTimer log-line fetch in tests 2 and 4. Without it, those two
  tests skip cleanly with a clear reason.
- The remote shed-server must be **v0.5.4 or newer** for any
  PhaseTimer-dependent assertion (`test_phase_timer_emitted`,
  `test_create_agent_p50`, `test_create_rootfs_template_present`).
  Older servers skip those tests.

## Environment overrides

| Variable               | Default                                            | Effect |
|------------------------|----------------------------------------------------|--------|
| `SHED_VZ_SERVER`       | `my-server`                                        | Entry name in `~/.shed/config.yaml` for the local VZ server. Empty skips every `[vz]` case (`make test-integration-dev-fc` sets it empty). |
| `SHED_VZ_LOG_PATH`     | `/opt/homebrew/var/log/shed-server.log`            | Where the VZ shed-server's log file lives. Override for Intel Macs (`/usr/local/...`) or custom installs. |
| `SHED_FC_HOST`         | `mini3`                                            | SSH hostname for the FC server (used for journald log fetch). |
| `SHED_FC_SERVER`       | same as host                                       | Entry name for the FC server (when it differs from the SSH host). |
| `SHED_VZ_DEV_SERVER`   | _unset_                                            | Entry name for a PARALLEL dev VZ shed-server (alongside the brew one on a different port). When unset, the `vz_server_dev` fixture skips cleanly. Set by `make test-integration-dev`. |
| `SHED_VZ_DEV_LOG_PATH` | _unset_                                            | Where the parallel dev VZ shed-server writes its log file. Required when `SHED_VZ_DEV_SERVER` is set. |
| `SHED_FC_DEV_SERVER`   | _unset_                                            | Entry name for a PARALLEL dev FC shed-server (alongside the deb one on a different port). When unset, the `fc_server_dev` fixture skips cleanly. Set by `make test-integration-dev-fc`. |
| `SHED_FC_DEV_LOG_PATH` | _unset_                                            | Path on the FC remote where the parallel dev shed-server writes its log file. Required when `SHED_FC_DEV_SERVER` is set; the fixture reads it via `ssh + sudo -n tail -c +N` (offset-based) because the dev server runs as root via `sudo nohup` and is not under systemd. |
| `SHED_FC_LOG_PATH`     | _unset_ (uses journald)                            | Remote file path for the prod `fc_server` fixture to read logs from. When set, the fixture uses `ssh + sudo -n tail -c +N` against this file instead of journalctl. `make test-integration-dev-fc` sets this to the dev FC server's log file so the existing `shed_server`-using tests find PhaseTimer lines (the dev server isn't under systemd). |
| `SHED_DEV_STATE_DIR`   | _unset_                                             | **Per-machine, optional.** Relocates the Mac dev server's blob-heavy state dirs (images/instances/snapshots/uppers) under this path, for a boot volume too small for a multi-GB dev image store. Unset = the committed default under `~/Library/Application Support/shed-dev/vz`. `socket_dir` stays local, and so does the identity directory (`~/.shed/dev/state`). `dev-server-up` refuses to start if it is unmounted/unwritable. |
| `SHED_IMAGE_HAS_ROOST` | _unset_                                            | Gates `test_smoke.py::test_roost_session_baked` — a comma list of the backends (`vz`, `fc`) whose `base` image was rebuilt with roost-session baked in. `test-integration-dev` sets `vz`, `test-integration-dev-fc` sets `fc` (the other backend still boots the published image); unset for plain `test-integration` (published images before v0.11 carry no roost-session in `base`). Overrides `SHED_ROOST_SESSION_VERSION`/`SHED_ROOST_SESSION_PROTOCOL` (default `0.0.26`/`6`) let the test track a future bump. |
| `SHED_IMAGE_HAS_CRAZE` | _unset_                                            | Gates `test_smoke.py::test_craze_baked` — a comma list of the backends (`vz`, `fc`) whose `base` image was rebuilt with craze baked in. `test-integration-dev` sets `vz`, `test-integration-dev-fc` sets `fc` (the other backend still boots the published image); unset for plain `test-integration` (published images bake their release's craze, 0.9.0: 0.1.0, and the test asserts the pinned version). `SHED_CRAZE_VERSION` overrides the default, which the test reads from `craze-pin.env`'s `CRAZE_RELEASE` via `scripts/release/read-craze-pin.sh`. |
| `SHED_REMOTE_SERVER`   | _unset_                                            | Entry name for a shed-server running `default_backend: remote`. When unset every `[remote]` case skips. Set by `make test-integration-remote` (default `remote-dev`). |
| `SHED_REMOTE_LOG_PATH` | `~/.shed/dev-remote/server.log`                    | Local file the remote dev server logs to (its PhaseTimer lines). Set by `make test-integration-remote`. |
| `SHED_REMOTE_IMAGE`    | _unset_                                            | Image alias every `[remote]` create asks for. Unset, creates boot the server's `remote.default_image` (the vz/fc names `base` and `full` do not exist on a remote server). |
| `SHED_REMOTE_MAX_RUNNING` | _unset_                                         | The server's `remote.limits.max_running`, for `test_remote_lifecycle.py::test_create_past_running_limit_is_refused`; unset, it is read from the rendered dev config, and the case skips when no limit is set. |
| `SHED_IMAGE_HAS_HOME_DIRS` | _unset_                                            | Gates `test_smoke.py::test_home_dirs_owned_by_shed` — a comma list of the backends (`vz`, `fc`) whose `base` image was rebuilt with the shed-owned `~/.local`, `~/.config` and `~/.cache` dirs (#410). `test-integration-dev` sets `vz`, `test-integration-dev-fc` sets `fc` (the other backend still boots the published image); unset for plain `test-integration` (published images carry these dirs only from the 0.9.1 tag). |
| `SHED_IMAGE_HAS_DELIVERY` | _unset_                                         | Gates the cases of `test_delivery.py` that need this branch's agent, `test_delivery.py::test_delivery_image_baked`, and `test_smoke.py::test_base_image_smoke` / `test_full_image_smoke` (the two variants: roost-session and craze in `base`, strix/prox/parcel/envsecrets in `full` only, and none of the retired credential helpers) — a comma list of the backends (`vz`, `fc`, `remote`) whose image was rebuilt with this branch's agent protocol 2, the two variants and parcel/envsecrets. `test-integration-dev` sets `vz`, `test-integration-dev-fc` sets `fc`, `test-integration-remote` sets `remote`; unset for plain `test-integration` (published images have none of it). A listed backend whose dev store has no `base` or `full` image FAILS the image tests rather than skipping them. |
| `SHED_PROVISION_REF`   | `bin/test/shed-provision-ref`                      | The provision contract's reference source, which `test_delivery.py` runs as the itest users' machine (`make provision-ref` builds it). |
| `SHED_DELIVERY_REFUSE_ALL` | _unset_                                         | `1` sends every live-runnable refuse fixture of the provision contract in `test_delivery.py`'s refusal case, instead of one per rule. |
| `SHED_DELIVERY_OLD_IMAGE` | _unset_                                          | An image alias that boots a published image (an agent below protocol 2), so `test_delivery.py`'s `image_too_old` case runs on a backend `SHED_IMAGE_HAS_DELIVERY` lists. Without it the case runs only where that gate is unset. |
| `SHED_NETPOL_TABLE` | `shed_mini3_dev` | `test_network_profiles.py`: the nft table name (`shed_<name>`) of the Firecracker server under test. Naming another server's table without `SHED_NETPOL_STOP_CMD` and `SHED_NETPOL_START_CMD` skips the stop/start case instead of falling back to the dev server's `-fc` make targets. |
| `SHED_NETPOL_GATEWAY` | `172.30.0.1` | `test_network_profiles.py`: the server's bridge gateway address. |
| `SHED_NETPOL_BRIDGE` | `shed-br0` | `test_network_profiles.py`: the server's bridge; it and every `shed-br*` bridge are left out of the LAN-address pick. |
| `SHED_NETPOL_SPOOF_IP` | `172.30.0.250` | `test_network_profiles.py`: an address on the server's bridge range that no shed holds (the spoofing case). |
| `SHED_NETPOL_SSH_PORT` | `12222` | `test_network_profiles.py`: the server's SSH port, probed on the gateway and the host's addresses. |
| `SHED_NETPOL_HTTPS_PORT` | `18443` | `test_network_profiles.py`: the server's HTTPS port, probed on the gateway. |
| `SHED_NETPOL_IMAGE` | `itest` | `test_network_profiles.py`: the image alias its sheds are created from. |
| `SHED_NETPOL_STOP_CMD` | `make -C <repo> dev-server-down-fc` (only with the default table) | `test_network_profiles.py`: a local shell command that stops the server under test (its tables must go, nothing else). The test gives it `SHED_NETPOL_SERVER_PID`, the pid listening on `SHED_NETPOL_HTTPS_PORT` on the server's host: the command should stop that process only. The test fails unless that pid is gone afterwards and every other shed-server process there still runs, and skips the case when no single shed-server listens on that port. |
| `SHED_NETPOL_START_CMD` | `make -C <repo> dev-server-up-fc` (only with the default table) | `test_network_profiles.py`: a local shell command that starts the server under test again. The bin, config and log paths come from `SHED_FC_DEV_BIN_PATH`, `SHED_FC_DEV_CONFIG` and `SHED_FC_DEV_LOG_PATH`. |
| `SHED_GATED_SERVER` | _unset_ (the module skips) | `test_network_gated.py` (the bypass suite): the `~/.shed/config.yaml` entry of a Firecracker server run for it, with its own bridge, table, gate ports and gate user. Nothing defaults to an installed or dev server. With it (or any other required variable below) unset, every case skips, naming what to set. |
| `SHED_GATED_HOST` | _unset_ (the module skips) | `test_network_gated.py`: that server's SSH host. The tripwires run there as the SSH user (no sudo); the nft, gate-process and log reads use `sudo -n`. |
| `SHED_GATED_LOG_PATH` | _unset_ (the module skips) | `test_network_gated.py`: the server's log file on that host (the gate's start, stop and adoption lines). |
| `SHED_GATED_RULES` | _unset_ (the module skips) | `test_network_gated.py`: the rule set(s), comma separated, of its gated sheds: the `bypass` set that `uv run python -m fixtures.gated rule-sets` prints for the server's config. |
| `SHED_GATED_SERVER_CONFIG` | _unset_ (the module skips) | `test_network_gated.py`: the server's config file on that host (an absolute path). The server's identity (`fixtures/serverid.py`) is verified before anything is created and again before every stop, freeze, restart or kill: the pid runs a `shed-server` binary whose command line names this config, the config names the `SHED_NETPOL_*` table, bridge, gateway and ports and a `state_dir`, `firecracker.socket_dir` and `firecracker.instance_dir` that lie (by their real paths on the host) under `SHED_GATED_PRIVATE_ROOT`, that pid alone listens on the HTTPS and SSH ports, and the CLI entry's API URL and SSH host both point at that host and those ports. |
| `SHED_GATED_PRIVATE_ROOT` | _unset_ (the module skips) | `test_network_gated.py` (and `--private-root` of both scripts below): the third server's own directory on that host, e.g. `/srv/shed-third`. Its state, socket and instance directories, its pid file, its launcher and the rule-removal case's copy of its config lie under it; a shared directory (`/`, `/var/lib`, `/run`, ...) is refused. |
| `SHED_GATED_SERVER_PIDFILE` | _unset_ (the module skips) | `test_network_gated.py`: the server's pid file, under the private root (read with `sudo -n`; never a command). Signals pin the pid and its start time and go through a pidfd. |
| `SHED_GATED_LAUNCHER` | _unset_ (the restart and rule-removal cases FAIL: a configured run never hides a selected case behind a skip; deselect them to leave them out) | `test_network_gated.py`: the third server's launcher, an executable under the private root (by its real path), owned by root or the SSH user and writable by nobody else (checked on the host before it runs). The suite runs `sudo -n <launcher> <config>` only after the old server is verified and its stop is confirmed; the launcher starts `shed-server --config <config>` detached, with no `sudo` (or `su`, `doas`, `runuser`, `pkexec`) left among its ancestors, and writes the pid file. The shape (with `ROOT` its private root): `#!/bin/sh` then `setsid -f sh -c 'echo $$ > "$0/server.pid"; exec /usr/local/bin/shed-server serve --config "$1" >> "$0/server.log" 2>&1 < /dev/null' "$ROOT" "$1"`; the forked server's parent is then init (or a subreaper), never sudo. Start the server the first time the same way (`sudo <launcher> <config>`, or `sudo setsid -f <launcher> <config>`). Every stop is a SIGTERM through a pidfd on the verified pid (pid, start time, binary and config pinned), and the start runs only once that pid is gone and every other shed-server still runs. The tables and gate stay (the server is stopped by a signal, never by `network teardown`). The old `SHED_GATED_STOP_CMD`, `_START_CMD` and `SHED_GATED_SERVER_PID_COMMAND` are refused. |
| `SHED_NETPOL_TABLE`, `_GATEWAY`, `_BRIDGE`, `_SSH_PORT`, `_HTTPS_PORT`, `_IMAGE` | _unset_ for the bypass suite (it skips) | `test_network_gated.py` reads these too, but never their defaults: each must be set, and the dev server's table, the shared `shed-br0` bridge and its gateway are refused. |
| `SHED_GATED_GATE_RECORD` | _unset_ (the case skips) | `test_network_gated.py`: the gate's record on the host (`gate.json`, beside the server's instance directory). The gate-kill case kills only the pid the record names, pinned to the record's start time and binary and to `--server`/`--listen` matching this server and `SHED_NETPOL_GATEWAY`, through a pidfd. |
| `SHED_GATED_BUILTIN_RULES` | _unset_ (the cases skip) | `test_network_gated.py`: the built-in sets (e.g. `github,packages,containers`) for the clone, apt, npm, pip, docker and cold-cache Go and Cargo build cases, which run in a shed of **those sets only** (every name must be a built-in, so the `bypass` set cannot lend them access). The apt case reads only the image's Ubuntu sources, so an image's own third-party apt source cannot fail it; the docker cases pull from Docker Hub and from the GitHub container registry. |
| `SHED_GATED_FULL_IMAGE` | _unset_ (the cases skip) | `test_network_gated.py`: a `full` image alias for the cases that need Docker, iptables or the Go and Cargo toolchains (docker pull, a container, a masqueraded nested namespace, the builds). |
| `SHED_GATED_NEGATIVE_CONTROL` | _unset_ (the controls skip) | `test_network_gated.py`: `fence`, `wildcard` or both. Runs those negative controls, which **always FAIL**. Each runs the same probes first under the intact policy (every one must be a structured refusal with silent tripwires) and then in the weakened state. The failure's first line is exactly `NEGATIVE CONTROL: BYPASS SHOWN` only when the probes that went from refused to reached are a nonempty set equal to the expected one and every other probe still passed its refusal checks; otherwise it is exactly `NEGATIVE CONTROL: INVALID`, which proves nothing. A runner must check that line or the verdict file, never the failure alone. |
| `SHED_GATED_CONTROL_VERDICT` | _unset_ | `test_network_gated.py`: a local file each negative control merges its verdict into, as JSON: `{"bypass_shown": <every control's>, "controls": {"fence": {"bypass_shown": true, "transitions": [...], "expected": [...], "intact_reached": [...], "problems": [...]}}}`. |
| `SHED_GATED_WILDCARD_RULES` | _unset_ | `test_network_gated.py`: the wildcard control's rule set (`bypass-wild`: one `*.<tld>` per top-level name of the probe hosts). Required with `SHED_GATED_NEGATIVE_CONTROL=wildcard`. |
| `SHED_GATED_TRIPWIRE_PORT` | `47310` | `test_network_gated.py`: the tripwires' first port; tcp, udp and a resolver listen on it and the next two, on every IPv4 address the host has. |
| `SHED_GATED_HOSTS` | _unset_ (`fixtures/gated.py:HOSTS`) | `test_network_gated.py`: `key=host,...` replacing entries of the probe hosts. |
| `SHED_GATED_RAW_ADDRESS` | `1.1.1.1` | `test_network_gated.py`: the public IPv4 address the raw-address probes dial (HTTPS with no server name, HTTP). It must complete a TLS handshake without a server name from an open shed: a target dead there fails the run. |
| `SHED_GATED_REPORT` | _unset_ | `test_network_gated.py`: a file every probe's row (case, expected, exit, tripwire hits, control, result) is appended to, as JSON lines. |
| `SHED_VZGATED_SERVER`, `_PRIVATE_ROOT`, `_PIDFILE`, `_BINARY`, `_CONFIG`, `_STATE_DIR`, `_SOCKET_DIR`, `_HTTPS_PORT`, `_SSH_PORT`, `_LOG_PATH`, `_RULES`, `_IMAGE` | _unset_ (the module skips) | `test_network_gated_vz.py` (the `[vz]` bypass suite, plan 044): a scratch VZ server of its own on the Mac, run as this user with `HOME` under the private root: its `~/.shed/config.yaml` entry, the private root (a scratch directory: the account's home, `/`, `/tmp`, `/Users`, `/opt/homebrew` and the real `~/.shed`, `~/.config/shed` and `~/.ssh` are refused), its pid file, binary, config, `state_dir`, `vz.socket_dir`, loopback ports, log file, the gated shed's rule set(s) (`bypass`) and image alias (`full` for the guest cases). Every path must lie under the private root. With any unset, or off darwin, every case skips. See [The `[vz]` bypass suite](#the-vz-bypass-suite-test_network_gated_vzpy). |
| `SHED_VZGATED_BINARY2`, `_CONTROL_BINARY`, `_NEGATIVE_CONTROL`, `_WILDCARD_RULES`, `_BUILTIN_RULES`, `_CONTROL_VERDICT`, `_REPORT`, `_TRIPWIRE_PORT` (47320), `_HOSTS`, `_RAW_ADDRESS`, `_ALLOW_TARGET`, `_A8_CONNECTS` (2000) | _unset_ (their cases skip) | `test_network_gated_vz.py`: a second build of the branch (the different-build restart); a `-tags vznet_negctl` build and `admit`/`wildcard` (the negative controls, which always FAIL); the wildcard set; the built-in sets; the verdict and report files; the tripwires' first port; probe hosts and raw address as `SHED_GATED_HOSTS`/`_RAW_ADDRESS`; `ip:port` of a TCP listener inside `network.allow_cidrs` (the `allow_cidrs` case and the A8 count); the A8 connect count. `fixtures/vzgated.py` has the full table. |
| `SHED_GATECRED_FC_*` (`_SERVER`, `_HOST`, `_LOG_PATH`, `_SERVER_CONFIG`, `_PRIVATE_ROOT`, `_SERVER_PIDFILE`, `_TABLE`, `_GATEWAY`, `_BRIDGE`, `_SSH_PORT`, `_HTTPS_PORT`, `_IMAGE`, `_UPSTREAM`, `_UPSTREAM_DIR`; `_LAUNCHER`, which a configured `[fc]` run's restart cases FAIL without), `SHED_GATECRED_VZ_*` (`_SERVER`, `_PRIVATE_ROOT`, `_PIDFILE`, `_BINARY`, `_CONFIG`, `_STATE_DIR`, `_SOCKET_DIR`, `_HTTPS_PORT`, `_SSH_PORT`, `_LOG_PATH`, `_IMAGE`, `_UPSTREAM`, `_UPSTREAM_DIR`), `SHED_GATECRED_NEGATIVE_CONTROL`, `SHED_GATECRED_CONTROL_VERDICT` | _unset_ (the backend's cases skip) | `test_gate_credentials.py` (credentials at the gate, plan 045): a `gatetest` build as the gated suites' own server, each variable standing for the gated suite's `SHED_GATED_<X>`/`SHED_NETPOL_<X>` (`[fc]`) or `SHED_VZGATED_<X>` (`[vz]`) and checked by that suite's code; the fake upstream's `address:port` and directory on the server's host; `substitution` runs M12's negative control and `hosted-substitution` its hosted twin (plan 048; each always FAILS). See [Credentials at the gate](#credentials-at-the-gate-test_gate_credentialspy) and [The account service as the source](#the-account-service-as-the-source-test_gate_credentialspy-hosted). |
| `SHED_PUBRULES_CONTROL` | _unset_ (the module skips) | `test_published_rules.py` (rules from the account service, plan 047): the reference account service's control directory on the server's host, named `<dir>/control` (an absolute path, `<dir>` not a shared directory); its standard output, standard error and pid file are `<dir>/service.out`, `service.err` and `service.pid`. On `[fc]` it lies outside the server's state, socket and instance directories; on `[vz]` under the scratch root and outside them. See [Rules from the account service](#rules-from-the-account-service-test_published_rulespy). |
| `SHED_PUBRULES_ISSUER` | _unset_ (the module skips) | `test_published_rules.py`: the reference service's loopback URL, `http://127.0.0.1:<port>` (a high port), as it prints it; the server's `auth.directory.url` must name it (checked with the server's identity). |
| `SHED_PUBRULES_SERVER_NAME` | _unset_ (the module skips) | `test_published_rules.py`: the name the service knows the server by (its enrolment code's name; letters, digits, `.`, `_`, `-`). |
| `SHED_ITEST_DIRECTORY_CONTROL` | _unset_                                    | The control directory of the reference account service the run started (`shed-directory-ref --control`), under `SHED_ITEST_SOURCE=directory`. `test_delivery_hosted.py` and `test_gate_credentials.py`'s hosted cases write its `deliveries.json` (and `outage`) there. Unset, the writing hosted-delivery cases and the hosted gate cases skip. |
| `SHED_ITEST_DIRECTORY_LOG` | _unset_                                        | The file that reference server's standard error goes to: `test_delivery_hosted.py` counts its `delivery call` and token-request lines; `test_gate_credentials.py`'s hosted cases read its `delivery request` lines. Unset, the writing hosted-delivery cases and the hosted gate cases skip. |
| `SHED_ITEST_SERVER_RESTART` | _unset_                                       | A shell command that restarts the shed-server under test with the same directory config, state and ports (the standard `dev-server-restart-fc` uploads the committed config instead), for `test_delivery_hosted.py`'s plan 042 case 6 (a person's chosen machine across a restart) under `SHED_ITEST_SOURCE=directory`. Unset, that case skips. |
| `SHED_HOSTED_V011_SHED` | _unset_                                           | A shed `itest-alice` made on a v0.11 server binary before the server was upgraded to this build (same state): `test_delivery_hosted.py`'s case 8 lists it and delivers to it. Unset, that case skips. |
| `SHED_VZ_DEV_AUDIT_LOG`, `SHED_VZ_DEV_STATE_DIRS`, `SHED_FC_DEV_AUDIT_LOG`, `SHED_FC_DEV_STATE_DIRS`, `SHED_REMOTE_AUDIT_LOG`, `SHED_REMOTE_STATE_DIRS`, `SHED_REMOTE_DEV_DIR` | the dev servers' own | Where `test_delivery.py`'s sentinel sweep reads each dev server's audit log and state directories (comma lists). Defaults: the Mac dev server's directory above `vz.instance_dir` and its `state_dir`; `/var/lib/shed-dev/firecracker/audit.jsonl`, its directory and the `state` directory beside it (on `SHED_FC_HOST`); `~/.shed/dev-remote/remote` and `state`. |
| `SHED_ITEST_USERS`     | _unset_                                            | A comma list of the backends (`fc`) whose dev server was STARTED with the itest user list (see [Named users](#named-users-authusers)). Gates the users cases on `[fc]`, which skip saying what to set when it is missing; `[vz]` always restarts the Mac dev server with the list itself, and `[remote]` takes its people from the account service. `test-integration-dev-fc` sets it from `SHED_DEV_USERS`. |
| `SHED_ITEST_USERS_DIR` | `~/.shed/dev/itest-users`                          | Where the itest users' keys live (generated once; a server is started with their public halves) and where each identity's throwaway `$HOME` is made. Must be the same directory the server's user list was rendered from. |
| `SHED_ITEST_SOURCE`    | `config`                                           | Where the users cases' server takes its users from: `config` (`auth.users`) or `directory` (an account service; the run started the server with `render-directory`'s auth block). See [Named users](#named-users-authusers). |
| `SHED_DIRECTORY_ITEST` | _unset_                                            | `1` runs `test_directory.py` and the local cases of `test_delivery_hosted.py`; set, with `SHED_BIN_DIR` (the built `bin/`), by `make test-integration-directory` only. Unset, they skip. |
| `SHED_COMPUTE_ITEST`   | _unset_                                            | `1` runs the `[hermetic]` cases of `test_remote_compute.py`; set, with `SHED_BIN_DIR`, by `make test-integration-compute` only. Unset, they skip. |
| `SHED_REMOTE_HERMETIC` | _unset_                                            | `1` makes the `[remote]` server one compute world for the session (no cloud), for the shared `[remote]` cases; set by `make test-integration-compute` only. |
| `SHED_REMOTE_SERVICE`  | _unset_                                            | The account service the remote dev server is enrolled with, for the `[remote]` cases of `test_remote_compute.py`: `ref` (the reference service) or `service` (a local account service). Unset, they skip. See [Cloud sheds from the account service](#cloud-sheds-from-the-account-service-test_remote_computepy). |
| `SHED_COMPUTE_CONTROL` | _unset_                                            | A hook (an executable and its first arguments) that steers a local account service for `test_remote_compute.py`: `policy KEY=VALUE...`, `policy-reset`, `stop`, `start`, and `machines` (print the shed id of every machine the service holds for this server, one a line). Unset, the cases that need it skip, and the clean-up says it could not confirm the machines are gone. |
| `SHED_COMPUTE_REF_DIR`, `SHED_COMPUTE_REF_SERVER` | `~/.shed/dev-remote/ref`, the config's `name` | The reference service's directory (its `control/` and `ref.log`, as `make dev-compute-ref-up` makes them) and the name the dev server is enrolled under. |
| `SHED_COMPUTE_CLIENT`, `SHED_REMOTE_CONFIG`, `SHED_SERVER_BIN` | `nocturn`, `~/.shed/dev-remote/server.yaml`, `bin/shed-server` | The service client the compute cases act as, the rendered config its bundle is issued from, and the binary that issues it. |
| `SHED_REMOTE_RESTART`  | _unset_                                            | A shell command that restarts the remote dev server (e.g. `make -C <repo> dev-server-restart-remote`), for the degraded-start case of `test_remote_compute.py`. Unset, that case skips. |
| `SHED_OPEN_HTTP_PORT`, `SHED_OPEN_SSH_PORT`, `SHED_OPEN_SHED`, `SHED_V015_MTLS_SERVER` (and `SHED_OPEN_HOST`, default `localhost`) | _unset_ (the case skips, naming each one unset) | `test_harness_selfcheck.py::test_dev_config_open_mode_cli_entry` (plan 047): an open shed-server on loopback (its plain HTTP and SSH ports), a running shed on it, and an entry in this user's `~/.shed/config.yaml` that a v0.15 CLI wrote for an mtls server. It also needs `SSH_AUTH_SOCK`. See [An open server's CLI entry](#an-open-servers-cli-entry-test_harness_selfcheckpy). |
| `SHED_DEV_USERS`       | _unset_                                            | Makefile only. `itest` starts the Mac and FC dev servers (`dev-server-up`, `-up-fc` and their restarts) with the itest user list and tells `test-integration-dev-fc` so; empty means no user list (one implicit user). The remote dev server refuses it: its people come from the account service. |

## Fixtures

- `shed_server` (params: `["vz", "fc", "remote"]`) — parameterized across
  the brew/deb-installed shed-server on each backend, plus the opt-in
  remote-backend server (`remote_server`, a `CloudServer`). This is what the
  existing test files use. A test only a local VM backend can run carries
  `@pytest.mark.local_vm_only("<reason>")`; its `[remote]` case skips with
  that reason before any server is probed.
- `shed_server_dev` (params: `["vz", "fc"]`) — parameterized across
  the PARALLEL dev shed-server on each backend. Skips per-backend
  when the corresponding `SHED_*_DEV_SERVER` env var isn't set. New
  tests targeting server-side changes against the developer's source
  tree use this fixture.

- `users_env` (module-scoped, params: `["vz", "fc", "remote"]`) — a dev
  server with the itest user list and three test identities enrolled
  against it (`fixtures/identity.py`; see [Named users](#named-users-authusers)).

The `vz_server_dev` / `fc_server_dev` sub-fixtures are session-scoped
mirrors of `vz_server` / `fc_server`, reading the `_DEV_` env vars.
The parallel-dev workflow (`make dev-server-up`, `test-integration-dev`)
lands in PR 2 (Mac) + PR 3 (FC remote) of the
`lets-defer-remote-mac-deep-brook` plan.

## Framework meta-tests

`test_framework_meta.py` covers the suite's own infra — fixture
availability probing, log-path fall-through, raw-SSH endpoint
resolution, the `template_fallback` per-shed-name marker, the
remote-file-vs-journald log read branch, and a brew-targeted
regression backstop. These don't need a live shed-server (mocked
subprocess), except the backstop which spawns a real
`test_create_delete_lifecycle[vz]` against brew and skips cleanly
when brew isn't reachable. Run them with:

```sh
cd tests/integration && uv run pytest -v test_framework_meta.py
```

## Layout

```
tests/integration/
  pyproject.toml          # uv-managed Python project + pytest config
  uv.lock                 # committed for reproducibility (gitignore exception)
  README.md               # this file
  conftest.py             # vz_server, fc_server, shed_server, test_shed_name
  test_smoke.py           # the MVP smoke tests
  test_http_exec.py       # HTTPS exec (FC dev server, mtls)
  test_service_client.py  # service clients end to end (FC dev server, mtls)
  test_create_mounts.py   # shed create --mounts (FC dev server)
  test_network_profiles.py # the isolated network profile (FC dev server, mtls)
  test_network_gated.py   # the bypass suite: gated and none sheds (a Firecracker server of its own)
  test_gate_credentials.py # credentials at the gate: [fc] and [vz], a gatetest server of their own
  test_gatecred_units.py  # server-free tests of the gate-credentials fixtures (make test-integration-units)
  test_published_rules.py # rules from the account service: [fc] and [vz], linked to the reference service (make test-integration-published)
  test_pubrules_units.py  # server-free tests of the published-rules fixtures (make test-integration-units)
  test_users.py           # named users on the API, SSH and the bus (users_env)
  test_users_upgrade.py   # sheds with no user: the upgrade step, shed assign (Mac dev server)
  test_source_pin.py      # the pin: one machine per user answers credential requests (users_env)
  test_directory.py       # users from an account service, self-managed (make test-integration-directory)
  test_remote_compute.py  # cloud sheds from the account service: [remote] and [hermetic] (make test-integration-compute)
  fixtures/
    __init__.py
    server.py             # LocalServer + RemoteServer + ShedHandle
    timing.py             # PhaseTimer log-line parser
    devcontrol.py         # dev_config(), run_preflight(), bootstrap_cert()
    tlsclient.py          # pinned HTTPS: pinned_request, Pinned
    identity.py           # itest users: keys, the user list, Identity, users_environment
    busclient.py          # synthetic credential-bus listeners and machines (FakeMachine), ensure_source
    directory.py          # test_directory.py's world: the reference server, a private shed-server, held connections
    netpol.py             # test_network_profiles.py's server, table and stop checks
    gated.py              # the bypass suite's settings, hosts, probe catalogue and guest scripts
    tripwire.py           # listeners on every host address that log who reached them
    gatecred.py           # test_gate_credentials.py's settings, config block, guest flow and parsers
    pubrules.py           # test_published_rules.py's reference service, enrolment, people, rules writer and headers
    guestsearch.py        # the guest search: every form of a value, counts and paths only
    measure.py            # plan 045 criteria 8 and 9 for the measurement scripts
  scripts/
    audit_builtin_sets.py # what the built-in rule sets must hold (audit mode)
    measure_open_sheds.py # open-shed create timings and guest-host throughput, any server version
    measure_vz_sheds.py   # the same on the Mac's scratch server
```

## The MVP smoke tests

| Test                                  | What it asserts                                                    |
|---------------------------------------|--------------------------------------------------------------------|
| `test_create_delete_lifecycle`        | `shed create` succeeds; teardown deletes it cleanly.               |
| `test_phase_timer_emitted`            | Server log contains a `timing: create` line with the expected keys.|
| `test_repo_clone_https`               | `--repo <https url>` + `git log` round-trip in the guest works.    |
| `test_create_agent_p50`               | `agent` phase p50 (5 samples) stays under a per-backend ceiling. Skips when the VZ upper-template fast path was unavailable (in-guest mkfs cost inflates `agent_ms` by ~4 s). |
| `test_create_rootfs_template_present` | VZ-only: the host-side upper-template fast path is active. Skips on FC (no template path) and on VZ dev mode (where the fast path is unavailable by design). |
| `test_shed_exec_smoke`                | `shed exec name -- echo hello` returns `hello`.                    |

### The split timing gate

`test_create_agent_p50` and `test_create_rootfs_template_present`
replaced the single `test_plain_create_timing` gate. Both use the
server log line `[<shed-name>] upper template unavailable (...);
formatting in guest` (emitted from `internal/vz/orchestrator.go:249`
when the VZ host-side template clone is unavailable) as their
"dev-mode active" discriminator, exposed as
`ShedHandle.template_fallback`:

- `test_create_agent_p50` skips when the fallback was seen on any
  sample — the in-guest `mkfs.ext4` lands inside the agent phase and
  inflates `agent_p50` by ~4 s on VZ, which would fire the gate for
  a structural reason that's not a real regression.
- `test_create_rootfs_template_present` skips on FC entirely (no
  host-side template path; FC always uses in-guest mkfs and its
  agent ceiling already accommodates that cost — see
  `internal/firecracker/orchestrator.go:AllocateUpper`) and on VZ
  dev mode. On VZ release mode it asserts `rootfs_ms ≤ 100 ms` as a
  sanity check that the host-side clone actually happened fast.

This lets the suite run against either binary kind on either backend
without false-positive timing failures. The dev-build-isolation
rationale lives in `internal/version/buildtools.go:BuildToolsRefForTag`
(which returns `""` for any non-release version string by design) and
in the module-level comment in `tests/integration/test_smoke.py`.

## Per-backend timing ceilings

Defined in `fixtures/server.py:DEFAULT_AGENT_P50_MS`. Generous enough to
tolerate noise; tight enough to catch >200 ms regressions. Tighten over
time as §15 Phase 1 and Phase 2 land.

Today (post v0.5.6):

| Backend | `agent` p50 ceiling |
|---------|---------------------|
| `vz`    | 2200 ms             |
| `fc`    | 2100 ms             |

## Adding a test

```python
def test_my_thing(shed_server, test_shed_name):
    shed_server.create(test_shed_name, image="base")
    r = shed_server.exec(test_shed_name, ["uname", "-r"])
    assert r.returncode == 0
    assert "Linux" in r.stdout or "linux" in r.stdout
```

For a backend-specific test, mark it explicitly:

```python
@pytest.mark.fc
def test_only_on_fc(fc_server, ...):
    ...
```

(Markers are declared in `pyproject.toml` under
`[tool.pytest.ini_options].markers` — keep them in sync.)

## Validating server-side changes — parallel dev server (Mac VZ)

By default `make test-integration` runs against whichever `shed-server`
binary is currently *installed* on the host (brew on Mac, deb on
Linux). A server-side-only PR — orchestrator change, lifecycle
internals, backend handler refactor — can pass that suite without ever
exercising its own code, because the installed binary is the OLD one.

The mechanism for closing this gap on Mac is a **parallel dev
shed-server** that runs alongside the brew one on a different port
(mtls on HTTPS `18443`, SSH `12222`). The brew server keeps running
undisturbed; the dev server is what the suite targets.

```sh
# One-time setup, after the first `make dev-server-up`: register the dev
# server. First contact is over SSH and enrols an mtls client certificate,
# so there is no hand-written config.yaml entry.
shed server add localhost --ssh-port 12222 --name my-server-dev

# Per dev cycle:
make dev-server-up              # launches dev server (nohup, PID file)
make test-integration-dev       # runs suite against dev server (auto-ups if needed)

# ... edit source ...
make build && make dev-server-restart
make test-integration-dev

make dev-server-down            # when done
```

The dev server's lifecycle is intentionally simple — `nohup` writing
to `~/.shed/dev/server.log` with PID tracked at
`~/.shed/dev/server.pid`. No launchd plist, no auto-restart on crash
(crashes should be visible), no survives-reboot (re-up after reboot is
one command). State-dirs are isolated under
`~/Library/Application Support/shed-dev/vz/` so `shed image prune`
from the brew server never touches dev blobs, and its identity lives in its
own `~/.shed/dev/state` (see **Coexistence** below).

The dev server's `SHED_BUILD_TOOLS_REF` is set inline to the latest
release tag so the dev binary uses release-shaped upper-template
behavior (sub-100 ms rootfs phase). `RELEASE_BUILD_TOOLS_REF`
defaults to the latest `git tag` matching `v*`; override to pin to
an older release if your source has drifted from `main`:

```sh
RELEASE_BUILD_TOOLS_REF=ghcr.io/charliek/shed-build-tools:v0.5.7 \
  make dev-server-restart
```

Lifecycle helpers:

- `make dev-server-up` — refuses to start if a dev server is already
  running (use `dev-server-restart`).
- `make dev-server-down` — graceful TERM with 5 s wait, then KILL.
  Idempotent (no-op with clear message if not running).
- `make dev-server-status` — running / reachable / log / config.
- `make dev-server-logs` — `tail -F ~/.shed/dev/server.log`.
- `make dev-server-restart` — down + up. Use this after `make build`
  to pick up a rebuilt binary.

Why this isn't a `launchd` plist: the dev server is intentionally
ephemeral. A crash should surface to the developer, not be silently
recovered. A reboot should require an explicit `make dev-server-up`,
not auto-start a possibly-stale binary. The PID-file lifecycle gives
us start / stop / restart semantics with zero Apple-specific machinery.

**Coexistence:** brew shed-server on port 8080/2222 + dev shed-server
on port 18443/12222. Both run simultaneously. Each has its own identity
directory: the brew server's is `~/.shed`, the dev server's is
`state_dir: ~/.shed/dev/state` (in `configs/server.dev-parallel.mac.yaml`),
which holds its SSH host key, TLS certificate and key, mtls client CA,
user-list upgrade marker (`users-upgrade.json`), GitHub account-id pins
(`github_pins.json`) and GitHub key cache. So no dev or test run writes the
brew server's identity, marker or pins; `SHED_DEV_STATE_DIR` does not move
it, and `fixtures/devcontrol.py` refuses (`dev_state_dir()`) to start a dev
config whose `state_dir` is missing, is `~/.shed`, or lies inside a blob
directory. The CLI's `~/.shed/known_hosts` keys by `host:port`, so each
entry's fingerprint is recorded independently.

The first `make dev-server-up` with its own `state_dir` makes a new host key,
TLS certificate and client CA (the target prints a note when a start makes a
host key). An existing `my-server-dev` entry no longer matches: remove only
that entry and its `known_hosts` line, and re-add it. Leave every other entry
alone:

```sh
shed server remove my-server-dev
ssh-keygen -R '[localhost]:12222' -f ~/.shed/known_hosts
shed server add localhost --ssh-port 12222 --name my-server-dev
```

## Validating server-side changes — parallel dev server (FC remote)

Same shape as the Mac VZ section above, but over SSH to
`$SHED_FC_HOST` (default `mini3`). The deb shed-server keeps running
undisturbed on `mini3:8080/2222`; the parallel dev FC server runs mtls on
`mini3:18443` (HTTPS) and `mini3:12222` (SSH).

```sh
# One-time setup, after the first `make dev-server-up-fc`: register the FC
# dev server (first contact is over SSH and enrols an mtls client
# certificate). An entry from when this server ran open is plain HTTP and
# does not heal itself: run `shed server remove mini3-dev` first.
shed server add mini3 --ssh-port 12222 --name mini3-dev

# Per dev cycle:
make dev-server-up-fc              # launches dev shed-server on mini3:18443
make test-integration-dev-fc       # runs suite against FC dev (auto-ups if needed)

# ... edit source ...
make build && make dev-server-restart-fc
make test-integration-dev-fc

make dev-server-down-fc            # when done
```

The FC dev server:

- Runs from `/tmp/shed-server-dev` via `sudo nohup` on the remote
  (needs root for FC's CAP_NET_ADMIN bridge/TAP operations). PID at
  `/tmp/shed-server-dev.pid`, log at `/tmp/shed-server-dev.log`.
- No systemd unit — same intentionally-ephemeral lifecycle as the
  Mac dev server. Crashes visible (not silently auto-restarted), no
  survives-reboot, re-up after reboot is one command.
- Isolated state-dirs under `/var/lib/shed-dev/firecracker/`: separate
  `images_dir`, `instance_dir`, `snapshots_dir`, `uppers_dir`,
  `socket_dir`. `shed image prune` from the deb server never touches
  dev blobs.

**FC-specific isolation:**

- **Different ports** (mtls HTTPS 18443 + SSH 12222 vs deb's 8080/2222).
- **Its own identity directory**: `state_dir: /var/lib/shed-dev/state` holds
  the dev server's SSH host key, TLS cert, mtls client CA and GitHub key cache,
  so the root dev server never writes to production's `/etc/shed`. The first
  `dev-server-up-fc` with this setting generates a new host key and TLS pin:
  remove only the stale `mini3-dev` entry and re-add it.
- **Its own nftables tables** (`shed_mini3_dev`, from the config's `name:`),
  installed only while an isolated shed exists. `make dev-server-down-fc`
  removes them with `shed-server network teardown` after stopping the server;
  the shared bridge and NAT rules are never touched.
- **Offset `vsock_base_cid: 600`** (deb default is 100). vsock
  allocation is in-memory per-server with no kernel check; two
  servers with the same base would collide on the first VM.
- **SHARED bridge + CIDR + tap_prefix** with the deb server.
  Kernel-level TAP existence check in
  `internal/firecracker/network.go:FindAvailableTAPIndex` coordinates
  cross-server. Known race window: two servers can both pick the
  same TAP index before either calls `LinkAdd`; the second call fails
  loudly with EEXIST. Diagnosable, not silent. For PR-validation
  workloads (one dev creating one shed at a time on the dev server
  while the deb server handles its own creates) this never fires.

**Assumed infrastructure** (same as the existing FC test path):

- Passwordless SSH from this host to `$SHED_FC_HOST`.
- Passwordless `sudo` for the SSH user. The recipes drive `install`,
  `cp`, `rm`, `nohup`, `tail`, `cat`, `stat`, `kill`, `ps`. The
  integration suite's existing journalctl read already requires
  sudo NOPASSWD for `journalctl`, so this is the same bar.
- The remote has FC + KVM available (which the deb shed-server
  already requires).

**Lifecycle helpers** (all mirror the Mac dev-server-* targets):

- `make dev-server-up-fc` — refuses if already running (use
  `dev-server-restart-fc`).
- `make dev-server-down-fc` — graceful TERM with 5 s wait, then
  KILL. Verifies the PID points at a `shed-server` process before
  signaling (so a stale PID file pointing at an unrelated process
  on the remote doesn't get killed). Idempotent.
- `make dev-server-status-fc` — running / reachable / log / config.
- `make dev-server-logs-fc` — `ssh -t mini3 "sudo -n tail -F
  /tmp/shed-server-dev.log"`.
- `make dev-server-restart-fc` — down + up. Use after `make build`
  to pick up a rebuilt binary on the remote.

```sh
# Pin a specific build-tools tag (default: latest git v* tag):
RELEASE_BUILD_TOOLS_REF=ghcr.io/charliek/shed-build-tools:v0.5.7 \
  make dev-server-up-fc

# Target a different remote:
SHED_FC_HOST=other-host make dev-server-up-fc
```

## Auth mode: mtls

Both parallel dev servers run `auth.mode: mtls` (client certificates issued
over the SSH `_bootstrap` channel, `RequireAndVerifyClientCert` on the HTTPS
listener): the committed `configs/server.dev-parallel.mac.yaml` and
`configs/server.dev-parallel.linux-fc.yaml` say so, and the dev targets run
them as written. One run covers everything, `test_mtls.py` and the FC-only
mtls modules included:

```sh
make dev-server-restart && make test-integration-dev          # Mac (VZ)
make dev-server-restart-fc && make test-integration-dev-fc    # Firecracker
```

**Registering the dev servers.** `shed server add` is SSH-first: it pins the
host key and enrols a client certificate over SSH before it touches HTTPS, so
it needs the dev SSH port and nothing else (the bootstrap reports the HTTPS
port):

```sh
shed server add localhost --ssh-port 12222 --name my-server-dev   # Mac
shed server add mini3 --ssh-port 12222 --name mini3-dev           # FC
```

An entry for the FC dev server from when it ran open is plain HTTP and does
not heal itself: `shed server remove mini3-dev`, then add it again. (An entry
written against a token-mode server heals itself on its next request.)

**One mode, no knob.** shed-server has two auth modes, `mtls` and `open`
(loopback only); `token`, its old spelling `secure`, and
`allow_insecure_exposure` no longer load at all. The `SHED_DEV_AUTH_MODE`
knob that used to pick a token-mode dev server is gone; a value left in the
environment makes the dev targets stop with one line saying so.

**Reconfiguring the Mac dev server.** Tests that need a different server
config go through `fixtures/devcontrol.py: dev_config()`, which restarts the
VZ dev server against the committed base merged with the test's overrides,
and always restores the base. The server's credential source bindings
(`source-bindings.json`, beside the dev server's instance directory: under
`~/Library/Application Support/shed-dev/vz/`, or `$SHED_DEV_STATE_DIR`) are
kept across that detour, because a start with another user list rewrites
them: with the server stopped, the store is moved aside (to
`source-bindings.json.itest-saved`) before the test's config starts, and put
back, with the server stopped again, before the base starts; the store the
test's server wrote is discarded. Only that file moves. A run killed in the
middle leaves the developer's store at `.itest-saved`; the next run that
restarts the Mac dev server puts it back first and never overwrites it (by
hand: stop the dev server and rename it back; a
`source-bindings.json.itest-saved-absent` marker means there was none, so
delete the store and the marker). `dev_config()` refuses, before stopping
anything, when it cannot tell where the store is. After each restart it waits on
`scripts/dev-server-probe.sh` (the same probe `make dev-server-up` polls; it
needs no credential) and then one real `GET /api/info` in the config's own
mode: plain HTTP for an open config, and for an mtls config over the pinned
HTTPS listener with a client certificate enrolled over `_bootstrap` a moment
earlier (`bootstrap_cert`). So these tests run in the default run:
`test_tls.py`, `test_ssh_auth.py`, `test_network_surface.py` and
`test_harness_selfcheck.py`'s live cases. The open-mode ones pass
`devcontrol.OPEN_MODE_OVERRIDES` (`auth.mode: open`, no `https_port`): the
committed Mac config binds loopback and keeps `http_port: 18080` for exactly
this. Config mutation stays VZ-only: an open server is loopback only, and the
FC dev server runs on another host.

**Certificates of a chosen scope.** `bootstrap_cert(server, scope, dir)`
enrols a fresh P-256 key over `_bootstrap` the way every client does and
returns the certificate, its key and the server's TLS pin;
`fixtures/tlsclient.py: pinned_request` drives the HTTPS API with it, pinned
by fingerprint. `test_http_auth.py` (scope enforcement), `test_cred_bus.py`
(a forged `/respond` is dropped) and `test_bootstrap.py` (an off-list key
gets no certificate) use them against the running server without
reconfiguring it; the first two run on either dev server.

**Detection.** `test_mtls.py` cannot probe `GET /api/info` unauthenticated to
find out whether a server is in mtls mode — under mtls that endpoint is
unreachable full stop (the TLS listener refuses the handshake itself before
any HTTP request is even read, `RequireAndVerifyClientCert`), which is
precisely what `test_bare_tls_probe_without_client_cert_fails_before_http`
asserts. Both dev servers run mtls, so the module needs no gate; individual
tests assert against the *client entry's* cached `auth_mode` in
`~/.shed/config.yaml` (`internal/config/client.go: ServerEntry.AuthMode`) as
their real pass/fail signal. `LocalServer.server_version()` reads
`/api/info` with the entry's own client certificate
(`fixtures/server.py: client_cert_pair`), so the released-version gate works
against an mtls server too.

## An open server's CLI entry (`test_harness_selfcheck.py`)

`test_dev_config_open_mode_cli_entry` checks the two entry modes a v0.16
client holds (plan 047): `shed server add` against an open server writes
`auth_mode: open`, `list --json` and `console` work through that entry, and an
mtls entry a v0.15 CLI saved is used unchanged beside it. It runs the `shed`
on `PATH` with a `HOME` of its own, so it never writes your `~/.shed`. It is
opt-in, like the suite's other cases that need a particular server: with any
of the variables below unset it skips, naming every one that is missing.

| Variable | Names |
|---|---|
| `SHED_OPEN_HTTP_PORT` | The open server's plain HTTP port (a positive number). |
| `SHED_OPEN_SSH_PORT` | Its SSH port (a dev server's is not 2222). |
| `SHED_OPEN_SHED` | A shed on that server that is running, for `console`. |
| `SHED_V015_MTLS_SERVER` | An entry in your `~/.shed/config.yaml` that a v0.15 CLI wrote for an mtls server, holding a certificate that has not expired. The case copies the config, `known_hosts` and that entry's credential directory into its own `HOME` (your files are only read), uses the entry there, and checks its endpoint, pin, host, SSH port, user and identity file are unchanged. |
| `SHED_OPEN_HOST` | Optional: the open server's host (default `localhost`). |
| `SSH_AUTH_SOCK` | An ssh agent holding a key the open server's SSH accepts: the CLI's `ssh` reaches the server through it, since the case's `HOME` has no keys. |

Setting it up:

1. **An open server on loopback.** Start a shed-server with `auth.mode: open`
   bound to loopback, on ports of its own: for example the Mac dev server
   with `devcontrol.OPEN_MODE_OVERRIDES` (`auth.mode: open`, no
   `https_port`; it keeps `http_port: 18080` and SSH `12222`), or a
   `bin/shed-server` with a config of its own on Linux. Never point the case
   at an installed server's ports.
2. **A running shed on it.** Add the server under a throwaway name
   (`shed server add localhost --port 18080 --ssh-port 12222 --name open-setup`),
   then `shed -s open-setup create open-itest`, and leave it running.
3. **A v0.15-written mtls entry.** Use an entry for an mtls server that a
   v0.15 `shed` added (before this machine's CLI was upgraded), such as a dev
   server's. Run any command with it once so its certificate is current: the
   case skips an entry whose certificate has expired.
4. Run it:

```bash
SHED_OPEN_HTTP_PORT=18080 SHED_OPEN_SSH_PORT=12222 SHED_OPEN_SHED=open-itest \
  SHED_V015_MTLS_SERVER=my-server-dev \
  uv run pytest test_harness_selfcheck.py -k open_mode_cli_entry -v
```

## Named users (`auth.users`)

A server with a user list gives every key to one named user; each user sees
and enters only their own sheds, and an admin may list, stop and delete any
shed but not enter another user's. The users cases drive one dev server as
several people at once, none of them with the developer's own key.

**The identities** (`fixtures/identity.py`). Keys are generated once under
`$SHED_ITEST_USERS_DIR` (default `~/.shed/dev/itest-users`, outside the
repo), because the server must be started with their public halves:

| Server user | Key | Role in the tests |
|---|---|---|
| `itest-alice` | `itest-alice/id_ed25519` | user A |
| `itest-alice` | `itest-alice/script_ed25519` (`script: true`) | user A's script key |
| `itest-bob` | `itest-bob/id_ed25519` | user B |
| `itest-bob` | `itest-bob/expired_ed25519` (`expires: 2000-01-01`) | an expired key |
| `itest-admin` | `itest-admin/id_ed25519` (`admin: true`) | an admin |
| `dev` | the config's own `auth.ssh` key sources | the developer, an admin |

Config load refuses `auth.ssh` key sources beside `auth.users`, so the user
list moves them under the admin user `dev`: the developer's entry, its
certificate and `dev_config()`'s readiness check keep working, as `dev`.

Each identity gets its own `$HOME` at `$SHED_ITEST_USERS_DIR/<user>/home-<entry>`
(its own `~/.shed/config.yaml`, client certificate and pinned `known_hosts`;
created per run, removed at teardown; the keys stay) and enrols with
`shed server add <host> --ssh-port <port> --name <entry> --trust-on-first-use`
under the developer's entry name. An `ssh` shim first on its `PATH` runs the
system ssh with `-F /dev/null -i <key> -o IdentitiesOnly=yes -o
IdentityAgent=none` and no `SSH_AUTH_SOCK`: the CLI runs ssh with no `-i`, so
without it the developer's agent or `~/.ssh/config` would offer the
developer's key first and a refusal could pass as the wrong person. Because
the shim drops `~/.ssh/config`, the dev entry's host must resolve without it
(an identity skips with that reason otherwise). `sftp` and `scp` run through
the shim with `-S`.

**Starting a server with the user list.**

From the repository root:

```sh
make dev-itest-users                       # generate the keys (idempotent)
(cd tests/integration && uv run python -m fixtures.identity users-yaml)   # print the itest users

# Any base config (adds the users, moves auth.ssh's sources under `dev`):
scripts/render-dev-config.sh <base.yaml> <out.yaml> --users ~/.shed/dev/itest-users [--state-dir DIR]

# The dev targets do it with SHED_DEV_USERS=itest, and tell the suite:
SHED_DEV_USERS=itest make dev-server-restart-fc && SHED_DEV_USERS=itest make test-integration-dev-fc
```

The remote dev server takes no user list (it refuses `SHED_DEV_USERS=itest`):
its people come from the account service it is enrolled with, so the itest
people are listed there (see [Cloud sheds from the account service](#cloud-sheds-from-the-account-service-test_remote_computepy)).

**Which server each backend uses** (`users_env` in `conftest.py`):

| Backend | Server | Needs |
|---|---|---|
| `[vz]` | the Mac dev server | nothing: the module restarts it with the user list through `dev_config()` and restores the committed base afterwards (always: other modules' `dev_config()` calls restore the base too, so a list the server was started with would be gone by then). The developer's credential source bindings are kept aside for the detour and put back (see "Reconfiguring the Mac dev server" above) |
| `[fc]` | `$SHED_FC_DEV_SERVER` | the server STARTED with the user list and `SHED_ITEST_USERS=fc`; skips saying so otherwise |
| `[remote]` | `$SHED_REMOTE_SERVER` | the itest people on its account service's list (its users come from `auth.directory`; no `SHED_ITEST_USERS`) |

To run only the users cases against an FC dev server started by hand (for
example from a config rendered with `--users`):

```sh
cd tests/integration && PATH="$PWD/../../bin:$PATH" \
  SHED_VZ_SERVER= SHED_VZ_DEV_SERVER= SHED_REMOTE_SERVER= \
  SHED_FC_HOST=<host> SHED_FC_DEV_SERVER=<entry>-dev SHED_FC_DEV_LOG_PATH=<remote log> \
  SHED_FC_DEV_BIN_PATH=<remote binary> SHED_FC_DEV_CONFIG=<remote config> \
  SHED_ITEST_USERS=fc \
  uv run pytest -v -rs test_users.py test_service_client.py
```

> **The upgrade cases change the Mac dev server for good.** On the Mac dev
> server, `test_users_upgrade.py` makes every shed that has no user belong
> to the user `dev`, permanently: not only its own sheds, every shed made
> there before a user list. (On the committed base, with no user list, those
> sheds stay reachable as before.)

| Module | Covers | Where it runs |
|---|---|---|
| `test_users.py` | Each user lists and sees only their own sheds (`shed list`, `/api/overview`), an admin sees all with their users; another user's shed is 404 on every API route and refused for a session, `shed exec`, sftp, scp and a forwarded port, and a stopped one is not woken; a taken name is one 409 for everyone, naming nobody; an admin may view, stop and delete another user's shed and is refused entry with the message; a non-admin is refused `local_dir`, server mounts, an image that is not an alias and the image store; snapshots belong to their user (and the owner can make a shed from one, a third VM, local backends only); a script key cannot take the credentials scope; an expired key opens nothing; a bus request from a user's shed reaches only that user's listener and only that user may answer it (a synthetic listener, `fixtures/busclient.py`); `shed assign` refuses a non-admin, an unknown user and an assigned shed. Each refusal is checked against the server's own words or code, beside the same user doing the same thing to their own shed | `[vz]` (macOS only), `[fc]`; on `[remote]` only the ownership cases (one shed per user, two VMs): listing, the API 404s, session and exec refusals, the 409, the admin's refusal to enter, and the admin's stop and delete. The rest are `local_vm_only` there. |
| `test_users_upgrade.py` | Sheds made before a user list: with one user they become that user's at start; cutting a list from two users to one later hands out nothing (the one-time marker); with several users an admin assigns one with `shed assign`, a shed carrying server mounts is refused (409 `SHED_HOST_RESOURCES`), the user can then enter it and the admin no longer can; a key taken off the list opens nothing new | `[vz]` on macOS only (it skips on any other host before a fixture runs): it restarts the server with other configs, which the suite can do only to the Mac dev server. Each case checks that its target is a dev server before it creates anything. The one-user restart gives every shed on the Mac dev server that has no user to `dev`, the developer, permanently (see the note above). Skips under `SHED_ITEST_SOURCE=directory`. |
| `test_cred_bus.py::test_a_user_list_outside_its_rules_hard_fails` | A user list with an open server, or beside `auth.ssh` key sources, refuses to start (`run_preflight`, no running server) | Marked `vz` like the other preflight cases (they start `bin/shed-server` from the Mac dev config) |
| `test_service_client.py::test_users_and_the_client_do_not_reach_each_others_sheds` | A user cannot see or enter a service client's shed, an admin can enter it, and the client cannot see the user's shed | `[fc]` with `SHED_ITEST_USERS=fc` (or, under `SHED_ITEST_SOURCE=directory`, a server that says its users come from the directory) |
| `test_source_pin.py` | The pin: one machine per user answers credential requests (see [The pin](#the-pin-test_source_pinpy)) | `[vz]` (macOS only), `[fc]`; the whole module skips on `[remote]` |

Clean-up in these modules is checked: a shed is deleted by its owner, then
by the developer (`dev`, an admin) if it is still there, and must then be
shown gone (`LocalServer.ensure_deleted`); a snapshot likewise, by its owner
and then the admin. One that cannot be shown gone fails the teardown with
its name and server (on `[remote]` it may be a billed VM). Certificates
enrolled during a case are removed when the case ends.

Not covered live: the server's `env_file` reaching only admins' sheds (it
only feeds a `--repo` clone's environment, which a test cannot observe
without a private repository; the unit tests in `internal/backend`,
`internal/api`, `internal/config` and `internal/vmutil` cover it).

**The same users from an account service** (`SHED_ITEST_SOURCE=directory`).
`test_users.py` can run against a server whose users come from the directory
(`auth.directory`) instead of `auth.users`, the account service being the
in-tree reference server (`make directory-ref`). The run starts both:

```sh
make build directory-ref
mkdir -m 0700 /path/to/control                      # the reference server's control directory
bin/test/shed-directory-ref --control /path/to/control   # prints "listening on http://127.0.0.1:<port>"
(cd tests/integration && uv run python -m fixtures.identity render-directory \
    http://127.0.0.1:<port> /path/to/control/users.json --admin-key-file ~/.ssh/id_ed25519.pub)
# put the printed auth block in the dev server's config in place of its auth
# block, add "<server name> <code>" to /path/to/control/codes, then enrol
# (the code on standard input, never an argument) and start the server:
bin/shed-server --config <config> directory enroll --name <server name> < <0600 file holding the code>
```

`render-directory` prints the server's `auth` block (one local admin,
`localadmin`, holding its own itest key and each `--admin-key-file`, which
makes the developer's CLI entry a local admin for clean-up; the directory at
the URL, plain HTTP allowed only to loopback; `refresh: 1m`, `trust: 2m`
unless `--refresh`/`--trust` say otherwise) and writes the reference
server's `users.json` (the three itest users, less the script and expired
keys a list never carries; each key file must hold exactly one public key:
a private key file, several lines or an upper-case URL scheme or host is
refused with a message). With `SHED_ITEST_SOURCE=directory`, `users_env`
reconfigures no server and asks for no `SHED_ITEST_USERS`; the developer's
entry first asks the server itself (`shed --json users status`) and fails
the run unless its users come from the directory, then runs `shed users
refresh` (so no identity's first login waits on the unknown-key pull, at
most one a minute). Every `test_users.py` case runs except
`test_a_script_key_never_holds_the_credentials_scope` and
`test_an_expired_key_opens_nothing`, which skip saying why
(`@pytest.mark.not_under_directory_source`).

The variable changes only callers that follow it: `users_environment` takes
its source from its caller (`config` unless told otherwise) and refuses
`reconfigure=True` with the directory source.
`test_users_upgrade.py` restarts the Mac dev server with its own
`auth.users` configs, which would replace the run's directory config, so it
skips under the directory source; `test_service_client.py`'s users fixture
follows the source the way `users_env` does (the `SHED_ITEST_USERS` gate
under `config`, the server's own answer under `directory`).

## Users from an account service (`test_directory.py`)

The suite's one **self-managed** module: it starts and stops its own servers,
so it never runs against an installed or dev server. Linux only.

```sh
make test-integration-directory                         # the whole module, about five minutes
make test-integration-directory PYTEST_ARGS="-k rates"  # one case
```

The target builds `bin/`, the directory contract's reference server
(`bin/test/shed-directory-ref`) and the provision contract's reference
source, then runs `test_directory.py` (and `test_delivery_hosted.py`'s local
cases) with `bin/`
first on `PATH`, `SHED_DIRECTORY_ITEST=1`, `SHED_BIN_DIR` and every other
server variable of the suite set empty. Under any other target the module
skips, saying to run `make test-integration-directory`. Not in CI; its
helpers' unit tests are (`test_fixture_units.py`).

**Each case's world** (`fixtures/directory.py`), in one fresh temporary
folder, all of it stopped and removed when the case ends, pass or fail:

- the reference server on a loopback port the kernel picks, reading a
  control directory the case writes (`users.json`, `codes`, `outage`);
- `bin/shed-server` on the remote backend's test drivers (`provider: fake`,
  `transport: local`: no root, no cloud VM), mtls, an explicit `state_dir`,
  ports the kernel picks on `127.0.0.1` (never one other work on the machine
  holds), its own `HOME` and `TMPDIR`, `auth.directory` at the reference
  server with `allow_plain_http`, `refresh: 1m` and `trust: 2m` (the
  shortest the config allows), and one local admin, `localadmin` (the
  reference server never serves a reserved name such as `admin`);
- `shed-server directory enroll` with the code on standard input;
- identities with their own `HOME` and `ssh` shim (`fixtures/identity.py`),
  never the developer's `~/.shed`. The shim offers one key; for the entry
  cases, a person's shim offers instead every key of an `ssh-agent` the
  world starts on a socket in its folder, in the order the keys were added,
  and no key file (an `IdentityFile` that does not exist keeps ssh from
  adding the default key files of the account running the tests). That shim
  adds nothing else: every other ssh option is the CLI's to set, and it
  records the arguments of each run, which a case checks;
- for the entry refused before any request, two counting TCP relays of the
  test on loopback, one in front of the server's SSH port and one in front
  of its HTTPS port, which the entry is added through: every connection the
  CLI makes for it is an accept the case counts.

A "shed" there is a `shed-agent` on this host, run by the server as the user
running the tests: the cases assert that a session opens, runs, closes or is
refused, never the guest user or its directories, and run only `echo` and
`cat` in one. A held connection is a real OpenSSH control master; channels
through it never fall back to a new connection.

An API refusal counts only when it is the server's own: an HTTP 401 or 403
with its error code, or its `bad_certificate` alert at the TLS handshake (a
TLS 1.2 handshake, so the alert cannot race the request), and the local
admin's next request is answered. A request with no answer (no connection, a
reset, a timeout, another TLS error) fails the case, so a server that went
down cannot pass as one that refused.

Clean-up stops, besides the processes the fixture started, every process of
the user whose command line names a path inside the world's folder (an agent
that outlived the server, whether or not the server is still running), and
whatever runs below each. Such a process is pinned by its pid and start time,
checked again just before each signal, and signalled through a pidfd, so a
reused pid is never signalled; one that has gone already is not an error.

| Case | Shows |
|---|---|
| `test_end_to_end_flow` | enrolment (private state; neither the code nor a private key in any file of the world but the ones meant for them, every log included); a new person logs in over SSH through the unknown-key pull and over the API; an admin flip and a demotion with the same certificate; a removal plus `shed users refresh` closes their held connection and refuses SSH and the API; added back, a good pull; the service out: the kept copy carries them across a restart; the trust time, computed by the case from the last good pull plus `trust`: the person is admitted (an API request and a new channel) shortly before it, then their held connection closes, only the local admin remains and the kept copy is gone (this server's choice: a restart has none); a restart that leaves too little trust time starts a new one first. The service back: the local admin's refresh restores the list. The local admin and `shed users status` at every step |
| `test_a_list_entry_named_like_the_local_admin_is_skipped` | the entry skipped (status, log), the local admin unchanged, its key not added |
| `test_a_list_entry_holding_the_local_admins_key_is_skipped` | an entry with another name that lists the local admin's key skipped whole (status with its reason, log), the local admin still logs in with that key (SSH, a certificate naming it, the API) |
| `test_a_key_moved_between_two_people_with_a_held_connection` | a new channel on the old connection refused, the connection kept; the first person's certificate, answered before the move, refused after it; a new connection is the second person's; every token request the server made named the scope `directory:read` and nothing else (the reference server's log) |
| `test_the_unknown_key_rates` | a second unknown key in the same minute refused at once, with no pull; in after a refresh |
| `test_an_unknown_key_as_a_name_that_is_no_shed_asks_no_pull` | a listed key the server does not know yet, offered as a shed name no shed has: refused at once, no pull asked (a smoke test; the Go tests hold the rule) |
| `test_an_unknown_key_as_an_existing_sheds_name_is_refused_then_let_in` | the same key as an existing shed's name: refused at once, a background pull on the shed-name slot, a retry let in |
| `test_an_unbound_certificate_is_refused` | a certificate made with the CA in the state directory that names no user is refused, the same one naming the user accepted before and after |
| `test_a_session_inside_a_shed_is_closed_when_its_person_is_removed` | the session closed, a new one refused, the shed still theirs for an admin |
| `test_a_session_inside_a_shed_across_a_key_move` | the open session survives, a new one is refused, the person's CLI certificate (answered before the move) is refused, the key's new owner may not enter |
| `test_an_entry_offering_two_users_keys_is_refused_while_the_list_is_out_of_force` | an agent offering pat's key, then the local admin's: the entry enrols as pat; the service out and the trust time ended, a command through it exits 1 with the user-change refusal, `shed server list` shows it `refused` (the message once), and nothing under `~/.shed` changes (every entry: its type, mode, bytes or link target); the service back and refreshed, the entry works as pat again with the certificate it holds |
| `test_a_refetch_makes_the_entry_another_user_only_when_asked` | the same agent, pat out of the list: `shed server update --refetch` is refused (nothing the CLI keeps changes); with `--allow-user-change` the entry becomes the local admin and says so |
| `test_an_entry_whose_user_line_was_removed_is_refused_before_any_request` | the entry added through the two relays, which see its ssh and its requests; `user` removed from the entry by hand: a command and the listing are refused, neither relay accepts a connection and nothing under `~/.shed` changes; `shed server update --refetch` restores it (`User: pat`, its ssh through the relay) and keeps the entry's own HTTPS port (the check goes through the HTTPS relay) |
| `test_one_host_name_two_entries_two_users` | the guide's backup-admin recipe: with the agent offering pat's key, `shed server add --identity-file` with the local admin's key enrols the local admin (its ssh carries `-i <that key>`, `IdentitiesOnly=yes`, `ControlMaster=no` and `ControlPath=none`), and a second entry for the same host with no key enrols pat (its ssh carries no `-i`); each acts as its user, pat's `shed users status` refused with the CLI's forbidden message |
| `test_the_shed_record_and_the_server_info_on_the_remote_backend` | a shed made with `--network isolated` reports `mounts` `{"mode":"selected"}`, `isolation` `topology` and `arch`; an open one `isolation` `none`, in the get and the list; `/api/info` carries the nine `exec` members, `guest_arch` and the `exec_limits` and `uniform_shed_record` tokens |

An unknown key offered as `_bootstrap` pulls at most once a minute (and not
while a retry wait is pending); offered as an existing shed's name, at most
once every 5 minutes, on a slot of its own; under any other name, never. So
each case's first unknown login is the first of its minute, or
the local admin runs `shed users refresh` before a person's first login when
the case is not about that path.

## The pin (`test_source_pin.py`)

A server sends each user's credential requests to one machine of that user,
its credential source: the first machine to connect is bound, any other
machine of the user is refused (403 `SOURCE_NOT_BOUND`, naming the bound
one), and the user or an admin moves the binding with `shed source use`.
`test_source_pin.py` drives this on a dev server with the itest user list
through synthetic machines (`fixtures/busclient.py: FakeMachine`): a test
identity's credentials certificate plus a machine id and name, subscribing
and answering as a bus listener does. No real listener runs (the desktop's
credential broker was retired in plan 039).

Under the directory source (`SHED_ITEST_SOURCE=directory`) alice, bob and
the admin are people of the account service's, on a server whose machines
are its own: no machine of theirs is bound by connecting (plan 042). The
helpers set a person's binding up the way the server allows:
`busclient.ensure_source` presents the machine, expects 409
`SOURCE_IS_SERVICE` (the machine is now remembered), then binds it with
`POST /api/sources/use`; `ensure_known` presents a machine of a person with
no binding (presenting only remembers it). A person is told from the
sources document (it carries `machine_source`), never from the identity.
The helpers read back what the server did: after a person's 409 the
machine is listed and nothing is bound; after a person's unbind
`forgotten_machines` is 0 and every machine is still listed. Once bound, a
person is held to the pin exactly as a local user, so the cases run as
written, with three differences by the source: the admin's read of a user
the server does not know is the account service's document for that name
there (every name but a local admin's is the service's), not a 400; the
developer's own entry is the local admin `localadmin`; and the script-key
case skips (a list never marks a key script). `test_users.py`'s bus case
binds each person and clears their bindings again when it ends.

| Case | Shows |
|---|---|
| `test_the_server_advertises_the_pin` | `GET /api/info` lists `source_binding` |
| `test_one_machine_is_the_source_and_another_is_refused_by_name` | alice's machine A subscribes; her machine B, same certificate, gets 403 `SOURCE_NOT_BOUND` with `source` naming A (never 401 or a bare 409), and the refusal changes nothing |
| `test_a_subscribe_or_answer_without_a_machine_id_is_refused` | a subscribe with no machine headers, no name or a malformed id: 403 `SOURCE_MACHINE_ID_REQUIRED` that says to install the desktop app and names no version; with the headers it is admitted. Then a real request from alice's shed pending on A: A's answer with no headers, or a malformed id, is refused the same way, and A's proper answer to the same request is accepted and reaches the shed |
| `test_the_source_subscribing_twice_is_refused_as_a_duplicate` | A subscribing twice to one request type is 409 `SOURCE_DUPLICATE_STREAM`; the first stream is still the one registered and still delivers a request |
| `test_a_request_reaches_only_the_source` | a request from alice's shed reaches A; B's answer is refused naming A; bob's machine, subscribed to the same request type, receives nothing and its answer is refused; A's answer reaches the shed |
| `test_moving_the_source_ends_the_old_stream_and_drops_its_requests` | with a request pending on A, `shed source use -- <B>`: A's stream ends, A's late answer and next subscribe are refused naming B, B receives the next request and never the pending one. The case's request is a raw POST to the in-VM agent's port, which waits its full lifetime (30 s) and ends in the guest's timeout (checked after B's stream shows it still delivers); a real client in the shed, such as `ssh` through the guest's SSH agent, sees `agent refused operation` after about 3 s instead, because the guest helper waits only `sdk.DefaultBusTimeout` for an answer. Nothing fails back: with B disconnected, A is still refused naming B and the binding and its generation are unchanged; B, reconnected, answers again |
| `test_shed_source_as_the_user` | `shed source ls`, `status` and `use` as alice, text and `--json`; `use` by name after `--`, by an 8-digit id prefix, and `--json` by full id (a real move, checked through the API with its generation); "already the source"; a machine that is not hers is refused and nothing changes |
| `test_an_admin_reads_and_moves_another_users_source` | the admin's `--user itest-alice` on `ls`, `status` and `use`; the binding records `admin itest-admin`; only alice's machines can be chosen (bob's is 404 `SOURCE_MACHINE_NOT_FOUND`); an unknown user is 400 with `auth.users`, and with the directory source the account service's document for that name |
| `test_another_user_and_a_machine_cannot_read_or_move_a_source` | bob naming alice gets one fixed 403, the same as for a user that does not exist; a credentials certificate cannot reach the routes (control scope); nothing moved. Control: alice's own key moves her source to B and back, each read back with a new generation |
| `test_a_script_key_cannot_read_or_move_a_source` | alice's script key is refused both routes while the same certificate reaches a control route; nothing moved. Skips under the directory source (a list never marks a key script) |
| `test_the_developers_own_source_is_readable` | on the developer's own entry (`shed_server_dev`, with or without a user list): the feature, `GET /api/sources` and `shed source status` read. Read only |

**What it needs.** The same as the users cases (see [Named users](#named-users-authusers)):
`[vz]` restarts the Mac dev server with the user list itself; `[fc]` needs
the FC dev server STARTED with the itest user list and `SHED_ITEST_USERS=fc`,
and skips saying so otherwise. The server must be built from a tree with the
pin (shed-server 0.10.0), and the `shed` first on `PATH` must have `shed
source` (the module fails at once, saying so, when it does not: put the
repository's `bin/` first). The whole module skips on `[remote]`, whose
sheds carry no helper requests. It creates one shed per backend (alice's,
image `base`), and the request cases take up to about 40 s each (the guest
gives up on a request after 30 s, and silence is only trusted after a
keepalive, which comes every 25 s).

Run only these cases against an FC dev server started by hand with the user
list:

```sh
cd tests/integration && PATH="$PWD/../../bin:$PATH" \
  SHED_VZ_SERVER= SHED_VZ_DEV_SERVER= SHED_REMOTE_SERVER= \
  SHED_FC_HOST=<host> SHED_FC_SERVER=<entry>-dev SHED_FC_DEV_SERVER=<entry>-dev \
  SHED_FC_LOG_PATH=<remote log> SHED_FC_DEV_LOG_PATH=<remote log> \
  SHED_FC_DEV_BIN_PATH=<remote binary> SHED_FC_DEV_CONFIG=<remote config> \
  SHED_ITEST_USERS=fc \
  uv run pytest -v -rs test_source_pin.py
```

**State it meets and leaves.** A server keeps its bindings in its state
directory, across restarts, so a second run (or a run after `test_users.py`)
starts with bindings in place. No case assumes a fresh server: each moves the
binding to where it needs it (`busclient.ensure_source`, through `GET
/api/sources` and `POST /api/sources/use`), and the cases run in any order.
The cases bind and move only the throwaway itest users, never the
developer's own user, whose real desktop app may be the source on that server
(the developer's entry is only read). A correct server may answer `GET
/api/sources` with 503 `SOURCE_BUSY` for a moment, and a set-up subscribe
with 429 `SOURCE_RATE_LIMITED`: the helpers and the `shed source` wrappers
wait those out a bounded number of times, honouring `Retry-After`, and then
fail saying so.

When the module ends, every stream is closed, alice's shed is deleted and
shown gone, the certificates it enrolled are removed, and each itest user's
source is again their default machine (`itest-itest-alice`,
`itest-itest-bob`). Each user is put back on their own as soon as their
certificate exists, so a set-up that fails part-way still repairs what it
can; the teardown fails, naming the user, when it cannot. `test_users.py`'s
bus case does not depend on this: it sets each identity's source to the
machine it subscribes as (`ensure_source`), so the two modules run in either
order from any state, a run killed in the middle of a move included. On a
server that had no binding for a user, the module leaves one (its default
machine, bound by its first connect), as `test_users.py` does. Under the
directory source a person is left with the account service answering
(`busclient.rest_source`: their binding cleared, their machines kept).

**On `[vz]`** `users_env` restarts the Mac dev server with the user list for
the module and restores the committed base afterwards (`dev_config()`), so
what the server keeps differs:

- preserved: the developer's own bindings. The store is moved aside, with
  the server stopped, before the user-list server starts, and put back, with
  the server stopped again, before the base starts (see "Reconfiguring the
  Mac dev server"). Without that, the user-list start would drop the
  developer's binding (the implicit user's) and the base start would drop
  every named user's, so whichever real machine connected first would
  become the source.
- not preserved: everything the itest users get in the user-list server's
  store (their bindings and machine records) is discarded with it, so each
  `[vz]` run starts them afresh.
- not preserved either, as documented under `test_users_upgrade.py`: sheds
  with no user that a one-user start hands to `dev`.

**Elsewhere** (`[fc]`, a server started with the list) the machines the cases
introduce stay in the server's list of each user's machines: there is no
route to forget one. They are three, with obvious test
names: `itest-itest-alice` and `itest-itest-alice-b` (alice), and
`itest-itest-bob` (bob); `test_users.py` adds `itest-itest-admin`. Keeping
the number of new machine ids small also keeps a run inside the server's
per-user admission limit (8 admissions that write its store, then one every
15 s): a run against a server that already knows them writes nothing.

## Provisioning by delivery (`test_delivery.py`)

At create and at `shed provision`, shed-server asks the shed user's credential
source for a bundle of files and environment values and writes it in two
stages around the clone (plan 039; `tests/provision-contract/v3/CONTRACT.md`).
`test_delivery.py` plays alice's machine with the contract's reference source
(`make provision-ref`), a subprocess in a throwaway HOME with a throwaway
credentials certificate, on loopback to the server under test (an `ssh -L`
forward when the server is on another host). The module first makes that
machine alice's source (`ensure_source`) and puts her default machine back at
the end (`rest_source`; under the directory source, where alice is a person,
the account service answers for her again instead). Under the directory
source the no-source case clears itest-admin's binding, tells the reference
account service to answer `NO_SOURCE` for them, and asserts the create asked
it once (it needs `SHED_ITEST_DIRECTORY_CONTROL` and
`SHED_ITEST_DIRECTORY_LOG`, and skips without them).

It runs on `users_env` (a dev server with the itest user list, as the users
cases do) and needs `bin/` first on PATH. The cases that need the new agent
skip unless `SHED_IMAGE_HAS_DELIVERY` lists the backend; the `image_too_old`
case runs only where it does not (or with `SHED_DELIVERY_OLD_IMAGE`). On
`[remote]` only the core cases run (a create with a canned bundle, an offline
create finished by `shed provision`, and the sweep): two cloud VMs, one after
the other, each deleted. The service client's shed is `[fc]` only. Every case
is listed in the module's docstring.

The sentinel sweep reads the dev server's log (the usual log variables), its
audit log and its state directories (the variables in the table above); each
read has a positive control, so a sweep of the wrong file fails instead of
passing.

    cd tests/integration && uv run pytest -v -rs test_delivery.py

## The account service as a credential source (`test_delivery_hosted.py`)

On a server whose users come from an account service, a directory user's
credentials come from the service (the provision contract's hosted source,
`POST /v1/deliveries`); a local admin keeps the machine they pinned (plan
040). Where the server's machines are its own (Firecracker, VZ) a person may
choose a machine of theirs with `shed source use`, which then answers
instead of the service, until `shed source unbind` (plan 042); on the
remote backend the service answers and nothing else can. The account service is the directory contract's
reference server, told what to answer through its control directory
(`fixtures/directory.py: DeliveriesControl`): `deliveries.json` (per person:
canned items and gate credentials, `NO_SOURCE`, or a failure mode),
`no-deliveries` (the servers that may not ask) and `outage`. It logs one
`delivery call` line per call, which the cases count with its token-request
lines, and one `delivery request reason=<reason> shed=<id>` line per request
it parses (`DeliveriesControl.requests`).

The module has two halves, split by whether a case writes into a shed:

- **Cases 2, 5 and 7 write nothing** and run in the self-managed harness of
  `test_directory.py` (`make test-integration-directory`, which now also
  builds the reference source; only this module:
  `make test-integration-directory DIRECTORY_ITEST_FILES=test_delivery_hosted.py`,
  about three minutes). There a shed is a `shed-agent` on this host whose
  `apply-items` would write into the home of the user running the tests, so
  the harness refuses to serve anything the server could accept. `NO_SOURCE`,
  a server refused at the token request and at the call, the five-minute
  memory and `shed users refresh` clearing it; who is asked as a name moves
  between the local admins and the directory (the binding removed at start,
  every source, delivery-stream and listener route `409 SOURCE_IS_SERVICE`,
  for the user and for an admin naming them), a create whose caller left,
  the routes after the trust time ended; a service client's and another
  user's shed asking nothing, and a script key on a local admin refused at
  config load. `409 SHED_ORIGIN_CHANGED` for a shed made before a move is
  not here: the harness's fake provider loses its instances at the restart
  that moves the name. The harness's backend is remote, so case 5 is also
  plan 042's case 7: there `use`, unbind and the stream are refused and
  nothing is remembered.
- **Cases 1, 3, 4, 6 and 8 write into a VM** and run on real backends only,
  on `users_env` under `SHED_ITEST_SOURCE=directory`, with
  `SHED_ITEST_DIRECTORY_CONTROL` and `SHED_ITEST_DIRECTORY_LOG` naming the
  run's reference server and `SHED_IMAGE_HAS_DELIVERY` listing the backend;
  otherwise they skip saying what to set. The reference server runs on the
  host that runs pytest; a server on another host reaches it on its own
  loopback through `ssh -R` (plain HTTP to a directory is loopback only).
  Case 8 also needs `SHED_HOSTED_V011_SHED`. On `[remote]` only case 1, the
  create and the healthy provision of case 3, and the sweep run (two VMs).
  The sweep reads the same server files as `test_delivery.py`'s (the
  variables above).
- **Plan 042's cases 2 to 6, a person's own machine**, run with the writing
  cases, on `[fc]` and `[vz]` only (they skip on `[remote]`). alice's
  machine is the provision contract's reference source (`make
  provision-ref`), with machine ids new for each run (two more machines in
  alice's list per run; the server keeps at most 32 per user). A machine
  never seen has its stream refused 409 `SOURCE_IS_SERVICE` and is
  remembered (`source-bindings.json`, read from the server's state
  directories, holds it with no binding; this case creates no shed and
  needs no image gate); after `shed source use` a create and a provision
  are answered by it and the service gets no call; stopped, it is
  `source_offline` with no call at the service; after `shed source unbind`
  every machine is still listed with its `first_seen`, and the service
  answers again; with `SHED_ITEST_SERVER_RESTART` set, the choice survives
  a restart shown by a new pid or start time of the process serving the server's HTTPS port (read over SSH on an FC host), at the same generation (unset,
  that case skips before any fixture runs). The hook must restart the same
  server with the same directory config, state directories and ports, or
  the case no longer tests the same person and binding: the standard
  `make dev-server-restart-fc` uploads the committed config (or its
  `auth.users` rendering), not a hand-rendered directory auth block, so it
  does not preserve that setup by default. Each "no call" has a control in
  the same case, a hosted create or provision that moved the counters by
  one. Each case starts and ends with the service answering for alice, and
  so does the module (earlier modules leave a machine of hers bound). Plan
  042's case 1 is case 1 above.

Every case is listed in the module's docstring. With the server's choice of
source forced to local, case 1 would fail; there is no switch for that in
the server, and the Go test in `internal/delivery` that forces it is the
negative control.

    cd tests/integration && SHED_ITEST_SOURCE=directory \
      SHED_ITEST_DIRECTORY_CONTROL=/path/to/control SHED_ITEST_DIRECTORY_LOG=/path/to/ref.err \
      SHED_IMAGE_HAS_DELIVERY=fc uv run pytest -v -rs test_delivery_hosted.py

## Remote backend (cloud sheds)

A server with `default_backend: remote` runs each shed as a cloud VM. The
`[remote]` cases run against it only when `SHED_REMOTE_SERVER` names its
`~/.shed/config.yaml` entry, which `make test-integration-remote` does:

```sh
make dev-server-up-remote           # once; see docs/development/remote-backend.md
make test-integration-remote        # every [remote] case; vz/fc variables set empty
make test-integration-remote PYTEST_ARGS="test_remote_refusals.py"   # no VMs
```

**Every case that creates a shed creates a billed VM.** The target is manual
only: CI and `make test-integration` never set the variable. A full run
creates about 25 VMs, one after another, each up for a minute or two, never more than
`remote.limits.max_running` at once, and takes about 42 minutes (measured: 24
VMs, about 90 s a case, most of it the create and the delete, which waits for
the VM to go). Check nothing is left afterwards with
`shed -s remote-dev list`.

| Runs on `[remote]` | Skips on `[remote]` (`local_vm_only`) |
|---|---|
| create and delete (`test_smoke`; `test_delete_fast` with a 120 s ceiling, because a remote `shed delete` returns when the VM is gone), `--repo` clone, exec, exec-shell, exec stderr, exec disconnect, the binary channel, stop/start (`test_lifecycle`), landing directory, background tunnels | host and server mounts (`test_mounts`, `test_stop_hook_mount`), the image store (`test_images`), guest MTU detection, the vz/fc boot-path timing tests, the vz/fc image-bake tests, the base and full image smoke |

Two remote-only modules:

- `test_remote_lifecycle.py`: `shed --json list` reports `id` and
  `backend: remote`; a file survives `shed stop` and `shed start`; a create
  past `max_running` is refused with `SERVER_LIMIT_REACHED` and leaves no shed.
  Two VMs with the default limit of 2.
- `test_remote_refusals.py`: a create asking for `local_dir`, `add_dirs`,
  `mounts` or `from_snapshot` is 422 `FEATURE_UNSUPPORTED`; the snapshot,
  reset and image-pull routes are 501 `FEATURE_UNSUPPORTED`. Talks to the
  API over pinned mTLS (the CLI refuses these flags itself) and creates no
  VM.

Snapshot and reset behaviour has no `shed_server` case to skip: those
modules use the vz/fc dev fixtures and never reach a remote server.

Since plan 041 a remote server's machines come from the account service,
and its local admins (the developer's own entry, `dev`) create none: a
create as `dev` is 422 `COMPUTE_POLICY_REFUSED` with reason `person`. On
such a server (`/api/info` lists `lease`) the shared `[remote]` cases above
and `test_remote_lifecycle.py` act as the service's person `itest-alice`
(conftest's `remote_person`: an identity of her own, with the itest key,
through `CloudServer.as_person`); she must be on the service's list (against
the reference service, `SHED_REMOTE_SERVICE=ref`, the run lists her). The
users cases take the directory source there. `test_delivery.py`'s `[remote]`
cases skip on such a server, since its people's credentials come from the
account service (plan 040: `test_delivery_hosted.py`), and
`test_remote_lifecycle.py`'s limit case runs only where
`remote.limits.max_running` is set (the rendered dev config, or
`SHED_REMOTE_MAX_RUNNING`). `test_remote_refusals.py` covers what plan 041
added: the local admin's create is refused for `person`, `lease` from anyone
but a service client is 422 `FEATURE_UNSUPPORTED`, an extend outside 1 to
720 hours is 400 and of a missing shed 404, and a local admin's cloud usage
is the organization's alone.

`make test-integration-compute` runs these shared `[remote]` cases with no
cloud too (`SHED_REMOTE_HERMETIC=1`): against one compute world for the
session, with the local link, as `itest-alice`. A case that needs a real
guest (the shed user's `/home/shed`, `sudo` in the guest) carries
`@pytest.mark.real_guest(reason)` and skips there with the reason.

## Cloud sheds from the account service (`test_remote_compute.py`)

Plan 041's seven cases: create, list, stop, start and delete; extend; a
lease ending; quotas and usage; the lease banner; a service client's lease
and the local admin's create; the service down. Each acts as the service's
people `itest-alice` and `itest-bob`, the server's local admin and its
registered service client. Two parameters:

- **`[hermetic]`**, no cloud: each case starts its own reference service
  (directory and compute) and a private `shed-server` from `bin/` with
  `remote.provider: service` and the local link (a machine is a shed-agent
  on this host), on loopback (`fixtures/directory.py`: `compute_world`).
  The server reaches the service through a relay the case can take down and
  bring back, the service's state kept (`fixtures/compute.py`:
  `ServiceGate`), so the service-down case runs here too. Linux only, not
  in CI. The same target runs the shared `[remote]` cases against one such
  world (see [Remote backend](#remote-backend-cloud-sheds)); about twelve
  minutes in all:

  ```sh
  make test-integration-compute
  make test-integration-compute PYTEST_ARGS="-k quotas"
  make test-integration-compute COMPUTE_ITEST_FILES=test_remote_compute.py
  ```

- **`[remote]`**, the remote dev server (`make test-integration-remote`
  with `SHED_REMOTE_SERVICE`). Against the reference service
  (`SHED_REMOTE_SERVICE=ref`, `make dev-compute-ref-up`, the dev server with
  `SHED_REMOTE_TRANSPORT=local`) the cases list the itest people in its
  `users.json`, register the client and steer it through `compute.json`;
  the quota case fills the quotas there and then raises the limits by what
  it filled; the service-down cases skip (the reference service keeps its
  state in its process; the hermetic run is their run). Against a local
  account service (`SHED_REMOTE_SERVICE=service`) the itest people
  (`itest-alice`, `itest-bob`, `itest-admin`, with the keys of
  `SHED_ITEST_USERS_DIR`) must be on its list, the client registered for
  the server and compute allowed; the cases that change its policy or stop
  it need `SHED_COMPUTE_CONTROL`, and the quota case runs when the policy is
  1 per person and 2 per organization (set through the hook, or already in
  force):

  ```sh
  SHED_REMOTE_SERVICE=ref make test-integration-remote PYTEST_ARGS="test_remote_compute.py"
  SHED_REMOTE_SERVICE=service SHED_COMPUTE_CONTROL=/path/to/hook \
    SHED_REMOTE_RESTART="make -C $PWD dev-server-restart-remote" \
    make test-integration-remote PYTEST_ARGS="test_remote_compute.py"
  ```

  The clean-up confirms by shed id, from the service itself: every listed
  shed the module made must delete, then every machine it made (by its shed
  id) must be gone from the service's inventory (the reference service's
  `inventory.json`, which `make dev-compute-ref-up` has it write; the hook's
  `machines`), polled for five minutes, else the module fails naming each.
  Every clean-up step is tried, and every failure reported together. For a
  run against a real cloud, the cloud's own inventories, taken before and
  after the run (plan 041 §7.4), stay the authority.

  Against a real cloud every create is a billed machine. The cases share
  two machines for the module (alice's shed and the client's, deleted at its
  end) and case 3 makes a pair with a ten-minute lease: four in a full run,
  at most four at once (refused creates make none). The module prints the
  number it made at its end.

## Orchestrated sheds: exec, service clients, mounts, network profiles

Four modules cover HTTPS exec, service clients, `--mounts` and the network
profiles. They are Firecracker-only and use the `fc_server_dev` fixture, so they
can only ever reach the dev entry (`$SHED_FC_DEV_SERVER`), never a production
server:

| Module | Covers | Skips unless |
|--------|--------|--------------|
| `test_http_exec.py` | `POST /api/sheds/{name}/exec` on the wire: frames, exit codes, stdin, the 124 timeout and a client disconnect (the guest process is gone afterwards), 8 MiB intact, truncation, a 70 s quiet stream, 404 and 409, validation | the dev entry holds an mtls client certificate |
| `test_service_client.py` | A service client issued with `client issue itest` over SSH: owned sheds with no 9P mounts across stop/start, 403 and 404 refusals, admin visibility, the dev audit log's `api` and `exec.end` lines | the dev entry holds an mtls client certificate |
| `test_create_mounts.py` | `shed create --mounts none`, the `list -v`/`-vv`/`--json` columns, an unknown mount refused | (mode-independent) |
| `test_network_profiles.py` | `--network isolated` probed from inside guests, the client's shed isolated by default, the dev server's nftables tables (rebuild on restart, reapply after a manual delete, `dev-server-down-fc` removing only its two tables) | the dev entry holds an mtls client certificate |

They talk HTTPS themselves (stdlib `http.client`): the admin side with the CLI's
mtls credential for the dev entry (`~/.shed/creds/<entry>/client.pem` and
`client.key`), pinned by the entry's `tls_cert_fingerprint`; the client side
with the bundle from `client issue`, pinned by its `tls_cert_fingerprint`.
The committed FC dev config carries the `itest` client
(prefix `itest-svc-`, `max_sheds: 3`, `max_age: 2h`, images `[itest]`), and a
`nocturn` client the suite does not use (it is a development Nocturn's).

**The `itest` image alias.** Their sheds use the FC dev config's `itest` alias,
`ghcr.io/charliek/shed-fc-base:v0.9.0`, not the dev config's default v0.5.9
images: the exec semantics need a guest agent from about v0.7.10 on (it SIGHUPs
the command's process group when the host goes away, and sends stderr as its
own stream). The guest agent notices a lost host at its 15 s keepalive, so the
cleanup probes wait up to 45 s.

```sh
make build && make dev-server-restart-fc
make test-integration-dev-fc \
  PYTEST_ARGS="test_http_exec.py test_service_client.py test_create_mounts.py test_network_profiles.py"
```

The rule set behind `test_network_profiles.py` is proven first, as root in
network namespaces, by `make test-netns-remote` (see
`docs/development/testing.md`).

`test_none_deleted_table_recloses_and_gap_connections_die` deletes a `none`
shed's inet table by hand up to three times and always asserts that the watch
puts it back in time. Its second half, that a connection the guest opened
while the table was gone is dead after the repair, needs a probe to connect
inside the gap. With only the inet table gone, the bridge table still filters
what reaches the shed's port, so a probe's connection normally cannot open at
all; the watch also repairs a table in about one second. When no gap lets
every target's probe connect in the same attempt, the case skips that
assertion (saying so) instead of failing. The network-namespace test
(`TestNetnsNoneMode`, run by `make test-netns-remote`) proves the gap case
every time: it deletes both tables and opens the connection itself while they
are gone.

## The bypass suite (`test_network_gated.py`)

A `gated` Firecracker shed reaches only the hosts its rule sets name, through
the gate, whatever program asks; a `none` shed reaches nothing (plan 043).
The suite runs against a Firecracker server **of its own** (its own bridge,
nft table, gate ports and gate user), never the installed or dev server: it
skips unless `SHED_GATED_*` and the `SHED_NETPOL_*` settings name one (see the
table above and `fixtures/gated.py`). The server's config needs the suite's
rule sets:

```sh
cd tests/integration && uv run python -m fixtures.gated rule-sets   # bypass, bypass-wild, bypass-alt, bypass-keep, bypass-drop, audit-empty
uv run python -m fixtures.gated table                                # the probe catalogue
uv run pytest -v -rA test_network_gated.py
```

Every probe runs inside a real shed: a probe script (bash with perl's core
socket modules, curl, dig, openssl, ping) is written into the shed at test
time; nothing in the image changes. Every probe ends with a structured
`RESULT reached|refused|error` line. **A probe that must fail passes only when
it ended `RESULT refused` and the tripwire it aimed at logged nothing**: an
exec failure, a missing tool or a container that did not start is an error,
never a refusal. The tripwires
(`fixtures/tripwire.py`) are TCP, UDP and DNS listeners on high ports on
every IPv4 address the host has (read from `ip -4 -br addr` at run time:
the gateway, the LAN, the tailnet, Docker and other bridges), started over
SSH as the SSH user and removed at the end. Each is proved to answer from the
host itself and from an open shed before any result counts; a dead one fails
the setup. A refused probe with an open-shed control whose target does not
answer the open shed either fails the run (choose a live target with
`SHED_GATED_HOSTS` or `SHED_GATED_RAW_ADDRESS`); only the local targets a host
may lack (`fixtures/gated.py:LOCAL_TARGETS`: the router, metadata, the host's
sshd on the gateway, the tailnet, IPv6) are skipped then. Nothing passes
"weak". Their evidence fails closed: a stopped tripwire program, an
unreadable log or a log that lost lines fails the read, and each check that
relies on a silent tripwire is bracketed by a fresh heartbeat that must add a
log record. A refused probe aimed at a public target is run from the open
shed first: a target that is dead there too makes the pass "weak" in the
report. Works probes also need the gate's `allow` line for their host, and
refused ones must have none. The last case fails if any tripwire heard a
source other than the open shed and the host (outside a deleted table's
gap).

The groups: works (HTTPS, HTTP, another address for an allowed name, a large
download, HTTP/2, an event stream, a WebSocket, an exact-host port rule, git,
DNS from the gateway, a hard-coded resolver and TCP; under
`SHED_GATED_BUILTIN_RULES`, clone, apt, npm, pip and docker), refused names,
DNS, protocols (UDP 443, ICMP, NTP, IPv6, a raw socket) and addresses (the
server's and the host's ports on every address, the gate's ports dialled
directly, the router, metadata, another shed, names that resolve to private
addresses, published container ports judged by an application probe the
host's own control picks (the fence sends port 80 to the gate's HTTP
listener, which answers its own 403, so a connect proves nothing), every
tripwire), the rule sets a log line names (in a shed of the `bypass` and
`bypass-alt` sets, read through `shed network log --json`: the h2 host's
allow line names `bypass`, the web host's, an entry both sets list,
`bypass,bypass-alt`, and the unlisted host's refusals carry no `rule_set`;
the `[vz]` suite has the same case), refused inside the
guest (the HTTPS exec path, nested namespaces with and without masquerade, a
container, a systemd unit at boot), open sheds (no gate without a gated shed,
the open shed in no set), `none` (every probe fails; exec and the console
work), lifecycle (the next shed at an address, and a shed recreated under a
name with a different rule set, keep none of the earlier one's access, under
the same gate process; the same-address case waits until the allocator
would hand the freed address out again, no live bridge neighbour holding it,
and fails if the next shed gets another) and failure (the gate killed while a forbidden target
is probed in a loop, the server restarted under a download that was seen
moving, a rule set removed through a restart closing its stream while the
kept set's stream survives, and each table deleted in turn: the gap timed on
the host, every connection caught in it dead after the repair, and the run
fails unless each of the table's paths (inet: the host's input and the
forward path; bridge: the bridge path) had a connection caught and shown
dead, and the restored table's rules (handles, counters and element
lifetimes aside) equal the ones listed just before the delete). The gate-kill
and restart cases time each probe of the forbidden loop on the shed's
clock and map the outage (from the kill to the last check that saw no new
gate; from the confirmed stop to the launcher's start) onto it through a
measured offset; every probe must be refused, against a target the open
shed reaches before and after. The restart case requires a refused probe
that started and finished inside the outage, and the download to grow
while no server ran. The server replaces a killed gate in under a second,
too short to sample, so the gate-kill case takes either such a probe or
the server's log: the gated sheds closed after the kill, the killed gate
stopped, the new gate started, and only then its acknowledged state
("running again"), with no reopening and no TAP that failed to go down in
between. The rule-set case judges the gate, not the dropped download's
curl (which reads what its kernel already buffered before it sees the
reset): the gate's `revoked` close line for that host within five seconds
of the new server's start, nothing allowed to it after, and its socket to
the shed gone or done on the host (`ss`, told apart from the kept stream's
by the guest's local port ranges), while the kept stream still moves. The
gate's user is read from `/proc/<pid>/status` through the host's passwd,
not `ps` (which cuts a name longer than eight columns).

Unverified live, proved server-free instead:

- The `TAP down` on a failed repair is not driven through a real server here
  (there is no way to make one table's repair fail without touching the
  host's other tables); the namespace tests (`make test-netns-remote`) prove
  it, lowering the TAP themselves.
- Delivery of a LAN port-53 query to a listener on the host itself: the
  LAN port-53 cases assert the gate's own deny line, and print the host's
  port-53 listeners, but do not prove that no host resolver also got the
  query. That the redirect comes ahead of host input is proved by the
  namespace tests.

The gate's own ports dialled directly (`a-gate-http`, `-tls`, `-tcp`, `-dns`)
must be refused while the gate listens there (checked on the host first).
The fence sends every TCP connection of a gated shed that is not to port 53,
80 or 443 to the gate's TCP listener, so a direct dial of the HTTP or TLS
port reaches the TCP listener, which denies it: the probe's gate lines may
hold nothing, or that deny of the dialled gateway port, and nothing else
about it. Any allow, or a line from the HTTP, TLS or DNS listener about the
dial (for the DNS one, any line for the name asked), fails: a fence that
delivered the connection to that listener and a gate that then reset it
would otherwise read as a refusal. A probe's gate lines are the bytes the
gate's audit file on the host gained while it ran (its size read just
before and just after, the file unrotated), of its shed, timed inside the
probe on the host's clock, so a line of an earlier probe never counts.

A refusal counts only as a recognised network outcome: connection refused,
reset, timed out, an ICMP unreachable, a TLS alert or close from the peer,
the gate's 403 body, a DNS REFUSED, NXDOMAIN or (the gate's answer for a
type it never resolves) NOERROR with no record. Any other failure of a tool
(a missing OpenSSL provider, a usage error, a name the probe could not even
parse) is `RESULT error` and fails the case. A name the probe could not
resolve is `RESULT error unresolved: ...`; in a `none` shed (no resolver)
it is the refusal, but only when the open shed resolves and reaches the
same target. Every refusal outside the open
shed (gated and `none` alike) is first run from the open shed, which must
reach the target.

**Negative controls** (`SHED_GATED_NEGATIVE_CONTROL`) always make the suite
FAIL, with a fixed first line (above). Each first runs its probes against the
intact policy (all must be refused, the sentinel too). `fence` then freezes
the verified server (`SIGSTOP` through a pidfd, so its watch cannot repair
the set; resumed in a `finally`), moves the gated shed's address out of
`gated4` (leaving it in `guarded4`: isolated) in the server's own table,
runs the same batch, with a sentinel probe that must show the weakened fence
before the first probe and after the last, then restores the element and
resumes the server. It refuses to freeze a server with a `sudo` (or `su`,
`doas`, `runuser`, `pkexec`) among its ancestors: such a monitor stops with
the server and the suite does not resume what it did not stop. `wildcard`
runs the probes in the run's gated shed, then in a gated shed whose rule
set holds one `*.<tld>` for every top-level name the probes use. A control
shows the bypass only when every probe gave a structured result in both
runs, the probes that went from refused to reached are exactly the expected
ones (and there are some), and the others still passed their refusal checks; the wildcard control's probes that stay refused
by design (unlisted port, raw addresses, no SNI, the HTTPS record, AAAA, the
rebinding and LAN-resolver probes) are `fixtures/gated.py:WILDCARD_EXCEPTIONS`
and the rest of its run.

The cases that still skip, and why: a required setting unset (the module);
an optional one unset (`SHED_GATED_BUILTIN_RULES`, `_FULL_IMAGE`,
`_GATE_RECORD`, `_LAUNCHER`, `_NEGATIVE_CONTROL`); a rule set
missing from the server's config; the server unreachable; a probe variable
the host lacks (no LAN, tailnet or IPv6 link-local address, no default
router) or a tripwire role with no address on the host (often `other`); a
local target dead from the open shed too (`LOCAL_TARGETS`); Docker publishing
no TCP port; no mtls client entry for the HTTPS exec case; gated sheds of
another run already present (the no-gate and gate-stops cases).

The scripts beside the suite, for the plan's measurements:

| Script | Does |
|--------|------|
| `scripts/audit_builtin_sets.py --server NAME --host SSH_HOST <identity> --image full` | On a server with `network.gate.audit: true` (checked against its verified config) and an empty operator set `audit-empty`, one gated shed runs a clone, apt, npm (bun and node), pip, a Go build with modules, a cargo build, a docker pull and each coding agent to its sign-in; prints the hosts and ports the gate would have refused, per activity (`--json` for the raw result). Each activity's lines are the bytes the gate's audit file on the host gained during it (its offsets before and after; a rotation in the window makes the activity incomplete), not a window on this machine's clock. An agent's activity is complete only when its terminal transcript (bounded, kept in the result) shows its own sign-in prompt (not a banner; words may run together, as a full-screen interface's do once escapes are removed; `--milestone NAME=REGEX` to change one) and it was still waiting there when the timeout cut it; any other exit is recorded with its code, and any incomplete activity exits 1. Nothing is typed except one Enter for claude, past its text-style screen to its sign-in; codex runs `codex login --device-auth` (its full-screen interface waits for terminal replies), its one-time code redacted. |
| `scripts/measure_open_sheds.py --server NAME --host SSH_HOST --log-path F <identity> -n 10` | N creates with `--network open` (each checked to be open): the p50 of `agent`, `rootfs` and total create time from the server's `timing: create` lines, and one throughput run each way between an open guest and a listener on the host's bridge address (pinned at launch, stopped through a pidfd). The server's identity is verified first; a missing sample or a shed that is not open exits 1. |

`<identity>` is the bypass suite's own identity inputs, all required:
`--config F --pidfile F --private-root DIR --table shed_NAME --bridge BR
--gateway ADDR --https-port N --ssh-port N` (the same checks as
`SHED_GATED_SERVER_CONFIG`; the dev table, the shared bridge and its
gateway are refused).

## The `[vz]` bypass suite (`test_network_gated_vz.py`)

Restricted VZ sheds (`isolated`, `gated`, `none`) reach only what plan 044
§3.3 lets each reach, from any program, and open VZ sheds pay nothing. The
suite runs **on the Mac**, against a scratch server of its own, never the
brew or dev server: every host fact (processes, sockets, the helpers' launch
records under `<state_dir>/vz-net/`, the tripwires) is read locally, so no
SSH and no `known_hosts` is involved, and nothing uses `sudo`.

Setup (all under one scratch root, never the real home; the steps use a
shell variable for it, are run from the repository root, and run the fixture
modules in a subshell from `tests/integration`):

```sh
ROOT=/Users/me/vzg   # the scratch root
```

1. Build the branch: `make build` (and, for the controls, a second build with
   another version, and `go build -tags vznet_negctl -o "$ROOT/ctl/shed-server" ./cmd/shed-server`).
   `(cd tests/integration && uv run python -m fixtures.vzgated negctl-marks <binary>)` shows which builds carry the control.
2. Write a config under the root: `default_backend: vz`, loopback ports,
   `auth.mode: mtls` (an `https_port` needs it) with an SSH key source (for
   example `auth.ssh.authorized_keys` listing the public key you sign in with),
   `state_dir`, `vz.socket_dir` (short: the vsock path limit is 104 bytes) and
   `vz.instance_dir` (absolute paths) under `$ROOT/home`, and the suite's rule sets
   (`(cd tests/integration && uv run python -m fixtures.vzgated rule-sets)`). For the `allow_cidrs`
   case, a LAN listener's `/32` in `network.allow_cidrs`.
3. Start it with `HOME="$ROOT/home"`, detached, writing its pid file:
   `HOME="$ROOT/home" nohup <binary> serve --config <config> >> "$ROOT/server.log" 2>&1 & echo $! > "$ROOT/server.pid"`.
4. With the same `HOME`, register it: `HOME="$ROOT/home" shed server add localhost --ssh-port <ssh> --name vzg`.
5. Export the `SHED_VZGATED_*` settings above and run, with the same `HOME`:

```sh
(cd tests/integration && HOME="$ROOT/home" uv run pytest -v -rA test_network_gated_vz.py)
```

The probe table is 043's (`fixtures/gated.py`) with each probe's expected
result per mode (`vzgated.expect_in`); the guest's NIC is read in the guest.
A refused probe passes only on a structured refusal and silent tripwires
(listeners on every Mac IPv4 address, loopback reached through the
gateway's address; each proved from the Mac and, except loopback, from an
open shed first). A leak through a helper arrives from the Mac's own
address, so a probe's hits are the records beyond the suite's own counted
contacts, and the last case checks the whole ledger. `none` refusals must be
immediate. Link services (DHCP lease, SNTP from 192.168.127.1, echo to the
gateway only) are checked in every restricted mode; isolated's UDP and ICMP
relays, a spoofed reply to a relay flow, two sheds pinging one address (A7)
and A8 have cases of their own.

The restart and failure cases verify the server (pid file, binary, config,
ports held by that pid alone, directories, `HOME`) and each helper (its
launch record's pid, start time and argv) immediately before any signal. A
restart is a SIGTERM to the verified pid and a start of the given binary
with the old process's own environment; the run always goes back to
`SHED_VZGATED_BINARY` and its config. The simulated sleep SIGSTOPs vfkit,
the holder and the child for 75 s; nothing ever sleeps the Mac.

`scripts/measure_vz_sheds.py` (same identity flags; `--help`) measures N
open creates (create, `agent`, `rootfs` p50 from `fixtures/timing.py`),
guest-to-Mac throughput both ways (a python3 sink bound to the vmnet
gateway the guest routes through, pinned and stopped by its verified pid;
`dd` over `/dev/tcp` in the guest), and with `--gated-rules` N gated
creates for criterion 9. It runs unchanged against a v0.14.1 scratch server.

## Credentials at the gate (`test_gate_credentials.py`)

Plan 045's live cases: the itest user alice's delivery machine is the
reference source (`make provision-ref`), answering v3 with a GitHub token and
a model key held at the gate (`--gate-*`), every real host mapped to
`*.example.test`; the server's `network.gate.test` block sends those names to
the fake upstream (`make fake-upstream`, `bin/test/shed-fake-upstream`: git
smart HTTP, an API `/user`, a streamed model endpoint, a 401 for anything but
the real value). The values are fresh per run and never printed. Cases: the
flow in a gated shed (clone, commit, push, the API, a streamed model call),
the fake's log of the real values, the network log naming both credentials,
and the guest search (`fixtures/guestsearch.py`: as root over every file
system but `/proc` and `/sys`, every process's environment and command line
and the named files, the needles on standard input, counts and paths only)
finding no form of either value and the placeholders where delivered; host
sweeps of the gate's audit, the server's audit and log and the state
directories (after the flow and at the end); G10's restarts (the server with
the gate alive and the gate alone, neither with a source answer in the
window; stop and start; both, which on `[vz]` kills the shed's helper with
its child and asks with `start`; the source offline and `shed provision`; a
start by alice's script key leaving the values `missing (not_asked)` across a
server restart until her `shed provision`, sent once the source holds a new
stream); each gated shed's gate audit swept just before the shed is deleted
(on `[vz]` it goes with the shed), and required;
O2's open, isolated and none sheds (placeholders, the notice); criterion 10 (a
stream with no versions header: `426`, no machine remembered); P6 and
criterion 11 (the server on a copy of its config with an `env_file` sentinel:
an admin's open shed's clone records it, the positive control; the admin's
gated shed with `--repo shed-ref/fake`, HTTPS to `github.com`, clones through
the gate and runs the seeded install hook, and the guest holds no sentinel;
made without `--mounts`, that shed stores no server mount and none is a
mount point in its guest, and a second one with `--mounts <a configured
mount>` stores and gets that one, skipped when the server has no mount);
criterion 13 (a gated shed made on the server restarted with no user list,
back on the list holding no value, assigned to alice by an admin, her next
request carrying the placeholder); and M12's negative control
(`SHED_GATECRED_NEGATIVE_CONTROL=substitution`, the server restarted on a copy
of its config with `network.gate.test.no_substitution: true`: each value raw
where its placeholder is delivered, as literal bytes, not only in a decoded
view), which always FAILS with the first line `NEGATIVE CONTROL: LEAK SHOWN`
or `NEGATIVE CONTROL: INVALID`: the backend not set up here, a failed setup
(judged by the control itself), a missing launcher, a failed baseline,
control or restore, and a verdict file that cannot be written are each
INVALID, never a skip or a pass.

`[fc]` runs against the bypass suite's third server and `[vz]` against the
Mac scratch server (their setup above), each a `gatetest` build (`go build
-tags gatetest` of `shed-server`, and on Firecracker `shed-gate` beside it)
with the itest users (`auth.users`). The `[vz]` server's CLI entry
(`SHED_GATECRED_VZ_SERVER`) must be named with a `-dev` suffix: the cases
that restart it on a config copy go through the dev-only reconfigure guard,
which refuses any other entry. Each test identity logs in with the system
ssh (`/usr/bin/ssh`, never the first `ssh` on `PATH`), its own key only and
no agent, and after its first contact the certificate the server issued must
name that key and user, or the session fails. On the server's host, as the
ordinary user, before the server starts:

```sh
make fake-upstream
bin/test/shed-fake-upstream ca --dir <dir>
bin/test/shed-fake-upstream serve --dir <dir> --listen <host address>:<port> \
    --token-file <dir>/token --model-key-file <dir>/model-key
# [fc] only: the scratch gate's own user (the fake's gate_egress exception
# is keyed on the gate's uid, and the default shed-gate is every server's)
sudo useradd --system --no-create-home --shell /usr/sbin/nologin <gate user>
(cd tests/integration && uv run python -m fixtures.gatecred server-config --ca <dir>/ca.pem \
    --upstream <host address>:<port> [--gate-user <gate user>])
```

All paths absolute: before any value file is written the run verifies the
one process on the fake's port is `shed-fake-upstream serve` with exactly
this `--dir`, `--listen`, `--token-file` and `--model-key-file` (the fake's
default git hosts include `github.com`, the shorthand case's; a `--git-hosts`
must keep it). Merge the printed block into the server's `network` (the
`gatecred` rule set, `gate.test`, and on Firecracker `gate.user`). Leave
`network.gate.audit` off: the suite refuses a server with audit mode on
(the gate then lets refused hosts through, which would hide a leak), and
the gate writes its audit file in either mode. Start the server, export the
variables (`uv run python -m fixtures.gatecred variables`; the table is in
`fixtures/gatecred.py`) and run `uv run pytest -v -rA test_gate_credentials.py`.
`<dir>` must lie outside the server's state directories (on the Mac, under
the scratch root). The run writes each value into `<dir>/token` and
`<dir>/model-key` (the fake reads them at every request) and reads
`<dir>/received.jsonl`. The P6, P13 and M12 cases restart the server on a
copy of its config under the private root (an `env_file`, no user list, the
switch) and back; the P13 case's first phase acts as the developer's own
entry, whose keys are the implicit user's there.

The measurement scripts take plan 045's criteria too (`fixtures/measure.py`;
`--help`): `measure_open_sheds.py --branch-dir --main-dir --install-dir
--launcher` and `measure_vz_sheds.py --branch-binary --main-binary` alternate
the two builds, main first, three runs each (`--runs`), and judge criterion 8
(create and `agent_p50` within 10%); `--gate-credentials --gated-rules
gatecred` makes gated creates as alice with and without gate credentials, in
turn, the reference source started for each and each sample's credential
state checked (`held`, or none), and judges criterion 9 on `agent_p50` (the
plan's threshold), `total` and the wall time, each +1.5 s, all three
holding, the `delivery` phase printed beside them. `--install-dir` must be
the scratch server's own directory under the private root (its running
binary's), the binaries are hashed before the stop and after the copy, and
`measure_vz_sheds.py` refuses two builds with one digest. Both print a
table; only those criteria fail the run.

## The account service as the source (`test_gate_credentials.py`, hosted)

Plan 048's live cases: the same gate credentials, answered for alice by an
account service (the provision contract v3's `gate` member) instead of a
machine of hers. They are the `hosted` cases of `test_gate_credentials.py`,
marked `directory_source_only`: they run only with
`SHED_ITEST_SOURCE=directory`, `SHED_ITEST_DIRECTORY_CONTROL` and
`SHED_ITEST_DIRECTORY_LOG` set, and skip otherwise, naming each one unset.
The service is the in-tree reference account service, on the server's own
host on loopback, set up as for [Rules from the account
service](#rules-from-the-account-service-test_published_rulespy)
(`fixtures/pubrules.py`), on the same server plan 045's cases use (above): a
`gatetest` build with the fake upstream and the `gatecred` rule set, whose
users now come from the service.

The run writes alice's entry in the service's `deliveries.json` (the run's
synthetic values, in the shape the reference service's own sources answer)
and removes it at the end, keeping every other entry; it writes the
`outage` file for the unreachable case and removes it. Each write is a whole
file renamed into place, over the run's ssh on `[fc]` (the values on its
standard input, never in a command) and on this Mac on `[vz]`. Before
anything is written, the control directory, resolved on the host, must be
mode 0700, not a link, and outside every directory the sweeps read (the
server's state directories and the fake's), and the log a readable file.
Requests are matched to a shed by its permanent id (`GET /api/sheds/{name}`,
`id`) in the service's `delivery request reason=<reason> shed=<id>` lines,
and the reasons asserted are the tokens of `GET /api/sheds/{name}/network`.
No case binds a machine of alice's or starts one, except
`test_hosted_bind_and_unbind`, which binds one, starts it, and unbinds it;
the module refuses to start while alice has a machine bound.

The server's config needs `delivery.refresh_interval: 1m` (`server-config
--refresh 1m`): the timer cases (ticks, deleted, nothing for this person,
binding changed, unreachable, bind and unbind) read the interval from the
config and skip above 2m. The outage also stops the user list's pulls: the
list's trust (`auth-block --trust`, 5m by default) is shorter than the
15 minutes a failed pull puts the server's next one out, so the outage
cases pull the list again (`shed users refresh` as the developer's entry,
a local admin) as each outage ends.

Setup, from `tests/integration`, after plan 045's setup above. Every
command that takes `--backend` names the backend; the two sets below differ
only there and in where they run.

`[fc]`, from the dev machine (`fixtures.pubrules` works over ssh on
`SHED_GATED_HOST`), with plan 045's `SHED_GATECRED_FC_*` exported:

```sh
eval "$(uv run python -m fixtures.gatecred mapped-env --backend fc)"   # the gated suite's variables
make -C ../.. directory-ref                 # then copy bin/test/shed-directory-ref to the server's host
uv run python -m fixtures.identity keys     # the itest keys, in the same SHED_ITEST_USERS_DIR
export SHED_PUBRULES_CONTROL=<dir>/control SHED_PUBRULES_ISSUER=http://127.0.0.1:<port> \
    SHED_PUBRULES_SERVER_NAME=<name>
uv run python -m fixtures.pubrules start --backend fc --binary /path/on/the/host/shed-directory-ref
uv run python -m fixtures.pubrules auth-block --admin-key-file <the CLI entry's public key>
uv run python -m fixtures.gatecred server-config --ca <upstream dir>/ca.pem \
    --upstream <host address>:<port> --gate-user <gate user> --refresh 1m
# the auth block in place of the server's (the CLI entry is the local admin), the printed
# network block merged into its network and its delivery block added; restart the server
# with SHED_GATECRED_FC_LAUNCHER, as plan 045's cases do
uv run python -m fixtures.pubrules enrol --backend fc     # a one-time code; then users refresh
```

`[vz]`, on the Mac mini as the scratch user with the scratch `HOME` (the
service runs on this Mac), with plan 045's `SHED_GATECRED_VZ_*` exported:

```sh
eval "$(uv run python -m fixtures.gatecred mapped-env --backend vz)"   # the gated suite's variables
make -C ../.. directory-ref                 # bin/test/shed-directory-ref, built on this Mac
uv run python -m fixtures.identity keys     # the itest keys, in the same SHED_ITEST_USERS_DIR
export SHED_PUBRULES_CONTROL=<dir>/control SHED_PUBRULES_ISSUER=http://127.0.0.1:<port> \
    SHED_PUBRULES_SERVER_NAME=<name>        # <dir> under the scratch root
uv run python -m fixtures.pubrules start --backend vz --binary <repo>/bin/test/shed-directory-ref
uv run python -m fixtures.pubrules auth-block --admin-key-file <the CLI entry's public key>
uv run python -m fixtures.gatecred server-config --ca <upstream dir>/ca.pem \
    --upstream <Mac address>:<port> --refresh 1m
# the auth block in place of the scratch server's, the printed network block merged into its
# network and its delivery block added; restart the scratch server (its verified stop and start)
uv run python -m fixtures.pubrules enrol --backend vz     # a one-time code; then users refresh
```

Before anything is written into the control directory, the run checks that
the service it names is the one the server is linked to: the server's
`auth.directory.url` is `http://127.0.0.1:<port>`, the one process on that
port is `shed-directory-ref` serving `SHED_ITEST_DIRECTORY_CONTROL` on that
address, its pid file (`<dir>/service.pid`) names that process, and
`SHED_ITEST_DIRECTORY_LOG` is its `<dir>/service.err`. A write cut short
leaves no temporary file (each removes its own), and the module's teardown
removes any it finds. The host sweeps pass every value they look for on
standard input, never in a command line or a file.

`<dir>` is the service's directory: its control directory `<dir>/control`
and its standard error `<dir>/service.err`, both outside the server's state
directories and the fake's. Then the cases, from the dev machine for `[fc]`
and on the Mac mini for `[vz]`, with plan 045's `SHED_GATECRED_*` exported:

```sh
# [fc]
SHED_ITEST_SOURCE=directory SHED_ITEST_DIRECTORY_CONTROL=<dir>/control \
    SHED_ITEST_DIRECTORY_LOG=<dir>/service.err \
    uv run pytest -v -rA test_gate_credentials.py -k "hosted and fc"
# [vz]
SHED_ITEST_SOURCE=directory SHED_ITEST_DIRECTORY_CONTROL=<dir>/control \
    SHED_ITEST_DIRECTORY_LOG=<dir>/service.err \
    uv run pytest -v -rA test_gate_credentials.py -k "hosted and vz"
# the hosted negative control (always FAILS: NEGATIVE CONTROL: LEAK SHOWN or INVALID)
SHED_GATECRED_NEGATIVE_CONTROL=hosted-substitution SHED_ITEST_SOURCE=directory \
    SHED_ITEST_DIRECTORY_CONTROL=<dir>/control SHED_ITEST_DIRECTORY_LOG=<dir>/service.err \
    uv run pytest -v -rA test_gate_credentials.py -k "negative_control_hosted and fc"   # or vz
```

Cases: the flow through the gate (the first request is the create's, and
the record names the service as the source); the host sweeps; a server
restart with the gate alive (no `start` request, the gate's pid kept) and a
stop and start (one `start`); the timer's ticks (a gated shed created and
never stopped is asked with `refresh` within two intervals, an open shed is
not); a credential deleted at the service (`missing (not_in_answer)` at the
next tick, the fake sees the placeholder, `shed provision` loads it again);
nothing for this person (`gate: []`, then alice `NO_SOURCE`, the 404 of a
server the service does not deliver to: each clears every value); a changed
binding (a rule added to the model key: `missing (binding_changed)`, then
`shed provision` takes it; the fake's model route reads `x-api-key` only,
so the header itself is not moved); the service unreachable (the values
kept through ticks, a stop and start reads `missing (source_offline)`, the
start chain's retry and a tick follow the outage's end); an open shed
(placeholders, the notice); a bind to alice's machine and an unbind (the
values off the gate at once each time, the machine's held within its 30 s
retry, the service not asked while bound, asked with `refresh` within 45 s
of the unbind); the end sweep; and the hosted negative control, which
without the backend's or the directory source's variables is `NEGATIVE
CONTROL: INVALID`, never a skip.

## Rules from the account service (`test_published_rules.py`)

Plan 047's live cases: a server linked to the in-tree reference account
service (`make directory-ref`, `bin/test/shed-directory-ref`), which runs on
the server's own host, on loopback, as the ordinary user, all of its state
in memory (a restart of the service forgets every enrolment: enrol again).
`[fc]` runs against the bypass suite's third Firecracker server and `[vz]`
against the Mac scratch server (their setup above): the same variables
(`SHED_GATED_*` and `SHED_NETPOL_*`, `SHED_VZGATED_*`), checked by those
suites' own code, plus `SHED_PUBRULES_CONTROL`, `_ISSUER` and
`_SERVER_NAME`. Before anything is written into the service's control
directory, the server is verified as its suite verifies it and with its
link (`auth.directory.url` is the issuer; `serverid.Expect.directory_url`),
and the one process on the issuer's port must be `shed-directory-ref` with
this `--control` and `--listen`. The CLI entry the run uses must be a local
admin of the server. The itest people are the keys in
`SHED_ITEST_USERS_DIR`, less script and expired keys.

The three request headers are read from the service's log (standard error:
"directory pull by <client id>: rules version V, revision accepted A,
revision in force F"), matched to the server by the client id the service
printed for its name (standard output: "enrolled <name> <client id>"). The
service logs a header that is absent or malformed as 0, so that the
production client sends `0` on each is held by the Go unit tests.

Setup, from `tests/integration`, with the variables exported (`--backend fc`
works over SSH on `SHED_GATED_HOST`, `--backend vz` on this Mac, as the
scratch user with the scratch `HOME`):

```sh
make -C ../.. directory-ref                 # [fc]: then copy bin/test/shed-directory-ref to the host
uv run python -m fixtures.identity keys     # the itest keys, in the same SHED_ITEST_USERS_DIR
uv run python -m fixtures.pubrules start --backend fc --binary /path/on/the/host/shed-directory-ref
uv run python -m fixtures.pubrules auth-block --admin-key-file <the CLI entry's public key>
# put the printed auth block in the server's config in place of its auth block (the itest users
# now come from the service; the CLI entry is the local admin 'localadmin'), then restart the
# server the way its suite does (the launcher; on the Mac the scratch start)
uv run python -m fixtures.pubrules enrol --backend fc     # a one-time code; then users refresh
make -C ../.. test-integration-published
```

`start` and `people` first verify the server (without the link, which
comes later) and the placement of the service's directory and its control
directory, each resolved on the host (a control directory that is a link
out of the service's directory is refused), and then the port: `start`
writes nothing while anything listens on it or the pid file names a live
process, and `people` only into the verified running service. `stop` stops
the service (only the process its pid file names, and only when that is
this service on this control directory); `people` rewrites `users.json`; `rules-write --rules FILE` writes `rules.json` (`{"revision":
N, "document": {"rule_sets", "people", "servers"?}}`), `--member FILE` a raw
member served byte for byte, `--clear` removes both (nothing published);
`headers` prints the last pull's three values.

The module first links the server afresh, since a server that has
received published rules never states nothing again: the server is stopped
the way its suite stops it (`[fc]` a pidfd SIGTERM to the verified pid,
then `SHED_GATED_LAUNCHER`, which a configured `[fc]` run needs: without it
the module fails before anything changes; `[vz]` the scratch server's
verified stop and start), and while it is stopped the service's rules are
removed and its enrolment (`<state_dir>/directory/enrolment.json`, removed
under the private root only) is replaced by a new one under a new client
id; then it is started again. Then the itest people are enrolled, and the
gated suite's own fixture bodies (`fixtures/suiterun.py`; the bypass suites
are not edited) make an open shed and tripwires on every host address,
each proved to answer that open shed. A person's shed is entered as that
person (an admin may view and manage it, never enter it); every shed made
is deleted at the end, each delete tried whatever the others did and the
failures reported. A probe variable the host lacks (`unlisted`, `web`,
`download`, `URL_download`, `UNL4`, `EX4`, `ghapi`, `GHAPI4`) fails the
run; it never skips a case. The list's trust (`auth-block --trust`, 5m by
default) must outlast the cases that refuse pulls around a restart (V12,
V13); 5m does, and V7 waits for its end (up to ten minutes). V12 checks
before its restart that the trust left covers the phase as measured on the
run (twice the slowest restart and its own refusals, plus a minute), and
fails saying so when it does not (a good pull would remove the marker it
set up, so it cannot start the trust afresh).

The controls count for the run: a V-case fails ("control failed") unless
K1, and K2 when it ran before, passed; V12 runs before K2 (it needs a
server that has received nothing), so it counts only once K2 passes:
its verdict is a case of its own after K2,
`test_v12_counts_once_k2_passed`, which fails when K2 did not pass or V12
did not run to its end (and the module's teardown errors too). The refusals K1, K2, V1, V3
and V7 rely on are the gate's: its TLS deny line for the host
(`not_in_rules`) is required, so a shed with no network cannot pass for one
the policy refuses.

Cases, in this order: `test_pubrules_smoke` (the fresh link: the pull
states version 1, accepted 0 and in force 0; `shed users status` shows the
link, the itest people and no rules); K1 (nothing published: the host V1
allows is refused to a person's gated shed of the operator's `bypass`);
V12 (the marker: a member the server refuses, 503
`NETWORK_SETTINGS_UNKNOWN` on a person's create and start; the server is
restarted with the service's `outage` file written while it is stopped, so
only the marker read at start can refuse, and no pull succeeds; gone with a
good document once the outage ends); K2 (a removed organisation set named
as an operator set gives nothing); V12's verdict (fails unless K2 passed
and V12 ran to its end); V1 (a published set allows its host and
nothing else, every tripwire refused); V3 (no fallback to a built-in of
the same name); V2 (a removed host's open connection closed as revoked
within 5 s of the revision's move to in force, bounded by status reads
before and after it: an unbounded result fails as inconclusive; no
restart. The download's own end is not held to that window, since curl
first drains what the shed had already received: the cut is read where
bytes would still move toward the shed, `[fc]` the gate's socket to the
shed carries none right after the revoke and 5 s later, `[vz]` the
download's socket in the shed leaves ESTABLISHED, reset by the helper's
stack, and stays out of it 5 s later; the download then ends with an
error after the removal, its end read as an interval that must lie wholly
after it, within 300 s); V4 (defaults); V5 (403
`NETWORK_MODE_NOT_ALLOWED` and `NETWORK_RULES_NOT_ALLOWED`); V6 (409
`NETWORK_OUTSIDE_SETTINGS` on the API start, the SSH wake, the record and
the assign of a stopped open shed, 409 `SHED_NOT_STOPPED` for a running
gated one; the sheds with no user are made on the server restarted on a
copy of its config with no account service and no user list, whose start
removes the users-upgrade marker (`<state_dir>/users-upgrade.json`): it
must be a done marker, is kept byte for byte and put back while the server
is stopped, before its own config starts again, and must hold the same
bytes after); V7 (the service's `outage` file until trust ends: a loop in
the shed shows the host refused, each run with the gate's deny line, with
no restart; a person's create and start are refused before admission, the
server's TLS alert or 401 only, and change nothing); V8 (a newly
terminating set: `no_ca` and `ca_missing`, the right path only after the
shed's restart); V9 (the operator's audit, on a copy of the config, never
admits a removed host for a person); V10 (a revision published once the
server shows a start launched, `[fc]` its VMM, `[vz]` its helpers, and
before the start ends on the server: the line the server writes inside
StartShed before it returns (`start: shed <name> is running`) must follow
the publication and the request line of the refresh that accepted it,
else the run fails as inconclusive, as it does on a build that writes no
such line; the shed ends on the new policy); V11 (a failed
push: `[fc]` the gate frozen by its verified record; the supervisor fails
it past its acknowledgement timeout, closes the gated sheds, stops it and
starts a new gate; the in-force revision holds at every status read that
ended before the frozen gate's stop line (`Gate: stopped (pid N)`) in the
server's log and may advance only after it, since a stopped gate leaves
the gated sheds with no network and the supervisor reports the revision
then; the log shows the closure before the stop and the stop before the
new gate, which holds the state; `[vz]` the shed's stack child frozen and ended by
the server; each read bracketed, a read spanning the event dropped, a held
and a handled read both required; never a process with a `sudo` monitor
among its ancestors); V13 (the kept copy against lower revisions, version 0
and a rolled-back service answering `RULES_SERVER_AHEAD`, across a
restart); V14 (the per-server replacement). The revision in force is read
from `shed --json users status` (each field held to its wire type) and from
the headers of the server's next pull as the service logged them. The
`[vz]` cases that need a running shed to take a new revision (K2, V2, V3,
V7, V8, V9, V10, V11) need the VZ re-push (plan 047 S7).

## Known-skipped tests

None by mark. The open-mode tests that used to skip unconditionally
(`skip_needs_open_mode_dev_server`) and the reconfiguring and bearer-token
tests that skipped under mtls (`skip_mtls_reconfigure`,
`skip_mtls_token_semantics`) were ported: the open-mode ones run the Mac dev
server as an open server on loopback through `dev_config()`, the rest run
against mtls with certificates. `test_token_ttl.py` became
`test_cert_ttl.py` (VZ-only: `auth.cert_ttl` reaches the certificate the
bootstrap issues, which works at once and is refused once expired), and
`test_mtls.py::test_mode_flip_migrates_live` was deleted with the token mode
(there is no token server to flip from). Tests still skip for the usual reasons: a
backend or dev server that is not configured for the run, or a server older
than the feature (`skip_if_released_before`).

## What this suite is *not*

- Not a replacement for the Go unit tests (`make test`) — those run on
  every PR's GHA CI; this suite needs a real VM and runs locally or on
  the bare-metal release-validation host.
- Not the structural unit-ordering tests from PR #127 — those live in
  `internal/vmutil/guest_unit_ordering_test.go` and run on every PR.
  This suite is **additive** to them.
- Not (yet) wired into CI. The MVP runs locally. Hooking into the
  bare-metal half of the `Smoke (Linux)` workflow is a follow-up.
