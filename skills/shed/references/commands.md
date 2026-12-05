# shed CLI: usage command reference

Client (`shed`) commands only. Server operation (`shed-server setup/serve/install/uninstall/pull-images`) is intentionally omitted — see the repo's setup docs for that. `shed <command> --help` is the authoritative, version-matched source for every flag.

## Global flags

| Flag | Short | Description |
|------|-------|-------------|
| `--server` | `-s` | Target a specific server (overrides the default) |
| `--verbose` | `-v` | More output (`-v` expanded, `-vv` full detail) |
| `--config` | `-c` | Config file path (default `~/.shed/config.yaml`) |
| `--json` | | Structured JSON to stdout (for scripting) |

`--json` + a destructive command requires `--force` (no interactive prompt in JSON mode).

## Servers

| Command | Purpose |
|---------|---------|
| `shed server add <host> [--name <n>] [--ssh-port 2222]` | Add a server: pins its SSH host key and, for an mtls server, enrolls a client certificate over SSH (your key must be one the server accepts). Use `--ssh-port` when the server's SSH port is not 2222 |
| `shed server list` | List configured servers, online status, default marker |
| `shed server remove <name>` | Remove a server |
| `shed server set-default <name>` | Set the default server |

## Shed lifecycle

`shed create <name> [flags]`

| Flag | Description |
|------|-------------|
| `--repo, -r <owner/repo\|url>` | Clone a repo into the shed |
| `--local-dir <path>` | Mount a host directory as the workspace (mutually exclusive with `--repo`) |
| `--from-snapshot <name>` | Spawn from a snapshot (mutually exclusive with `--repo`/`--image`) |
| `--image, -i <base\|full>` | Image variant (default: server default, usually `full`) |
| `--backend <firecracker\|vz>` | Override backend (default: server default) |
| `--cpus <n>` / `--memory <MB>` | Resource overrides |
| `--upper-size <size>` | Size of the per-shed writable upper layer, e.g. `5G`, `20G` (default: server config) |
| `--mounts <all\|none\|a,b>` | Server mounts (the server config's `mounts:`, e.g. `claude`, `gh`) the shed gets; default `all`. `none` or a list needs a server that supports mount selection |
| `--network <open\|isolated\|gated\|none>` | Network mode, fixed at create (default: the server's, usually `open`). `isolated` = internet only, no host/LAN/tailnet/other sheds except ranges the server lists in `network.allow_cidrs` (never the host's own addresses) (Firecracker, VZ on Apple Silicon and remote servers); `gated` = only the hosts in its rule sets, through the server's gate (Firecracker and VZ on Apple Silicon); `none` = no network at all (Firecracker and VZ on Apple Silicon; sessions still work over vsock) |
| `--rules <a,b>` | Rule sets a `gated` shed gets (see `shed network rules`; default: the server's `network.default_rules`). Only with `gated` |
| `--sync-profile <name>` | Profile to sync after create (default `default`) |
| `--no-sync` / `--no-provision` | Skip sync / skip provisioning hooks |
| `--timeout <dur>` | Create timeout, e.g. `30s`, `5m`, `30m` (default `10m`) |

| Command | Purpose |
|---------|---------|
| `shed list [--all] [-s <server>] [-v]` | List sheds (default server, or all servers) |
| `shed start <name> [--timeout <dur>]` | Start a stopped shed |
| `shed stop <name>` | Stop a running shed (state kept) |
| `shed delete <name> [--force/-f]` | Delete a shed — destroys the shed and its volume (`--force` skips confirm; required with `--json`) |
| `shed reset <name> [--force/-f]` | Discard the per-shed writable upper (in-VM changes); keeps the lower image and the workspace. Shed must be stopped |
| `shed network rules [-s <server>]` | The rule sets a server offers (built in or the server's own), their hosts and ports, and the default sets |
| `shed network show <name>` | A shed's network mode; for a gated shed its rule sets, any the server no longer has, audit, and the gate's state (`loaded`, or `refused`/`down`: the shed is closed) |
| `shed network log <name> [--denied] [--limit N] [--since 10m] [-f]` | What the gate allowed and refused for a gated shed, newest last; `--denied` keeps the refusals, `-f` follows (a line "… some lines were skipped" marks where it fell behind the log) |

```bash
shed create scratch
shed create codelens --repo charliek/codelens
shed create myproj --local-dir ~/projects/myproj
shed create big --repo org/large-repo --timeout 30m
shed create untrusted --repo https://github.com/someone/tool.git --mounts none --network isolated   # hardened: no host dirs, internet only (Firecracker)
shed create agent --repo org/app --mounts none --network gated --rules github,packages   # only GitHub and package registries (Firecracker)
```

`shed list -v` shows `OWNER` (a service client, or `-`), `USER` (the person the
shed belongs to, when a listed shed has one), `MOUNTS` (`all`, `none` or names)
and `NETWORK` (`open`/`isolated`/`none`) columns.

On a server with users you see only your own sheds (an admin sees all, and may
stop and delete but not enter others'). A user who is not an admin is refused
`--local-dir`, `--add-dir`, named `--mounts` and a non-default `--image`.

| Command | Purpose |
|---------|---------|
| `shed assign <shed> <user>` | Admin: give a shed that has no user (made before the server had users) to a user |
| `shed users refresh` | Admin: fetch the server's GitHub logins' keys now |

## Interactive access & sessions

| Command | Purpose |
|---------|---------|
| `shed attach <name> [-S <session>] [--new] [--tmux]` | Open the shed as a roost tab with a local roost app running, else attach to a persistent tmux session (creates if absent). Detach from tmux: `Ctrl-B D` |
| `shed console <name>` | Direct bash shell; ephemeral (dies on disconnect). Auto-starts a stopped shed |
| `shed exec <name> <command...> [-S <session>]` | Run a single command over SSH; argv is passed through verbatim (not a shell) |
| `shed sessions [shed] [--all] [--tmux]` | List each shed's roost tabs and tmux sessions (one shed, default server, or all servers) |
| `shed sessions kill <shed> <session> [--tab <id>] [--tmux]` | Close a roost tab of that title, or kill the tmux session |

```bash
shed attach codelens
shed attach codelens -S debug
shed exec codelens git status
shed exec codelens bash -lc "cd /workspace && npm test"   # shell features need an explicit shell
shed sessions --all
shed sessions --tmux                                      # tmux rows only, even with roost running
```

`--tmux` (or `SHED_ATTACH=tmux`) forces the tmux path on all three; without a
local roost app it is what runs anyway.

**Native machines.** `shed` targets sheds only; native-machine kickoff is moving to
roost's palette (S4, [`charliek/shed#326`](https://github.com/charliek/shed/issues/326)),
with nothing to run today.

## Credential sources

A server asks one of your machines only for the credentials a new shed holds
(an SSH key, a GitHub token, API keys, an envsecrets login): your credential
source. The first machine to connect becomes it; others are refused and keep
retrying. A pin is only moved, never unbound.

| Command | Purpose |
|---------|---------|
| `shed source status [--json]` | Which machine is the source, and whether it is connected |
| `shed source ls [--json]` | Every machine that has presented itself for you |
| `shed source use [--] <machine>` | Make another machine the source (full id, 8+ hex id prefix, or exact name); the new one answers within about 30 s |
| `shed provision <name> [--status]` | Deliver credentials into a running shed again, or finish what a create left owed; `--status` prints the delivery record |

`--user <name>` (admin) acts on another user's source. A script key cannot use
these commands.

## Port forwarding (tunnels)

| Command | Purpose |
|---------|---------|
| `shed tunnels start <shed> [-t <port\|local:remote>]... [-p <profile>] [-d] [--replace]` | Open tunnels (`-d` = background) |
| `shed tunnels stop [shed] [--all]` | Stop tunnels |
| `shed tunnels list [-v] [--json]` | List active tunnels |
| `shed tunnels config <shed> [-p <profile>] [-t ...]` | Preview the mapping without starting |

```bash
shed tunnels start myproj -t 3000 -d
shed tunnels start myproj -t 4501:4096
shed tunnels start myproj -p webdev -t 5432 -d
```

`-t` takes a bare `port` (same local+remote) or `local:remote`. Profiles live in `~/.shed/tunnels.yaml`. Background tunnels track PIDs in `~/.shed/tunnels.state`.

## File sync

| Command | Purpose |
|---------|---------|
| `shed sync <name> [-p <profile>] [-f <feature>] [--dry-run]` | Push local files into a shed per `~/.shed/sync.yaml` |

The `default` profile auto-runs on `shed create` (skip with `--no-sync`). For ad-hoc transfers use `scp`/`rsync`/`sftp` against the `shed-<name>` hosts written by `shed ssh-config`.

## IDE integration

| Command | Purpose |
|---------|---------|
| `shed ssh-config [name] [--all] [--install] [--dry-run] [--uninstall]` | Generate/install SSH config entries for Cursor/VS Code Remote-SSH |

```bash
shed ssh-config --all --install --dry-run   # preview
shed ssh-config --all --install             # apply (managed block in ~/.ssh/config)
```

## Snapshots

A snapshot captures a **stopped** shed's rootfs as a named, immutable artifact; new sheds spawned from it get a fresh identity.

| Command | Purpose |
|---------|---------|
| `shed snapshot create <shed> <snap> [--comment "..."]` | Capture a stopped shed |
| `shed snapshot list` / `shed snapshot info <snap>` | List / inspect snapshots |
| `shed snapshot delete <snap> [-f]` | Remove a snapshot (spawned sheds remain independent) |
| `shed create <new> --from-snapshot <snap>` | Spawn a shed from a snapshot |

## Images

Rootfs images are content-addressed OCI artifacts in variants `base` / `full`; tags point at digests, Docker-style. Most users never touch these — `shed create` pulls what it needs.

| Command | Purpose |
|---------|---------|
| `shed image ls` | List image tags (alias: `list`) |
| `shed image pull <docker-ref> [-t <tag>] [--platform <p>]` | Pull a Docker/OCI ref into the blob store and advance a tag (replaces the old `build --from`) |
| `shed image build [context] -n <name> [-f Dockerfile] [--target <stage>] [--platform <p>] [--force]` | Build a rootfs image from a Dockerfile |
| `shed image tag <src> <new-tag>` | Point a new tag at an existing image |
| `shed image rm <name> [--force]` | Remove a tag (alias: `delete`; the blob is garbage-collected later by `prune`) |
| `shed image prune [--dry-run] [--force]` | Remove cached images not referenced by config or any shed |
| `shed image push <tag-or-digest> <dest-ref> [--local]` | Push an image to a registry, byte-perfect |
| `shed image inspect` / `history` / `save` / `load` | Inspect a manifest, show layer history, or export/import an OCI-layout tar |

`shed image build` no longer has `--size` or `--from`: a shed's writable size is set per-shed with `create --upper-size`, and pulling a prebuilt ref is now `shed image pull <ref>`.

## System (disk usage)

| Command | Purpose |
|---------|---------|
| `shed system df [--all] [-s <server>] [-v] [--json]` | Disk usage: image cache, per-shed rootfs, orphans |
| `shed system prune [--images] [--instances] [--logs] [--orphans] [--until <dur>] [--dry-run] [--force] [--all]` | Reclaim space (additive scopes; previews before mutating) |

```bash
shed system df -v
shed system prune --dry-run
shed system prune --instances --until 1h --force
```

## Utility

| Command | Purpose |
|---------|---------|
| `shed version [-v]` | Version (`-v` includes build/dependency detail) |
