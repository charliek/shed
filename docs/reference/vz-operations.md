# VZ Operations (macOS Apple Silicon)

This guide covers day-to-day operations with the VZ backend.

VZ support is currently Apple Silicon-only.

## Basic Operations

### Create a shed

```bash
# Basic creation
shed create myproject --backend=vz

# With a git repository
shed create myproject --backend=vz --repo=git@github.com:user/repo.git

# With a local directory (mounted via VirtioFS)
shed create myproject --backend=vz --local-dir=/path/to/project

# With custom resources
shed create myproject --backend=vz --cpus=4 --memory=8192
```

### Start and stop

```bash
shed start myproject
shed stop myproject
```

### Delete

```bash
shed delete myproject
```

### List sheds

```bash
shed list
```

## Local Directory Mounting

When using `--local-dir`, the host directory is shared with the VM via VirtioFS and mounted at `/home/shed/<basename>` inside the guest, where `<basename>` is the last path segment of the host directory. Changes on either side are immediately visible to the other, and the shed lands there on login.

```bash
shed create myproject --backend=vz --local-dir=~/projects/myapp
shed console myproject
# Inside the VM: lands in /home/shed/myapp, the contents of ~/projects/myapp
```

To mount additional reference directories alongside the primary one, repeat `--add-dir` (valid only with `--local-dir`). Each is mounted at `/home/shed/<basename>` as a sibling:

```bash
shed create myproject --backend=vz \
  --local-dir=~/projects/myapp \
  --add-dir=~/projects/shared-lib
# /home/shed/myapp and /home/shed/shared-lib are both VirtioFS-backed
```

No two mounted directories may share a basename, and dotfile basenames are rejected. `--local-dir`/`--add-dir` are mutually exclusive with `--repo`. If the VirtioFS mount fails (e.g., the guest kernel lacks `CONFIG_VIRTIO_FS`), the create or start operation will fail with an error.

## Mounts

A shed gets the mounts configured under the `mounts:` section of `server.yaml` that its `--mounts` selection names (all of them by default), bound into the VZ VM via VirtioFS; an unselected mount's VirtioFS device is not attached. Changes are immediately visible on both sides, similar to Docker bind mounts.

Read-only mounts (`readonly: true`) are enforced as read-only at the mount level. Writable mounts (`readonly: false`) reflect changes immediately in both directions.

Configure mounts in `server.yaml`:

```yaml
mounts:
  claude:
    source: ~/.claude
    target: /home/shed/.claude
    readonly: false
```

The legacy `credentials:` key is still honored as a fallback when `mounts:` is absent.

## Provisioning

Provisioning hooks execute in the VM via vsock, identically to Firecracker. Mounts are bound via VirtioFS before hooks run.

For the full sequence of operations during create, start, stop, and delete (including how VZ differs from other backends), see [Shed Lifecycle](provisioning.md#shed-lifecycle). For hook configuration, see [Provisioning](provisioning.md).

## Restarting the server

From v0.9.1, VZ VMs outlive `shed-server`: `brew services restart shed` and `brew services stop shed` leave running sheds running, and the next server start re-adopts them. To stop sheds, run `shed stop <name>` first.

```bash
shed stop <name>              # for each shed you want stopped
brew services restart shed
```

A restart can take up to about 30 s while `shed-server` shuts down gracefully. If the server cannot come back, the VMs keep running unmanaged until it does. A foreground `shed-server` stopped with Ctrl-C no longer stops its VMs either. Upgrading from 0.9.0 stops running sheds once; see the [v0.9.0 to v0.10.0 guide](../upgrades/v0.9.0-to-v0.10.0.md#macos-vz-running-sheds-stop-once).

## Inspecting VMs

### Metadata

Each instance stores metadata at:

```
~/Library/Application Support/shed/vz/instances/<name>/metadata.json
```

```bash
cat ~/Library/Application\ Support/shed/vz/instances/myproject/metadata.json | jq .
```

### vfkit process

```bash
ps aux | grep vfkit
```

### Socket files

Each VM creates per-port Unix sockets:

```bash
ls ~/.shed/vz/sockets/
# myproject-1024.sock  (console)
# myproject-1026.sock  (message bus: health, plugins)
```

## Networking

VZ uses NAT networking provided by Apple's Virtualization.framework. The guest obtains an IP address via DHCP through `systemd-networkd`.

From the host, `shed` commands communicate with the VM over vsock (Unix sockets), not TCP. `shed list` and the API still report a `127.0.0.1` IP for running VZ sheds (so the field has a sensible value in JSON output), but service traffic itself routes through `DialService`'s vsock TCP-proxy hop rather than that IP.

An `open` shed uses this NAT. On an Apple Silicon build the other [network modes](network.md#restricted-modes-on-vz) (`isolated`, `gated` and `none`) are held by a per-shed [network helper](#the-network-helper) instead. A guest in `open` reaches whatever the Mac's NAT reaches, including the Mac itself and its LAN. `--mounts` works on VZ as on Firecracker.

## The network helper

A shed created `isolated`, `gated` or `none` has a **network helper**, started by `shed-server` before the VM and gone when the shed stops. It is the same `shed-server` binary run as a hidden subcommand (`shed-server vz-net holder` and `shed-server vz-net stack`; nothing to install or sign), as two processes in their own process group:

- the **holder** binds the VM's network socket and keeps it for the shed's life, and answers the server's control connection;
- the **stack child**, which the holder starts and restarts, runs the user-mode network stack and applies the shed's mode.

The helpers outlive `shed-server`, as the VMs do. An `open` shed has none: no process, socket, record or file is made for it.

### Files

| What | Where |
|---|---|
| Launch record (0600), one per restricted shed | `<state_dir>/vz-net/<16 hex>.json` |
| Socket directory (0700): the VM's network socket, the control socket and vfkit's own socket | `<socket_dir>/n/<16 hex>/` |
| Helper log | `vz-net.log` in the shed's instance directory |
| A `gated` shed's audit file | `network-audit.jsonl` in the shed's instance directory (kept across stop, removed with the shed) |

The 16 hex digits identify one shed's incarnation; the record names the shed. The server is the only writer of the record, and it acts on a helper only after checking the record against the helper's process (pid, start time and arguments) and a challenge on the control socket. Do not edit or remove these files by hand while the shed exists.

### Lifecycle

| Event | What happens |
|---|---|
| Create, start | The server writes the record, starts the helper, pushes the shed's state (mode, rule sets, `allow_cidrs`, resolvers) and starts the VM only once the helper forwards under that state. A helper that is not forwarding within 5 s fails the start; nothing falls back to open |
| Stop, delete | The VM, the holder and the child are stopped and verified gone before the record, the socket directory and the shed's vsock sockets are removed. A `gated` shed's audit file is kept on stop |
| Server restart | The helpers keep running. The server adopts each one from its record (in the background, 2 s per helper, so open sheds and requests are never delayed), pushes it the state resolved from the current config (a removed rule set or a changed audit switch takes effect at once, closing connections it no longer allows) and replaces its stack child if it is another build |
| A helper that cannot be verified | The shed is stopped (its VM, then what can be verified of the helper), and reported as an [error](#network-enforcement-unverified) |
| A helper whose replacement child never applies the current state | When the server finds a holder whose stack child is of another build, it asks the holder to replace the child. If the old child is retired but the new one does not start, the network stays closed and the server waits up to 10 seconds for a child of this build to apply the shed's current state. If none does, or a child of another build does, the shed is stopped. A stop of the server during that wait leaves the shed, its VM and its helper as they are for the next server to adopt: a server stop never stops a VZ shed's VM |
| Stack child dies | The network is closed (nothing is forwarded) until the holder restarts the child with the shed's state. A guest connection is reset when the child is told to stop; a killed child cannot, so those connections hang until their application times out |
| Holder dies | The network stays closed until the shed restarts |
| Mac sleeps | Nothing to do: the lease is one day, and the guest's time service takes the Mac's time from the gateway |

### Network enforcement unverified

When the server cannot show that a restricted shed's forwarding is held (its helper cannot be verified, a teardown could not be completed, or a launch record cannot be read), it does not claim the fence is closed. The shed's status is `error` with the reason `network enforcement unverified`. Its network route answers `503 NETWORK_ENFORCEMENT_UNAVAILABLE`, and a start or snapshot of it is refused with the same code. The server keeps the record and the files, retries the teardown every few seconds, and a read of the records again on each retry; no shed is touched on the strength of a record it cannot read.

To find the cause and recover:

1. Read the server log for lines beginning `vz-net:` (`ERROR: vz-net: shed <name>: ...` names the shed and what could not be verified), and the shed's `vz-net.log` in its instance directory.
2. List the helper processes: `ps -axo pid,ppid,pgid,command | grep 'vz-net'`. A holder and its child per running restricted shed is normal.
3. Wait for a retry. A cause that is only a delay (a process still exiting) clears on its own.
4. If it persists, stop the shed. When the server can verify the holder and child gone from the record (by pid and start time), the record and files are removed and the shed can start again. Restarting `shed-server` re-reads every record.
5. As a last resort, delete the shed: the delete is refused until the helper is verified gone, and removes nothing it cannot verify. Do not kill a helper by pid by hand unless its record has already been removed.

### Memory

Each helper is two copies of the `shed-server` binary, about 22 to 32 MB resident each: **about 45 to 55 MB per restricted shed**, on top of the VM's own vfkit process. An idle helper uses next to no CPU. Open sheds have none.

### Name and `socket_dir` length

A Unix socket path on macOS is at most 104 bytes, and every socket a restricted shed uses must fit. A restricted create whose paths would overflow is refused up front with `400 INVALID_REQUEST` naming `vz.socket_dir`, and nothing is left behind. The longest path is the shed's vsock socket, `<socket_dir>/<name>-<port>.sock` (the port is four digits), and it must stay under 104 bytes: the shorter `vz.socket_dir` is, the longer a name may be. Keep `vz.socket_dir` short (a path under the home directory is plenty).

Open sheds are not checked and keep an older limit: on the default `socket_dir`, a name of 61 characters or more makes the create fail after about a minute with "agent health check failed", with nothing logged about the path. Keep shed names short in any mode.

### macOS Local Network privacy

When `shed-server` runs under a LaunchAgent (`brew services`), macOS may block the helper's connections to addresses on your local network until the server is allowed in **System Settings → Privacy & Security → Local Network**. The visible effect is on a resolver that is itself on the LAN (a router or a home DNS server): lookups from a restricted shed fail (`SERVFAIL`). The server logs nothing for this case: its `resolver_unavailable` warning means only that it could not read macOS's resolver list or found no usable nameserver in it. A restricted shed never reaches more because of it: the fail is closed. Either allow the server under Local Network, or set `network.gate.resolvers` to a public resolver:

```yaml
network:
  gate:
    resolvers: ["1.1.1.1"]
```

Without `resolvers` the helper asks the nameservers macOS reports for its default resolver (`scutil --dns`, loopback excluded), re-read every 30 s so a change of network is followed. With none, lookups answer `SERVFAIL`.

### Sheds from an older server

A shed's mode never changes. A server of this release or later that cannot enforce a shed's stored mode (a build without the helper, or a mode it does not know) refuses to start that shed with `503 NETWORK_ENFORCEMENT_UNAVAILABLE` rather than start it open. An older release (every v0.14 release and earlier) has no such check: it starts a restricted VZ shed open. See the [v0.14 to v0.15 guide](../upgrades/v0.14-to-v0.15.md#rolling-back) before rolling a server back.

## Docker Inside VZ

Docker is pre-installed in the VZ rootfs image. It starts automatically via systemd:

```bash
shed console myproject
docker ps
docker run hello-world
```

## Debugging

### Manual health check

```bash
# Connect to the message bus socket (health checks use system:health namespace)
nc -U ~/.shed/vz/sockets/myproject-1026.sock
```

### View console log

Each VM writes boot and console output to a log file:

```bash
cat ~/Library/Application\ Support/shed/vz/instances/myproject/console.log
```

### Check vfkit process

```bash
ps aux | grep vfkit
```

### View instance metadata

```bash
cat ~/Library/Application\ Support/shed/vz/instances/myproject/metadata.json
```

## Image store on an external drive

macOS asks for permission before `shed-server` can read a state directory on an external drive (`/Volumes/...`). The same applies to protected folders such as `~/Documents`, `~/Desktop` and `~/Downloads`. The prompt asks to allow access to the volume or folder, and names the process macOS holds responsible: the server under the brew service, or your terminal app when you run `shed-server` from a terminal.

### What the log shows

Before it starts the backend, the server reads each state directory once and names them:

```text
Checking state directories: /Volumes/ext/shed/vz, /Volumes/ext/shed/vz/instances, /Volumes/ext/shed/vz/snapshots, /Volumes/ext/shed/vz/uppers, /Users/me/.shed/vz/sockets
```

If nobody answers the prompt, for example on a headless Mac or a service started at login, startup waits at that directory. After 10 seconds, and then every minute, it logs:

```text
shed-server: startup is still waiting on /Volumes/ext/shed/vz (checking state directory) after 10s. macOS may be waiting for permission to access it (external drives, and folders like Documents, need it). Answer the "Shed Server" prompt on this Mac's screen, or grant Full Disk Access to <path> in System Settings → Privacy & Security → Full Disk Access. It continues on its own once access is granted.
```

`<path>` is what to grant access to, with symlinks resolved. Under brew it is `$(brew --prefix)/opt/shed/libexec/ShedServer.app`. A server that does not run from `ShedServer.app`, such as a development build, names its own executable in both places. Answer the prompt or grant Full Disk Access, and startup continues without a restart. The same line with `resuming running sheds` in place of `startup` can appear later, from the background walk that reconnects running sheds.

If the prompt was answered with **Don't Allow**, the read fails instead and the server logs a warning:

```text
Warning: cannot read /Volumes/ext/shed/vz: open /Volumes/ext/shed/vz: operation not permitted. macOS denied access; grant Full Disk Access to <path> in System Settings → Privacy & Security → Full Disk Access, then restart shed-server.
```

The check itself is not fatal, but a later step that needs the directory can still fail. Opening the audit log next to `instance_dir`, for example, stops startup when that directory is unusable.

Read the log with:

```bash
tail -f "$(brew --prefix)/var/log/shed-server.log"
```

### Grant Full Disk Access

1. Open **System Settings → Privacy & Security → Full Disk Access**.
2. Click **+**, press **Cmd-Shift-G**, paste the `<path>` from the log line, press **Return**, and click **Open**.
3. Make sure its switch is on.

After a **Don't Allow**, restart the server once access is granted. Running sheds keep running across the restart.

```bash
brew services restart shed
```

### Across upgrades

Whether a grant survives `brew upgrade shed` depends on what macOS records it against:

| Server installed as | Grant recorded against | After an upgrade |
|---|---|---|
| A bare executable | Its absolute path, which includes the Homebrew version directory | macOS asks again |
| An app bundle signed with the same identity in every release | The bundle identifier and its signing requirement | The grant carries over |

From this release the brew formula installs `shed-server` as the second kind: `$(brew --prefix)/opt/shed/libexec/ShedServer.app`, bundle ID `ai.stridelabs.shed-server`, Developer ID signed by the release build. `bin/shed-server` is a symlink into it, and the brew service still runs `opt/shed/bin/shed-server`. The grant therefore persists across upgrades, as long as it is not revoked or reset.

The upgrade that introduces the bundle prompts one more time, because the server's identity changed. Answer it on the Mac's screen, or grant Full Disk Access to the bundle path above before or after upgrading.

When you start `shed-server` from Terminal instead of the brew service, the prompt names Terminal, not Shed Server, and the grant belongs to Terminal.

The bundle has no Dock icon (`LSUIElement`), and opening it by double-click does nothing useful.

## Time synchronization

VZ guests keep their clock correct two ways:

- **`systemd-timesyncd`** provides standard network time discipline (SNTP).
- **`shed-agent`** periodically steps the system clock forward to the host-backed RTC. This covers host **sleep/suspend**: while the host sleeps, the paused guest's wall clock (`CLOCK_REALTIME`, derived from a frozen counter) falls behind real time and gets no resume event to correct it. The RTC keeps real time across the pause, so the agent re-syncs from it within ~30 s of a large drift — before `timesyncd`'s next network poll would. Without this, a guest resumed after a long sleep can be hours behind, which breaks AWS SigV4/STS signing, TLS validity windows, and token expiry.

Verify inside a shed:

```bash
timedatectl                                  # "NTP service: active"
sudo journalctl -u shed-agent | grep clock-sync
# clock-sync: started (checking the host RTC every 30s, stepping when drift > 30s)
# ...and after a host sleep, the correction:
# clock-sync: stepped clock forward 2h3m0s (system ... -> RTC ...)
```

On an **older image** built before this shipped (no `systemd-timesyncd`, so `timedatectl` shows `NTP service: n/a`), step the clock from the correct RTC manually, then re-pull a current image:

```bash
sudo timedatectl set-time "$(cat /sys/class/rtc/rtc0/date) $(cat /sys/class/rtc/rtc0/time)"
```

## macOS-Specific Notes

- **Code signing**: The shed-server binary must be signed with the `com.apple.security.virtualization` entitlement.
- **No `/proc`**: Process identification uses `ps -p <pid> -o comm=` instead of reading `/proc/<pid>/cmdline`.
- **Console device**: VZ uses `hvc0` (virtio console) instead of Firecracker's `ttyS0`.
- **vfkit subprocess model**: Each VM runs as a separate vfkit process. Stopping a VM sends SIGTERM, then SIGKILL after timeout. vfkit runs in its own process group so a launchd restart of `shed-server` does not kill it (v0.9.1+).
- **Socket naming**: Per-port sockets follow the pattern `<name>-<port>.sock` in the socket directory.
