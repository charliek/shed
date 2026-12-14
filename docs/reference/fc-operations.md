# Firecracker Backend Operations

This guide covers common operations and troubleshooting for the Firecracker backend. Ensure your server has Firecracker enabled in `enabled_backends` and is running on Linux.

## Basic Operations

### Creating a Shed

```bash
# Create with default settings
shed create myproject --backend=firecracker

# Create with custom resources
shed create myproject --backend=firecracker --cpus=4 --memory=8192

# Create from a git repository
shed create myproject --backend=firecracker --repo=https://github.com/user/repo.git

# Mount a local host directory at /home/shed/<basename> (requires 9P kernel support)
shed create myproject --backend=firecracker --local-dir ~/projects/myproject

# Mount additional reference directories alongside it (valid only with --local-dir)
shed create myproject --backend=firecracker \
  --local-dir ~/projects/myproject \
  --add-dir ~/projects/shared-lib
```

`--local-dir` mounts the host directory at `/home/shed/<basename>` (the last
path segment of the host directory) over 9P, and the shed lands there on login.
Each `--add-dir` mounts another host directory at `/home/shed/<basename>` as a
sibling. No two mounted directories may share a basename, dotfile basenames are
rejected, and `--local-dir`/`--add-dir` are mutually exclusive with `--repo`.

The `shed` CLI makes the path absolute and cleans it before sending. The CLI
and the API first check that the directory exists, following symbolic links,
so a dangling symbolic link is reported as missing (`does not exist`) and a
symbolic link to a file as `is not a directory`. The server
then refuses a path that contains a symbolic link at create, naming the link
(recreate the shed with the real path in `--local-dir` or `--add-dir`); a
direct API caller's relative path is refused (`local_dir "<path>" must be an
absolute path`), as is one with a `.` or `..` component. A shed created earlier
whose recorded path passes through a symbolic link fails to start. Serving host
directories needs Linux 5.6 or newer (`openat2`); without it a project
directory fails create and start, and `shed-server doctor` reports `openat2` as
`FAIL`. See
[Security › Host directories](security.md#host-directories-on-firecracker).

### Starting and Stopping

```bash
# Start a stopped shed
shed start myproject

# Stop a running shed
shed stop myproject
```

### Connecting

```bash
# Open a console session
shed console myproject

# Run a command
shed exec myproject -- ls -la

# Attach to a tmux session
shed attach myproject
```

### Deleting

```bash
# Delete a shed (removes all data)
shed delete myproject

# Delete without confirmation
shed delete myproject --force
```

## Mounts

A shed gets the mounts configured under the `mounts:` section of `server.yaml` that its selection names (`shed create --mounts`; all of them by default), bound into the Firecracker VM via 9P over the TAP bridge network. Each mount directory gets its own TCP-based 9P server; an unselected mount gets none for that shed. See [Configuration › Mounts](configuration.md#mounts). Changes are immediately visible on both sides, similar to Docker bind mounts.

The legacy `credentials:` key is still honored as a fallback when `mounts:` is absent.

The config loader expands `~`, cleans the `source` and refuses a non-absolute source or an existing non-directory. The server then opens the cleaned path without following links: a mount whose `source` later goes missing, gains a symbolic link or stops being a directory is skipped and logged (a symbolic link is also warned about at start and failed by `shed-server doctor`). Write the real absolute path.

Read-only mounts (`readonly: true`) are enforced by the host server as well as by the guest mount: every change answers `EROFS`. Writable mounts (`readonly: false`) reflect changes immediately in both directions.

### Verifying Mounts

```bash
# Check mount directories were bound
shed exec myproject -- ls -la /home/shed/.claude/

# Test SSH access to GitHub (with the SSH agent forwarding extension)
shed exec myproject -- ssh -T git@github.com
```

### Private Repository Access

For private repos, ensure:
1. SSH credentials are configured under `mounts:` in `server.yaml`
2. `GIT_SSH_COMMAND` is set in your env file (`~/.shed/env`)

```bash
# Example env file for SSH git access
cat ~/.shed/env
GIT_SSH_COMMAND=ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /home/shed/.ssh/id_ed25519
```

Warning: The `GIT_SSH_COMMAND` above disables host key checking with `StrictHostKeyChecking=no` and `UserKnownHostsFile=/dev/null`, which is insecure and intended only for CI or ephemeral environments; prefer pre-populating `known_hosts` with `ssh-keyscan` or using a dedicated deploy key.

## Provisioning

Shed supports automatic provisioning via `.shed/provision.yaml` in your repository. This works the same as Docker but uses vsock for execution.

### Provisioning Flow

Provisioning hooks work the same as all backends — mounts are bound via 9P, then hooks execute via vsock. For the full sequence of operations during create, start, stop, and delete (including when mounts are set up relative to hooks), see [Shed Lifecycle](provisioning.md#shed-lifecycle).

### Skip Provisioning

```bash
# Create without running hooks
shed create myproject --backend=firecracker --repo=https://github.com/user/repo.git --no-provision
```

### Check Provisioning Logs

```bash
# View install hook output
shed exec myproject -- cat /var/log/shed/install.log

# View startup hook output
shed exec myproject -- cat /var/log/shed/startup.log

# View shutdown hook output
shed exec myproject -- cat /var/log/shed/shutdown.log

# Check provisioning state
shed exec myproject -- cat /var/log/shed/.provision_state
```

### Example provision.yaml

```yaml
hooks:
  install: .shed/scripts/install.sh    # Runs once on create
  startup: .shed/scripts/startup.sh    # Runs on every start
  shutdown: .shed/scripts/shutdown.sh  # Runs before stop/delete

env:
  MY_VAR: "value"

timeout: 30m
```

## Inspecting VMs

### List All Sheds

```bash
shed list
```

### View VM Metadata

VM metadata is stored in JSON files:

```bash
cat /var/lib/shed/firecracker/instances/myproject/metadata.json
```

Example output:
```json
{
  "version": 1,
  "name": "myproject",
  "status": "running",
  "created_at": "2024-01-15T10:30:00Z",
  "backend": "firecracker",
  "cid": 101,
  "pid": 12345,
  "ip_address": "172.30.0.2",
  "tap_device": "shed-tap-0",
  "cpus": 2,
  "memory_mb": 4096,
  "rootfs_path": "/var/lib/shed/firecracker/uppers/myproject/upper.ext4",
  "upper_path": "/var/lib/shed/firecracker/uppers/myproject/upper.ext4",
  "upper_size_bytes": 5368709120,
  "lower_digest": "sha256:abc123...",
  "mount_selection": {"mode": "selected", "names": ["claude"]},
  "network_profile": "isolated"
}
```

`mount_selection` is `{"mode": "all"}` for a shed with every server mount, and
`network_profile` is `open`, `isolated`, `gated` or `none` (a [network mode](network.md)); a shed created before these existed
has neither (every mount, open). A shed a [service client](security.md#service-clients)
created also has `"owner": "<client name>"`.

### Check VM Process

```bash
# Find the Firecracker process
ps aux | grep firecracker | grep myproject

# Check VM resource usage
top -p $(cat /var/lib/shed/firecracker/instances/myproject/metadata.json | jq -r '.pid')
```

### View Network Interfaces

```bash
# List TAP devices
ip link show | grep shed-tap

# Show bridge status
brctl show shed-br0
# Or with ip command
bridge link show
```

## Networking

### Test VM Connectivity

```bash
# Ping the VM from host
ping 172.30.0.2

# SSH into the VM (if SSH is configured)
ssh shed@172.30.0.2
```

### Port Forwarding

Port forwarding works via the VM's IP address:

```bash
# Forward local port 3000 to VM port 3000
ssh -L 3000:172.30.0.2:3000 shed@172.30.0.2 -N

# Or use shed tunnels (if implemented for firecracker)
shed tunnel myproject 3000:3000
```

### Inside the VM

```bash
# Check network configuration
shed exec myproject -- ip addr show

# Test internet connectivity
shed exec myproject -- curl -I https://google.com
```

## Network profiles

An `isolated` shed (`shed create --network isolated`, or `network.default_profile:
isolated`) reaches the internet and nothing else, a `gated` shed
(`--network gated --rules github`) reaches only the hosts in its rule sets, and a `none` shed
(`--network none`) reaches no network at all. shed-server enforces all three with
two nftables tables of its own, named after the server's `name:` with every
character outside `[A-Za-z0-9_]` replaced by `_` (`shed_my_server` for
`my-server`). What they block is in [Security › Network
profiles](security.md#network-profiles) and [Network](network.md); the table watch
runs every second while a `gated` or `none` shed exists, and the start-up rebuild can be held
(see [Network](network.md#how-the-firewall-is-kept)). This section is the operational side.

### Inspect the rules

```bash
sudo nft list table inet shed_my_server     # host input and forwarding drops, the blocked ranges
sudo nft list table bridge shed_my_server   # anti-spoofing and shed-to-shed drops on shed-br0
```

The tables exist only while something needs them (an `isolated`, `gated` or `none` shed exists, or
the default profile is one of them). A gated shed also puts its address in the `gated4` set and the redirect to the gate in the `inet` table's NAT chain. Each isolated shed is a set element: its
TAP, MAC and IP. `shed list -v` shows each shed's profile in the `NETWORK`
column.

### Log lines

```bash
journalctl -u shed-server | grep -i 'network policy'
```

| Line | Meaning |
|------|---------|
| `Network policy: tables bridge/inet shed_<name> installed (N guarded shed(s), default profile …)` | `serve` start rebuilt the tables from shed metadata. |
| `ERROR: network policy: could not install tables shed_<name> for N guarded shed(s): …; setting their TAPs down until the rules apply` | The rebuild at start failed. Every isolated shed's TAP is down (no network) until a later check applies the rules. |
| `ERROR: network policy: table bridge/inet shed_<name> is missing (flushed by something else?); reapplying` | The 30 s check found a table gone (`nft flush ruleset`, a firewall reload). Isolated sheds were open from the flush until now. Followed by `tables shed_<name> reapplied` on success. |
| `ERROR: network policy: an earlier apply of tables shed_<name> failed; reapplying` | A previous change could not be applied; the check retries it. |
| `ERROR: network policy: cannot ensure tables shed_<name>: …; setting guarded sheds' TAPs down` | The reapply failed. Isolated sheds are cut off until it succeeds. |
| `Network policy: tables shed_<name> are in place again; setting guarded sheds' TAPs up` | A later check applied the rules and restored the isolated sheds' network. |
| `ERROR: network policy: open shed <name>: its address binding is not in force and could not be put back (…); closing its N 9P server(s) …` | The check could not apply or verify the tables (or keep the bridge from learning MACs from link-local frames). That `open` shed's host directories and server mounts are closed until its next start; logged once per shed. A check that cannot verify tables applied before (`nft` removed) repeats the closure on every tick and logs the error once. |
| `ERROR: network policy: deleted the neighbour entry …` / `… forwarding entry …` | Once the tables were back, a host neighbour entry for an `open` shed's address named another MAC, or the bridge had its MAC on another port: a guest moved it while the rules were gone. The entry is deleted, and the host and the bridge learn the shed's own again. |

### `503 NETWORK_ENFORCEMENT_UNAVAILABLE`

Creating or starting an isolated shed fails with this when shed-server cannot
install its entry. The shed never runs unguarded. Check, in order:

1. `nft` is on shed-server's `PATH`: `command -v nft` (install with
   `sudo apt install nftables`).
2. shed-server runs as root. The deb's systemd unit does; a server started
   with only `setcap` capabilities cannot run `nft`.
3. The error text, also in the log, carries nft's own output.

Once `nft` works for the server, retry the create or start.

### Two servers on one host

Each server's tables are named from its `name:`, with every byte other than a letter, a digit or `_` turned into `_`, so two names can give one table name (`my-server` and `my.server` both give `shed_my_server`). Two servers on one host cannot both enforce network modes with the same tables: each would delete and rewrite the other's rules. A server therefore **claims** its table name when `serve` starts, with a lock file `/run/shed-netpolicy/shed_<name>.lock` (a directory owned by root, not writable by others) that it holds for its life. The second server to start with the same table name does not touch the tables at all: it logs

```text
ERROR: network policy: the nftables tables shed_my_server are held by shed-server pid 4242 (server "my-server"): two servers whose names give the same table name … cannot both enforce network modes on one host; … This server applies, repairs and deletes no nftables table, and creates and starts no isolated, gated or none shed (503), until it is renamed or the other stops and it restarts; its guarded sheds' TAPs are set down
```

and answers every create or start of an `isolated`, `gated` or `none` shed with `503 NETWORK_ENFORCEMENT_UNAVAILABLE`, naming the table. Open sheds are unaffected. Fix it by giving one server a `name:` that gives another table name (rename with care: a server's sheds are kept under its name), or by stopping the other.

`shed-server network teardown` takes the same lock, so it refuses while a server holds the table name (`stop shed-server serve first`).

**The tables outlive the lock.** The lock goes with its server's process, but the tables and the VMs behind them do not. So beside the lock each server writes the tables' **owner**, `/run/shed-netpolicy/shed_<name>.owner`: an identity of the server's `state_dir` (the first 16 hex digits of the SHA-256 of its absolute path; no path is written). A server that finds another identity there while the tables exist touches no table, refuses `isolated`, `gated` and `none` creates and starts with 503, and logs both identities and the fix:

```text
ERROR: network policy: the nftables tables shed_my_server are another server's (its state directory's identity is 3f1c…, this server's is 9a07…), and they exist: its VMs may still run behind them, so this server touches no table and enforces no network mode. Stop that server and run `shed-server network teardown --config <that server's config>`, or, once its VMs are gone, delete /run/shed-netpolicy/shed_my_server.owner; then restart this server
```

`shed-server network teardown` checks the owner the same way and refuses another server's tables unless `--force`; it removes the owner file with the tables. Tables that are gone are nobody's: the next server to claim the name becomes their owner. Two servers that share a `state_dir` share an identity, so give each server on one host its own `state_dir` (it holds the server's host key and certificates too).

Two servers on one host also share the bridge and its gateway address, so their gates need different ports (see the gate's ports below). A gate is told apart by its control socket, which is in each server's own socket directory, never by the server's name.

### The gate

A `gated` shed's traffic is carried by `shed-gate`, a program the server runs on the host as an unprivileged user. How it decides is in [Network](network.md#gated-sheds); this is the operational side.

**The binary.** `shed-gate` is looked up **beside** the running `shed-server` (`/usr/local/bin/shed-gate` for the deb, which installs both). The brew formula does not carry it: a Mac server runs VZ, which has no gated mode.

**The user.** The gate runs as the system user named by `network.gate.user` (default `shed-gate`), never as root, with no supplementary groups, and with no capabilities: its inheritable, permitted, effective and ambient capability sets are empty, and `no_new_privs` is set on every thread. It inherits the host's full bounding set (`CapBnd` in `/proc/<pid>/status`), which with `no_new_privs` set and the other sets empty cannot be used: no program it runs can gain a capability. The deb's postinst creates the default `shed-gate` on install and upgrade, before it restarts the server (idempotent: nothing happens when the user exists; the server reads the user's uid once, at start). `sudo shed-server setup` makes the same user (a system user with its own group, no home and no login shell) and is the way to make a custom `network.gate.user`, which the postinst never creates; run it once for that, for owner-only state directories and for the input accept (below). Without the user, a `gated` create answers `503 NETWORK_ENFORCEMENT_UNAVAILABLE` with `its user "shed-gate" does not exist …; run shed-server setup`.

**What `shed-server setup` prints for the gate:**

```text
=== Gate ===
Created the gate's system user shed-gate
Input accept: shed-br0 to the gate's ports 15080, 15443, 15000, 15353 (redirected connections only)
```

On a host whose `INPUT` policy is `drop`, a guest could not reach the gate without that accept. Setup inserts two `iptables` rules at the top of `INPUT`, each carrying the comment `shed-gate <server name>`: one for TCP to the four ports and one for UDP to the DNS port, both only from the bridge and only for connections the fence redirected (conntrack state `DNAT`). Check them with `sudo iptables -S INPUT | grep shed-gate`. Without a readable server config setup creates the user and skips the accept, and says so. A host whose input policy is accept needs no accept, and the added rules change nothing there. `shed-server network teardown` removes them.

**The ports.** The gate listens on the bridge's gateway address only, on four ports (`network.gate.ports`): HTTP `15080`, TLS `15443`, other TCP `15000` and DNS `15353`. **Two servers on one host share the bridge and its gateway address**, so a second server (a dev server beside the installed one, say) must choose four different ports or the second gate cannot bind. Config load refuses ports below 1024, repeated ports, and ports equal to the server's own `http_port`, `https_port` or `ssh_port`:

```yaml
name: my-server-dev
network:
  gate:
    ports: {http: 25080, tls: 25443, tcp: 25000, dns: 25353}
```

Rerun `sudo shed-server setup` for each server's config so its own input accept exists; the two are told apart by the server name in their comment.

**Lifecycle.**

| Event | What happens |
|-------|--------------|
| The first gated shed is created or started | The server starts the gate (the create is refused with 503 if it cannot) |
| The last gated shed stops or is deleted | The server stops the gate. A server with only open sheds never starts one |
| A gated shed is deleted, or its create fails | Its address is free once the gate acknowledges forgetting it: before it acknowledges a state that removes a shed, the gate replaces its four listening sockets, so what the shed left queued in them is dropped (connections reset, datagrams discarded). If the gate does not acknowledge a failed create's removal and cannot be verified stopped, the address, TAP and fence entry are kept (recorded in `gate-reserved/` beside the instance directory) and the removal is retried every second. The acknowledgement is recorded before the TAP is deleted, and only the TAP the create made (by its interface index) is deleted. After a server restart a kept TAP is set down and fenced as `none` until the gate acknowledges |
| The host's resolvers change (`/etc/resolv.conf`) | The table watch re-reads the file on every check (every 30 seconds, every second while the watch is fast). On a change it renders the fence with the new resolvers, and once that is applied restarts the gate with them; gated sheds are closed for the gap. A gate adopted at a server start that was started with other resolvers is replaced. A file that cannot be read keeps the current ones |
| A gated shed's VM exits on its own | The shed is recorded stopped, and the gate is asked to forget it; the removal is retried until the gate acknowledges it |
| `shed-server` restarts | The gate keeps running. The server finds it from its record (`gate.json`), checks the recorded start time, that the control socket's peer is that process, and a per-start token, then adopts it and pushes the whole state again. A running download survives. This needs `KillMode=process` in the service unit (see below) |
| The gate is of another build than the server (an upgrade changed it) | The server stops it and starts the new one. Gated sheds are closed for the gap and in-flight connections are cut. This happens only on an upgrade that changed the gate |
| The gate dies | The server sees the control socket close, restarts it with a backoff (half a second, growing to 30 seconds), and pushes the state. Gated sheds are **closed** in between (their TAPs are set down) and recover with nothing touched in the guest |
| A gate is found holding this server's ports with no matching record | It is not adopted. The server stops it only if it is its own (the gate's user, and this server's control socket on its command line: the socket's path is in the server's own runtime directory, so another server with the same name is not matched); otherwise it reports `gated` as unavailable |
| The process the record names does not answer as the gate on its control socket (another peer, another token) | It is never signalled, by the server or by `shed-server network teardown` (which refuses, naming its pid). Gated sheds stay closed and no gated shed's address is released until it answers (the server then stops it) or exits; the log names its pid |
| `net.ipv4.tcp_migrate_req` is not `0` | The gate refuses to start, and a removal it cannot make safe stops it: with it on, the kernel would move a replaced socket's queued connections to its successor instead of dropping them. Gated creates answer 503 until it is `0` (the default) |

**The service unit must stop only `shed-server`.** The gate leaves the server's session but stays in the service's cgroup, so a unit with systemd's default stop behaviour kills it, and every shed's VMM, on `systemctl restart shed-server`. The deb's unit and the one `sudo shed-server install` writes have `KillMode=process` under `[Service]`. A unit written by an older `shed-server install` lacks it. Run `sudo shed-server install` again: it overwrites `/etc/systemd/system/shed-server.service` with its current template, so your edits to that file are lost, and it runs `systemctl daemon-reload`. Or add the line under `[Service]` by hand and run `sudo systemctl daemon-reload`. Check it with `systemctl show -p KillMode shed-server` (it prints `KillMode=process`). Do not run `shed-server install` on a deb install: it would replace the package's unit.

**Where things are.** The record, the gate's own log and the audit log are in the server's state directory (the parent of `firecracker.instance_dir`); the control socket is in a directory under the server's `socket_dir` that belongs to the gate's user.

**The gate's user must be able to pass through every directory above its own two.** The server never changes a directory that exists. When a gated shed first starts the gate, the server makes any missing directory on that path mode `0711` (others may pass through, not list) and the gate's two directories `0700`, owned by the gate's user. It does this in one walk from the root that holds each directory open while it makes the next (so a directory renamed or replaced by a link meanwhile cannot redirect it), does not follow a symbolic link that is not root's or its own, and sets a mode only on a directory that walk made. A server with only open sheds makes and changes nothing there. Directories the server makes for itself anywhere on that path (its `state_dir`, the Firecracker state directory, `socket_dir`, the credential source bindings' directory) are made so others may pass (`0711` for owner-only ones, `0755` for `socket_dir`) whatever the umask, on a Firecracker server with a gate only, so an open shed created first cannot close the way. An existing directory is never changed: one the gate's user cannot pass, such as a state directory an earlier server made owner-only (`0700`) or a home directory further up, and an existing gate directory of another owner or mode, are left as they are. Before it starts the gate the server checks them, the create answers `503 NETWORK_ENFORCEMENT_UNAVAILABLE`, and the server logs one line naming the directory and the fix. `sudo shed-server setup` (an explicit operator step) gives others' search permission only to the directories the config names as the server's own (`state_dir`, `socket_dir`, `firecracker.instance_dir`) when they are on that path, owner-only, and owned by root or the server's user, and prints each change (`Gate: <dir> was mode 0700; made it 0711 …`). It never touches a parent of them, such as the Firecracker state directory above `instance_dir`: for that and any other directory, run the command the error names or choose another path:

```text
ERROR: gate: … cannot start: its user shed-gate (uid 997) cannot reach /srv/shed/state/gate: /srv/shed is mode 0700 (owner uid 0, group 0) and gives it no search permission; give others search permission on it (chmod o+x /srv/shed) or choose a directory it can reach
```

| What | Path with the deb's defaults |
|------|------------------------------|
| Gate record (pid, start time, build, ports) | `/var/lib/shed/firecracker/gate.json` |
| The gate's own log (its standard error) | `/var/lib/shed/firecracker/gate.log` |
| **Audit log** | `/var/lib/shed/firecracker/gate/audit.jsonl` |
| Control socket | `/var/run/shed/firecracker/gate/control.sock` |

The audit log is **not** the server's `audit.jsonl`. The gate rotates it by size: at 10 MiB the file becomes `audit.jsonl.1`, then `.2` and `.3`, and the oldest is dropped, so it holds at most four files' worth (about 40 MiB). Read it through `shed network log` rather than the file, which holds every shed's lines; `sudo jq` over the file works for an operator. The log's lines name a shed by name and creation time, and carry no request content.

**Log lines in the server's log:**

```bash
journalctl -u shed-server | grep -i 'gate\|network:'
```

| Line | Meaning |
|------|---------|
| `Warning: gate: … gated sheds cannot run` | The gate could not be configured at start (a bad gateway address, a missing path). Gated creates answer 503 |
| `ERROR: gate: … shed-gate did not start: …`, `… shed-gate exited at start: "…"` | The gate could not start; the line carries what the gate itself reported (or the last line it wrote to `gate.log`). Gated creates answer 503 with the same reason |
| `ERROR: gate: … cannot start: its user … cannot reach …` | A directory above the gate's own is in the way: see above |
| `Gate: N gated shed(s) set down as …, until the fence verifies and the gate acknowledges their state` | The gate is down or not yet holding the state. The shed is closed, and comes back by itself |
| `ERROR: gate: the state of N running gated shed(s) is not at the gate: …; they are closed until it is` | The server could not push the state after a start or restart |
| `Warning: network: gated shed X names rule set(s) … that this server does not have; they give it nothing` | A [missing rule set](network.md#a-rule-set-the-server-no-longer-has) |
| `Warning: gated shed X starts on a host with br_netfilter loaded, where the fence is not verified …` | The [residual](security.md#what-a-gated-shed-can-and-cannot-claim) on `br_netfilter` hosts |

**A gated shed has no network.** Run `shed network show <shed>`: `Gate: down` (or `refused`, with the reason) means the shed is closed on purpose. `down` while the server runs usually means the gate died and is restarting, or its binary is missing beside `shed-server`; check the server log and `ps -u shed-gate`. A `refused` gate says what it refused in the policy (a field it does not know, an oversize policy).

### An isolated shed has no network

If the rules could not be applied (at `serve` start, or after a table went
missing), shed-server sets the isolated sheds' TAPs down rather than leave them
unguarded. The shed is running, but nothing leaves it:

```bash
TAP=$(sudo jq -r .tap_device /var/lib/shed/firecracker/instances/myproject/metadata.json)
ip link show "$TAP"       # state DOWN
journalctl -u shed-server | grep -i 'network policy' | tail
```

Fix the cause from the log (usually `nft`, as above). The 30 s check then
applies the rules and sets the TAPs up again, or restart `serve`.

### Removing the tables and the gate

`sudo shed-server network teardown` deletes this server's two tables, stops
this server's gate, and removes the gate's input accept that `shed-server setup`
added. It touches nothing else (not the bridge, the NAT or `FORWARD` rules,
another table, or another server's gate), and lists the isolated, gated and none
sheds that are now unguarded. Run it only with `serve`
stopped: it refuses while a server holds the tables' name, and refuses tables
another server owns unless `--force` (see
[Two servers on one host](#two-servers-on-one-host)), and the next `serve` start
puts the tables back while a guarded shed exists. The gate's user stays; remove it with
`userdel` if you want it gone.

## Time synchronization

Firecracker guests keep their clock correct via **`systemd-timesyncd`** (network SNTP) — `timedatectl` reports `NTP service: active`. Unlike VZ, there is **no agent-side RTC resync**: Firecracker x86 emulates no RTC (`/sys/class/rtc/` is absent), so `shed-agent` logs a single `clock-sync: no RTC … idle` line at startup and does nothing further. That is by design — the guest clock is served by Firecracker's paravirtualized clock (kvm-clock/TSC), and Firecracker hosts don't sleep, so the host-sleep drift that the [VZ agent corrects from the RTC](vz-operations.md#time-synchronization) doesn't arise here.

## Storage

### VM Disk Layout

Each VM mounts an overlayfs stack in-guest: the shared, read-only lower
image (the content-addressed blob) plus a per-shed writable upper.

```text
/var/lib/shed/firecracker/
├── images/blobs/sha256/<digest>/   # Shared lower images (read-only)
│   ├── rootfs.ext4                 # The lower layer mounted in every shed pinning this digest
│   ├── kernel                      # Kernel (preferred by Phase B initramfs)
│   ├── initrd                      # Initial RAM disk
│   └── manifest.json
├── uppers/myproject/upper.ext4     # Per-shed sparse writable layer (default 5 GB)
└── instances/myproject/
    └── metadata.json               # VM configuration and pinned lower_digest

/var/run/shed/firecracker/          # Runtime sockets (when VM is running)
├── myproject.sock                  # Firecracker API socket
└── myproject.vsock                 # vsock UDS for guest communication
```

Per-shed disk cost is the writable upper alone — a sparse file (default 5 GB,
configurable via `shed create --upper-size`). The lower image is shared across
every shed pinning the same digest, both on disk and in the host page cache,
so host filesystem reflink support is no longer load-bearing for per-shed
cost. See [Storage Model](storage-model.md) for the overlay-in-guest design
and [Disk Management](disk-management.md) for measurement and reclamation.

### Expanding Disk Space

To give a shed more writable headroom, recreate it with a larger upper. The
writable upper is sized at create time and cannot be resized in place — the
lower image is read-only and shared:

```bash
# Stop, snapshot if you need to keep state, then recreate with a bigger upper
shed stop myproject
shed snapshot create myproject pre-resize
shed delete myproject
shed create myproject --from-snapshot pre-resize --upper-size 20G
```

To wipe accumulated upper-layer writes without resizing, use `shed reset` —
it deletes and re-creates the upper at its current size, wiping the writable
home directory (including any cloned `--repo`) while leaving host-backed
`--local-dir`/`--add-dir` mounts and the lower untouched.

### Backing Up a VM

The writable upper plus `metadata.json` is what's per-shed. Host-backed
`--local-dir`/`--add-dir` directories (mounted under `/home/shed/<basename>`)
live outside the overlay (volume- or 9P-backed) and are the typical
backup target.

```bash
# Snapshot the upper as a named snapshot
shed stop myproject
shed snapshot create myproject backup-2026-05-17

# Or copy the raw upper + metadata
shed stop myproject
sudo cp -r /var/lib/shed/firecracker/uppers/myproject /backup/upper-myproject
sudo cp /var/lib/shed/firecracker/instances/myproject/metadata.json /backup/myproject.json
shed start myproject
```

## Cleanup

### Remove Stale TAP Devices

If TAP devices are left behind after a crash:

```bash
# List all shed TAP devices
ip link show | grep shed-tap

# Remove a specific TAP device
sudo ip link delete shed-tap-0

# Remove all shed TAP devices
for tap in $(ip link show | grep -o 'shed-tap-[0-9]*'); do
    sudo ip link delete $tap
done
```

### Clean Up Stale Sockets

```bash
# Remove old API and vsock sockets
sudo rm -f /var/run/shed/firecracker/*.sock
sudo rm -f /var/run/shed/firecracker/*.vsock
```

**Note:** Stale vsock sockets cause "Address in use" errors on VM start. The shed-server cleans these up automatically on VM stop, but manual cleanup may be needed after crashes.

### Full Reset

To completely reset the Firecracker backend:

```bash
# Stop all VMs
shed list | tail -n +2 | awk '{print $1}' | xargs -I{} shed stop {}

# Remove all instances
sudo rm -rf /var/lib/shed/firecracker/instances/*

# Remove stale TAP devices
for tap in $(ip link show | grep -o 'shed-tap-[0-9]*'); do
    sudo ip link delete $tap
done

# Remove sockets
sudo rm -f /var/run/shed/firecracker/*.sock

# Stop the server, then remove its nftables tables and gate (the guarded sheds' rules)
sudo systemctl stop shed-server
sudo shed-server network teardown
```

## Docker Inside VMs

Docker is pre-installed in the rootfs and configured with the `vfs` storage driver for maximum reliability in VM environments. The `shed` user is in the `docker` group, so commands work without `sudo`.

```bash
# Run Docker commands inside the VM (no sudo needed)
shed exec myproject -- docker run hello-world

# Check Docker status
shed exec myproject -- systemctl status docker

# View Docker images
shed exec myproject -- docker images
```

### Docker Troubleshooting

If Docker fails to start:

```bash
# Check daemon logs
shed exec myproject -- journalctl -u docker

# Verify daemon.json config
shed exec myproject -- cat /etc/docker/daemon.json
# Should show: "storage-driver": "vfs"

# Check cgroup kernel args
shed exec myproject -- cat /proc/cmdline | grep cgroup
# Should include: cgroup_enable=memory cgroup_memory=1

# Manually start Docker with debug
shed exec myproject -- dockerd --debug
```

The `vfs` storage driver is slower than overlay2 but always works in VM environments where overlay filesystems may not be supported.

**Note:** The custom 6.1 kernel built by `build-firecracker-kernel.sh` includes BPF cgroup support and the netfilter/NAT options Docker's default bridge needs (see `firecracker/kernel-config-docker.fragment`), so `docker0` is enabled — `docker run`, published ports (DNAT), and outbound NAT work, same as VZ.

If using a minimal kernel without BPF support, containers will fail with BPF errors. Build the custom kernel for Docker support: `./scripts/build-firecracker-kernel.sh`

## Debugging

### View VM Console Output

The VM console output goes to the Firecracker process. To see it:

```bash
# Run shed-server in foreground with debug logging
shed-server serve
```

### Check Kernel Arguments

Kernel arguments control network configuration and cgroup settings. To verify they were passed correctly:

```bash
# Check kernel args from inside VM
shed exec myproject -- cat /proc/cmdline

# Expected output includes:
# ip=172.30.0.X::172.30.0.1:255.255.255.0::eth0:off cgroup_enable=memory cgroup_memory=1
```

### Verify Network Setup

```bash
# Check if network-setup service ran
shed exec myproject -- systemctl status network-setup

# View network-setup logs
shed exec myproject -- journalctl -u network-setup

# Check interface configuration
shed exec myproject -- ip addr show eth0

# Test connectivity
shed exec myproject -- ping -c 1 172.30.0.1  # gateway
shed exec myproject -- ping -c 1 8.8.8.8      # internet
```

### Check Agent Status

```bash
# Inside the VM
shed exec myproject -- systemctl status shed-agent

# View agent logs
shed exec myproject -- journalctl -u shed-agent
```

### Manually Test vsock Connection

Firecracker exposes vsock via Unix Domain Socket with a special protocol (not kernel vsock):

```bash
# The vsock socket is at:
ls -la /var/run/shed/firecracker/myproject.vsock

# To test manually, connect and send CONNECT command:
# Install socat if needed
sudo apt install socat

# Connect to the UDS and send CONNECT to a port (e.g., message port 1026)
printf "CONNECT 1026\n" | socat - UNIX-CONNECT:/var/run/shed/firecracker/myproject.vsock

# A successful connection returns "OK 1026"
```

**Note:** The vsock protocol works as follows:
1. Connect to Firecracker's Unix socket (`myproject.vsock`)
2. Send `CONNECT <port>\n`
3. Receive `OK <port>\n` on success
4. The connection is then bridged to the guest at that port

### Enable Debug Logging

Set log level in server.yaml:

```yaml
log_level: debug
```

## Performance Tuning

### CPU Pinning

By default, VMs share host CPUs. For dedicated CPUs, use CPU pinning (requires jailer):

```bash
# This is an advanced feature not enabled by default
```

### Memory Ballooning

Firecracker supports memory ballooning to reclaim unused memory. This is an advanced feature.

### I/O Performance

For better disk I/O:
1. Use SSD storage for instance directories
2. Consider using tmpfs for socket directory:
   ```bash
   sudo mount -t tmpfs -o size=10M tmpfs /var/run/shed/firecracker
   ```

## Common Issues

### VM Stuck in "starting" State

```bash
# Check if Firecracker process is running
ps aux | grep firecracker

# Check metadata
cat /var/lib/shed/firecracker/instances/myproject/metadata.json

# Force cleanup and try again
shed delete myproject --force
shed create myproject --backend=firecracker
```

### Agent Not Responding

```bash
# Stop and start the VM
shed stop myproject
shed start myproject

# If that doesn't work, delete and recreate
shed delete myproject --force
shed create myproject --backend=firecracker
```

### Permission Errors

Most operations require root or specific capabilities:

```bash
# Run server as root
sudo shed-server serve

# Or grant capabilities to BOTH binaries
# (Firecracker is spawned as a child process and needs its own capabilities)
sudo setcap cap_net_admin+ep $(which shed-server)
sudo setcap cap_net_admin+ep $(which firecracker)
```

The capability-only setup does not cover the [isolated network
profile](#network-profiles): shed-server runs `nft` as a child process, which
does not get the capability, so isolated sheds need shed-server running as
root.
