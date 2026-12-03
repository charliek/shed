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

Read-only mounts (`readonly: true`) are enforced as read-only at the mount level. Writable mounts (`readonly: false`) reflect changes immediately in both directions.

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
`network_profile` is `open`, `isolated` or `none` (a [network mode](network.md)); a shed created before these existed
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
isolated`) reaches the internet and nothing else, and a `none` shed
(`--network none`) reaches no network at all. shed-server enforces both with
two nftables tables of its own, named after the server's `name:` with every
character outside `[A-Za-z0-9_]` replaced by `_` (`shed_my_server` for
`my-server`). What they block is in [Security › Network
profiles](security.md#network-profiles) and [Network](network.md); the table watch
runs every second while a `none` shed exists, and the start-up rebuild can be held
(see [Network](network.md#how-the-firewall-is-kept)). This section is the operational side.

### Inspect the rules

```bash
sudo nft list table inet shed_my_server     # host input and forwarding drops, the blocked ranges
sudo nft list table bridge shed_my_server   # anti-spoofing and shed-to-shed drops on shed-br0
```

The tables exist only while something needs them (an `isolated` or `none` shed exists, or
the default profile is one of them). Each isolated shed is a set element: its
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

### `503 NETWORK_ENFORCEMENT_UNAVAILABLE`

Creating or starting an isolated shed fails with this when shed-server cannot
install its entry. The shed never runs unguarded. Check, in order:

1. `nft` is on shed-server's `PATH`: `command -v nft` (install with
   `sudo apt install nftables`).
2. shed-server runs as root. The deb's systemd unit does; a server started
   with only `setcap` capabilities cannot run `nft`.
3. The error text, also in the log, carries nft's own output.

Once `nft` works for the server, retry the create or start.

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

### Removing the tables

`sudo shed-server network teardown` deletes this server's two tables and
nothing else (not the bridge, the NAT or `FORWARD` rules, or another table),
and lists the isolated sheds that are now unguarded. Run it only with `serve`
stopped: a running server puts the tables back, and the next `serve` start
does too while an isolated shed exists.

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

# Stop the server, then remove its nftables tables (isolated sheds' rules)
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
