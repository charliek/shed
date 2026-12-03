# Network

Every shed has a **network mode**, chosen when it is created and fixed for its life. The mode says what the shed's processes can reach on the network. This page covers the modes, which backend enforces which, where the setting appears, and how the Firecracker firewall that holds a restricted mode is kept in place.

Egress profiles, the egress proxy and the `egress` config block were removed in v0.14; see the [upgrade guide](../upgrades/v0.13-to-v0.14.md).

## Modes

| Mode | Meaning |
|---|---|
| `open` | No restrictions. The default. |
| `isolated` | Internet only. On Firecracker the shed cannot reach the host, the local network or other sheds. On a remote server the account service's network keeps machines from reaching one another and lets only the server reach them; outbound is not filtered, so a machine reaches any public address, including a port the server's host exposes to the internet (see [Remote backend](remote-backend.md#ingress-and-the-firewall-modes)). |
| `gated` | Only the hosts in its rule sets. **Not enforced by any backend yet**: a create or a config that names it is refused with `422 NETWORK_PROFILE_UNSUPPORTED`. |
| `none` | No outbound network. |

A shed record that carries no mode (created before network profiles existed) reads as `open`.

## Which backend enforces which

| Backend | `open` | `isolated` | `gated` | `none` |
|---|---|---|---|---|
| Firecracker | yes | yes | no | yes |
| VZ | yes | no | no | no |
| Remote | yes | yes (held by the network's topology) | no | no |

A server publishes the modes it enforces in `network_modes` of `GET /api/info`. A mode the backend cannot enforce is refused at create and at config load, never accepted and left unenforced.

## Where the setting appears

| Place | Name | Values |
|---|---|---|
| Create request | `network` | the four modes; omitted means `network.default_profile` |
| `shed create` | `--network` | the four modes |
| Shed record | `network_profile` | the four modes |
| Server config | [`network.default_profile`](configuration.md#network-modes) | the four modes (default `open`) |
| Service client policy | `auth.clients.<name>.policy.network` | the four modes (default `isolated`) |
| `GET /api/info` | `network_modes` | the modes this server enforces |
| `GET /api/info` | feature token `network_modes` | the server knows four modes and publishes the list |

The wire names keep the word `profile` (`network_profile`, `network.default_profile`); the value is called a network mode.

The CLI refuses `--network gated` and `--network none` against a server that does not advertise the `network_modes` token, before it sends anything.

## Refusals

| Code | Status | Meaning |
|---|---|---|
| `INVALID_NETWORK_PROFILE` | 400 | `network` is not one of the four modes |
| `NETWORK_PROFILE_UNSUPPORTED` | 422 | The backend does not enforce the mode (`gated` everywhere for now; anything but `open` on VZ; `none` on a remote server) |
| `NETWORK_ENFORCEMENT_UNAVAILABLE` | 503 | The server cannot install or keep the firewall rules a restricted mode needs, so it refuses to create or start the shed rather than run it unguarded |

A create body that carries an `egress` field is refused with `400`, naming the field: an older client asking for egress profiles would otherwise get an unfiltered shed without knowing.

## Fixed at create

No route changes a shed's mode. `shed create --from-snapshot` takes the mode afresh, from `--network` or the server default. A service client's sheds always take its `policy.network`, and a create that asks for another is refused.

## `none` on Firecracker

A `none` shed has an address and a link, and reaches nothing on the network. The server's rules for it:

- Forwarding from and to its address is stopped, in both directions.
- Input from it to the host is stopped, except to the shed's own host directories (the 9P ports on the gateway).
- What the shed sends to the host or beyond it is refused rather than silently dropped: a TCP connection gets a reset, and anything else an ICMP "administratively prohibited". (TCP to another shed on the same bridge is dropped on the bridge and times out.) A program in the shed fails at once instead of waiting out its timeout: a name lookup (the one `sudo` makes for the shed's own hostname, for one) fails in under a millisecond, however many it makes in a row. Its UDP is refused on the bridge, which sends the error itself, so the kernel's ICMP rate limit does not apply. Traffic to the shed is dropped.
- IPv6 is dropped.
- No traffic of it is accepted on the strength of an established connection, so a connection opened while the rules were missing is cut when they return.
- What the bridge sends out of its TAP is filtered on that port: ARP, the replies of its own host directories, and the two refusals above pass, and everything else is dropped, whether the host sent it or it was forwarded. So a reply to a request sent while the rules were missing does not arrive after they return, and the host's broadcasts and all IPv6 never reach it.

Sessions still work: the console, `shed exec` and SSH reach the shed over vsock, not over the network. Host directories (`--local-dir`, `--add-dir`, server mounts) work until the server restarts, as for any shed, because the 9P servers live in `shed-server`. On Firecracker, in every mode, a host directory is served only to the shed's own address: its 9P server accepts connections from the address the shed was given, so the guest must reach the gateway from that address (the only one shed's images give it).

Give a `none` shed its code from the host, not over the network: `--repo` clones inside the guest, which has no network. Use `--local-dir` (or an empty shed):

```bash
shed create sealed --local-dir ~/src/tool --network none
shed exec sealed -- curl -sS --max-time 5 https://example.test   # fails: no network
```

## How the firewall is kept

The rules live in two nftables tables the server owns (`bridge` and `inet`, named from the server's `name`). While any `isolated` or `none` shed exists the server keeps them in place:

- **A table watch, every second while a `none` shed exists** (30 seconds when only `isolated` sheds exist; also one second while the rebuild is held). Each tick compares both tables with the listing recorded after the last successful apply, so a deleted table, a flushed chain or a removed set element is found, not only a missing table. A difference is reapplied at once.
- **A two-second limit** on the check and on the repair. When either fails or runs out of time, the TAP devices of the guarded sheds are set down, so a shed is cut off rather than left unguarded.
- **Start-up rebuild.** The server rebuilds the rules from the shed records when it starts. When it cannot list the sheds, cannot read one shed's metadata, or finds one of its own Firecracker VM processes that no readable record explains, it **holds**: it renders nothing from the partial state, and keeps the tables as they are when they are present. A VM is the server's own when its `--api-sock` is in the server's socket directory, so another server's VMs never count, whatever their TAPs are called. The TAP such a VM holds open (read from `/proc`) is set down, and set down again on every tick while the process runs; a kept table is trusted for a readable guarded shed only when it holds that shed's entries and the current rules, one by one, and the shed's TAP is set down otherwise. When the server cannot read `/proc` at all it holds too, and logs why. While held, a create or start of a guarded shed, a delete, and a change to a guarded shed's host directories are refused with `503 NETWORK_ENFORCEMENT_UNAVAILABLE` naming the reason; creates and starts of `open` sheds are unaffected. The rebuild is retried on every watch tick. The hold ends when every shed can be read, every one of the server's VM processes is explained (it has exited, or its record reads again), and the complete rules are applied and verified within the two-second limit; until then the rules stay held and the guarded TAPs stay down. A TAP with no VM process (a create interrupted before its VM started) does not hold anything: the rebuild drops its entries.

`shed-server network teardown` removes the tables; see [Firecracker operations](fc-operations.md).

### What this does not cover

- While `shed-server` is not running, nothing repairs a deleted table, and a shed keeps whatever access the host's other rules give it. The same holds when `shed-server` cannot start (it cannot read its instance directory, for one): the tables it left stay as they were, but nothing watches or repairs them until it runs again.
- When a running guarded shed's metadata file is lost, the server finds its VM process (by the server's socket directory and the shed's name) and holds, setting the TAP that VM holds down until the process exits or the record reads again, whatever happens to the tables meanwhile. A stopped shed whose metadata file is lost has no VM and no record: nothing says it was guarded, and a start through the API is refused because the shed is unknown. Keep the instance directory on storage that does not lose files.
- A host with the `br_netfilter` kernel module loaded is not verified.

### The connection mark bits shed reserves

On Firecracker hosts, the fence of a `gated` shed reserves the connection-tracking mark bits `0x0f000000`. When it sends a gated shed's connection to the gate, it writes the gate listener's value into those bits (and keeps every other bit of the mark). The host then accepts a connection to the gate, and the gate's replies, only when those bits name the listener on that port. Do not let another host tool write, clear or restore those bits: for example, a firewall that saves and restores the whole conntrack mark, or a rule that sets `ct mark` without a mask. If one does, gated sheds' connections to the gate fail and are closed; they are not let through. A guest cannot set a conntrack mark. Only another table on the host can, which needs root on the host.
