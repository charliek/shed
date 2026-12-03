# Egress control and credentials at the gate

Status: discovery (2026-12-01), with the [decisions](#decisions) recorded on
2026-12-02. No product code has been written. This page records what exists,
what four hands-on spikes found, and the direction they support. The measurements and rule text are in
[Egress spikes](egress-spikes.md). Related issues:
[#205](https://github.com/charliek/shed/issues/205) (bypass-resistant
enforcement), [#203](https://github.com/charliek/shed/issues/203) (user-mode
networking), [#464](https://github.com/charliek/shed/issues/464) (outbound
filtering for cloud sheds).

## Summary

- The egress proxy shed has today filters only programs that honour
  `HTTPS_PROXY`. Anything else leaves through NAT. VZ has no filter of its own
  and cloud sheds have no outbound filter.
- The work splits into four parts: a **fence** (nothing leaves the guest except
  toward the gate), a **gate** (decides by host name), a **broker** (adds
  credentials, so the guest holds a placeholder) and **rules** (who decided,
  and whether a user may loosen it).
- The gate, the broker and the rule format are one design for all three
  backends. Each backend needs only its own fence: nftables on Firecracker, a
  user-mode network stack on VZ, the cloud's egress firewall for cloud sheds.
- Spikes proved the Firecracker fence and a prototype gate (64 of 64 bypass
  cases behaved as expected), a VZ stack with a per-connection hook, the cloud
  firewall's behaviour, and that common developer tools accept a
  TLS-terminating gate once its CA is installed.
- An open shed must pay nothing for any of this. See
  [the requirement](#requirement-an-open-shed-pays-nothing).

## Goals

1. Egress control on Firecracker and VZ that an operator can depend on with an
   agent in the shed.
2. A path to the same control for cloud sheds.
3. Credentials added to the request outside the guest, on every backend.
4. Rules that the account service can publish, and that a server can be
   required to enforce.

Not goals: stopping data from leaving through a host that is allowed, hiding
anything from the server's operator, and covert channels.

## Where shed is today

Two mechanisms exist. Egress profiles are a per-shed proxy on the host.
Network profiles are the `open` and `isolated` nftables rules. They are
separate settings and neither forces traffic through the other.

| | Firecracker | VZ | Cloud (remote) |
|---|---|---|---|
| Fence | `isolated` blocks the host, LAN, tailnet, other sheds and IPv6. Any public address on any port or protocol is allowed. | None. `isolated` is refused (`422`) because vmnet's NAT belongs to macOS. | Inbound only. "Isolated by topology" checks ingress and machine-to-machine routes. Outbound is unfiltered. |
| Gate | One proxy listener per shed, reached only through `HTTP(S)_PROXY` in `/etc/profile.d`. | The same proxy. | Refused (`FEATURE_UNSUPPORTED`). |
| Default | Off. | Off. | Not offered. |
| Guest DNS | Hard-coded to a public resolver. | The resolver vmnet hands out. | The cloud's resolver. |
| Credentials | Delivered into the guest as files and environment variables. | Same. | Same. |

Ways out of a shed that has an egress profile, all read from the code or
the removed egress reference page (see [Network](../reference/network.md)):

- Any program that ignores the proxy variables.
- Processes that never read `/etc/profile.d`: the HTTPS exec that service
  clients use, systemd units, cron.
- Containers. Only the Docker daemon's own pulls are proxied.
- UDP, QUIC, ICMP and DNS.
- An allowed host on any port.
- A false name: the proxy checks the `CONNECT` target and never the TLS server
  name or HTTP `Host` inside.
- Everything before the proxy is configured at boot, and everything after a
  server restart until the shed restarts.

## The model

| Part | Question it answers | Where it runs |
|---|---|---|
| Fence | Can any packet leave the guest except toward the gate? | Outside the guest, below anything root in the guest can change. Different on each backend. |
| Gate | Is this destination allowed for this shed? | One program. It decides by name, resolves the name itself and dials that address. |
| Broker | Which credential belongs on this request? | Inside the gate. |
| Rules | Who decided, and can a user loosen it? | Organisation, then server, then shed. |

## Requirement: an open shed pays nothing

A shed whose network mode is `open` must keep the network path it has today,
where the administrator allows that mode. Concretely:

| Backend | Open shed | Restricted shed |
|---|---|---|
| Firecracker | Plain bridge and NAT, no redirect, no gate. The rule set is keyed per TAP, so an open shed's packets match no gated rule. | Forwarding dropped, web traffic redirected to the gate. |
| VZ | `virtio-net,nat` (vmnet NAT), no helper process. | `virtio-net,unixSocketPath=…` and a per-shed helper running the stack. |
| Cloud | A machine created with no egress member, as today. | The egress firewall, and later the gate. |

This matters most on VZ. The spike measured vmnet NAT at 38 to 74 Gbit/s
between guest and host and the user-mode stack at about 2.1 Gbit/s, with one
and a half to two and a half cores busy at full speed. The stack is therefore
used only for sheds that ask for a restricted mode, never for every shed.

Consequences:

- Changing a running VZ shed between `open` and a restricted mode needs a
  restart, because the network device differs. Firecracker can change live.
- A plan for this work carries two checks for open sheds on each backend: the
  create-time gate in the integration suite shows no change against the
  release, and a throughput comparison shows no change.
- A helper process, a gate listener or a resolver is never started for an
  open shed.

## Modes

One network setting per shed replaces the two settings of today.

| Mode | Meaning | Needs |
|---|---|---|
| `open` | Today's network. | Nothing. |
| `isolated` | Private, link-local and host addresses blocked. The public internet is open. | A fence. No gate. |
| `gated` | Deny by default. Only hosts in the shed's rule sets, through the gate. | A fence and the gate. |
| `none` | No network. | A fence. |

A backend that cannot enforce a mode refuses it. It never accepts the mode
and enforces less.

Three points the names do not carry:

- **`isolated` filters by address, never by name.** It reads no rule set. It
  stops a shed reaching the host, the LAN, other sheds and private services,
  and leaves the whole public internet open.
- **`gated` is the mode that reads rule sets.** Credential swap is not a mode.
  It is something the gate does, in a gated shed, for a host that has a
  credential bound to it. A gated shed with no bound credential is filtered
  and nothing is swapped.
- **Sessions work in every mode, `none` included.** A console, exec or SSH
  session reaches the guest through the server (over vsock on Firecracker and
  VZ, over the server's inbound link on cloud), never through the guest's
  outbound network. A shed in `none` cannot clone, install packages or call a
  model.

## Firecracker

A `gated` mode beside `open` and `isolated`, built on the rule set that
exists:

- Forwarding from the guest's TAP is dropped. A gated shed needs no
  `MASQUERADE` and no `FORWARD` accept.
- All TCP from the guest is redirected to the gate on the gateway address:
  port 80, port 443, and every other port to a third listener. The gate reads
  the TLS server name or HTTP `Host`, checks the shed's rules, resolves the
  name itself and dials the result. The address the guest asked for is
  ignored.
- Port 53 reaches only the gate's resolver, which answers only names the
  shed's rules allow, with A records only. HTTPS and SVCB records are
  withheld.
- Everything else is dropped: other UDP including QUIC, ICMP, IPv6. The
  bridge-level anti-spoofing is kept.
- Nothing in the guest is configured, so boot-time services, cron, the HTTPS
  exec and containers are all covered.

What the spike found (details in [Egress spikes](egress-spikes.md)):

- The mode added about 40 lines to shed's own renderer. The existing golden
  files still render byte for byte.
- 64 bypass cases ran from a real guest and 64 behaved as expected.
- Killing the gate cut the guest's network. Restarting it restored service in
  22 to 64 ms with nothing touched in the guest.
- Flushing the whole nftables ruleset exposes a gated shed until shed
  reapplies its tables. The existing 30-second reapply bounds that window.
- A host firewall whose `INPUT` policy is drop breaks gated sheds unless
  `shed-server setup` adds an accept for the bridge.

The rules and the gate were then rerun in the host network namespace of a
second Linux host that runs Docker, Tailscale and a shed-server, on a
separate bridge:

- 89 bypass cases ran and 89 behaved as expected, with the fence loaded
  beside Docker's and Tailscale's chains and no extra iptables rule.
- Docker's published-port DNAT never fired for a gated guest, because the
  fence's redirect runs earlier (`dstnat - 10`).
- The gate ran as an ordinary user with no capabilities. DNS is redirected to
  a high port, so nothing in the gate needs root.
- With only shed's `inet` table deleted, nothing routable left the guest, but
  every service on the host's own addresses became reachable, and Docker's
  DNAT carried the guest to a container. The host input rules are the part
  that matters when a table is lost.

Design rules from the rerun:

- The gate and its resolver refuse any source that is not one of their
  sheds. The gateway address is local to the host, so other bridges can
  reach the gate's ports.
- The `FORWARD -i/-o <bridge> -j ACCEPT` rules that `shed-server setup`
  installs accept traffic between the shed bridge and every other interface.
  Only the fence's forward chain separates a gated guest from another
  bridge.

## VZ

macOS owns the NAT that VZ guests use today, so shed cannot filter it. vfkit
can instead hand the guest's network to a process over a unix datagram
socket. Shed runs a user-mode network stack in that process, and every guest
connection ends in shed's code.

What the spike found:

- **Attach.** `--device virtio-net,unixSocketPath=…`. The stack binds the
  socket first. vfkit connects and sends a four-byte `VFKT` datagram, then one
  raw Ethernet frame per datagram. vfkit booted from a plain SSH session.
- **Library.** gVisor's `pkg/tcpip` used directly, with shed's own link
  endpoint and `tcp.NewForwarder`. `gvisor-tap-vsock` cannot take a
  per-connection hook without a fork: its forwarders hard-code the dial.
- **Hook.** `func(ctx, src, dst netip.AddrPort) (net.Conn, error)`, called
  before the guest's handshake completes. A denied destination gets a reset
  in under half a millisecond. The Mac's LAN address, its loopback services,
  the tailnet, private ranges and the metadata address were all refused.
  Under NAT the same guest reached the Mac's LAN address.
- **Speed.** About 2.1 Gbit/s against 38 to 74 Gbit/s for vmnet NAT. Socket
  mode gives the guest no checksum or segmentation offload and a 1500-byte
  MTU. An internet download was limited by the link in both modes.
- **Restart.** If the stack process dies, the guest's network is dead until
  the VM restarts. A parent that keeps the connected socket and restarts the
  stack as a child recovered in about 100 ms.

What follows for the design:

- The stack lives in a **per-shed helper process** that outlives
  `shed-server`. It cannot live in the server, which restarts on upgrade.
- The stack sets gVisor's TIME_WAIT to one second. With the default, up to
  0.7% of connects hung for five seconds.
- The real guest image uses DHCP, so the stack serves an address, or the
  image takes a static address from the kernel command line as Firecracker
  does.
- Dropping UDP stops time sync. The gateway answers NTP from the host clock,
  which matters on a Mac that sleeps.
- gVisor requires Go 1.27.3, and is fetched from its `go` branch by
  pseudo-version.

Not tested: shed's real image, a larger MTU, more than one shed, an idle Mac.

## Cloud sheds

The shed user has passwordless sudo and Docker, so nothing enforced only
inside the machine's own operating system is a boundary.

| Option | How | For | Against |
|---|---|---|---|
| A. Nested Firecracker | The cloud machine becomes a Firecracker host with one guest. | Same code as local. | Google documents a CPU loss of 10% or more. Few machine types support it. A host to manage per shed. |
| **B. Cloud firewall plus a shared gate** | The cloud's egress firewall denies everything except the gate's address. The gate applies per-shed rules. | The fence is outside the machine and identical for all machines. No tax on the guest. | One more component per region. A compute contract change. |
| C. Cloud-native host-name rules | The cloud firewall's own FQDN rules. | Nothing to run. | They match addresses, not names: no wildcards, shared CDN addresses admit other sites. No credentials. Vendor-specific. |
| D. Enforce inside the machine | A root-owned filter beside an unprivileged agent. | No cloud work. | Defeated by sudo or Docker. |
| E. Firecracker hosts in a datacenter | The existing Firecracker backend on bare metal. | Works today. | Not the remote backend. |

The recommendation is B. The gate knows which shed is calling from its source
address, so per-shed and per-user rules need no per-machine provisioning.

Decided on 2026-12-02:

- **The cloud fence and the cloud gate belong to the account service**, behind
  the compute contract. Shed names no cloud. An account service may sit on one
  cloud or another, and the modes it can enforce may differ between them. It
  states which modes it enforces, and a server offers only those.
- **The gate is optional for a deployment.** A deployment with no gate offers
  `open` and `isolated` and refuses `gated`. The first cloud step is therefore
  the [private-address rule](#a-first-step-that-needs-no-gate), which costs
  nothing to run and answers the most common need: a cloud shed that reaches
  the internet and nothing inside the cloud network.
- **Option C is not pursued.** It matches addresses, and its price buys no
  credential swap.

What the cloud spike found, on Google Compute Engine:

- A deny-all egress rule plus "allow the gate" blocked the internet over TCP,
  UDP and ICMP. Inbound SSH still worked, and a session held for six minutes.
- **The metadata address is exempt from firewall rules.** HTTP, DNS, NTP and
  DHCP to it kept working under a rule that named its range.
- **DNS through the metadata resolver stays open** under the full fence. It
  resolved never-seen public names. Closing it was not tested.
- Packets with a forged source address never arrived, including from an
  unused address in the subnet. Source address identifies a shed.
- A route that sends all traffic to the gate needs nothing in the guest and
  preserves the original destination, but new inbound SSH to the machine's
  external address timed out while it existed. The design therefore keeps the
  firewall and a redirect inside the machine.
- Downloads through a relay on the smallest machine types matched direct
  downloads, at 4 to 12% CPU. One stream, no TLS termination.
- Rule and tag changes applied in about four seconds with no restart.
- A recreated machine did not reuse its predecessor's address within three
  minutes. Reuse over longer periods remains possible.
- Firewall logs carry addresses and ports, never names.

Two rules follow. The service removes a shed's rules from the gate before it
releases the machine's address. And a rule for a non-web port needs the
original destination carried to the gate, so the redirect inside the machine
is a small forwarder that passes it along. If root in the machine tampers
with that forwarder, the machine loses its network and gains nothing.

### A first step that needs no gate

A plain egress rule denying the private ranges makes `isolated` mean the same
thing on cloud as on Firecracker. Ordinary firewall rules carry no charge.
The account service creates and judges the rule, the compute contract gains a
readable statement beside `exclusive`, and the server requires it before it
offers `isolated`.

## The gate

One Go package, hosted three ways.

| Host | Front end | Identity of the shed |
|---|---|---|
| Firecracker | Transparent listeners on the gateway address | Source address, held by the bridge's anti-spoofing |
| VZ | The stack's per-connection hook, in the per-shed helper | The helper serves one shed |
| Cloud | Transparent listeners on a gate machine | Source address, held by the cloud network |

Libraries, settled by building against them:

| Piece | Choice | Why |
|---|---|---|
| TLS termination | Go standard library | `elazarl/goproxy` handles HTTP/2, event streams and WebSocket, but expects an explicit `CONNECT`. |
| Server-name peek | About 40 lines of shed's own code | `inetaf/tcpproxy` reads only the first TLS record and never sees the source address. |
| Certificate cache | `golang.org/x/sync/singleflight` | 500 concurrent handshakes for a new name signed once. |
| Resolver | `miekg/dns` v1 | Worked without surprises. |
| Rule application | Text through `nft -f -`, as today | `google/nftables` works beside it and is only worth it for incremental set updates. |
| VZ stack | `gvisor.dev/gvisor/pkg/tcpip` | The only option with a per-connection hook. |
| Redirect | nft `redirect` with `SO_ORIGINAL_DST` | No policy routing. |

Design rules the spikes produced:

- The gate refuses a connection with a reset. With a redirect, the kernel
  completes the guest's handshake before the gate decides, so a plain close
  looks like success to a port scan.
- The blocked-address guard runs at dial time and covers every range the
  nftables blocklist covers, plus the host's own addresses.
- A rule for a non-web port names an exact host. The gate resolves it and
  fills an nft set, so the fence rejects everything else at SYN time.
- Event streams pass through unbuffered. A stock intercepting proxy held a
  stream for ten seconds.
- A gate that meets a rule field it does not know refuses the whole policy.

## Credentials at the gate

1. A credential's owner marks it "add at the gate" and names the hosts it may
   go to. The owner is a desktop credential plugin or the account service.
2. The guest gets a placeholder in the variable or file the tool expects.
3. For those hosts only, the gate terminates TLS with a CA whose certificate
   is in the guest's trust store. It sets the header, replacing whatever the
   guest sent, and re-originates the request.
4. The value lives in the gate's memory.

The gate adds a credential only when three things agree: the shed's rules
allow the host, the credential's own host list names it, and the request
passed any path or method rule.

The spike showed the swap for a Bearer header and for git-style Basic,
including from a real `git` command. A path outside the rule got a `403` and
never reached the upstream. No credential value appeared in 18,932 audit
lines.

What a guest needs so that tools trust the gate's CA: the certificate in the
system store, and six variables.

```bash
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/shed-gate.crt
AWS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=/etc/ssl/certs/ca-certificates.crt
DENO_TLS_CA_STORE=system
```

With that, 24 of 24 tool checks passed and nothing pinned certificates.
`dockerd` needs a restart after the certificate is installed.

Not in a first cut: git over SSH, AWS request signing, database protocols,
and coding-agent subscription sign-in, where the client refreshes its own
tokens.

## Rule format, version 1 (draft)

Two documents. A **rule set** is what people write. A **resolved policy** is
what a gate receives.

### Rule set

```yaml
network:
  default: open              # open | isolated | gated | none
  user_rule_sets: true
  rule_sets:
    dev-base:
      allow:
        - host: registry.npmjs.org
        - host: pypi.org
        - host: "*.pythonhosted.org"
    acme-github:
      allow:
        - host: github.com
          paths: ["/acme/*"]
        - host: api.github.com
          paths: ["/repos/acme/*", "/user"]
          methods: [GET, POST, PATCH]
    staging-db:
      allow:
        - host: db.staging.example.test
          ports: [5432]
```

| Field | Meaning |
|---|---|
| `host` | An exact name, or `*.name` for subdomains only. |
| `ports` | Optional. Absent means 80 and 443. An entry with any other port must name an exact host. |
| `paths` | Optional. Prefixes that end in `/*`, or exact paths. Present means the gate terminates TLS for this host. |
| `methods` | Optional. Present means the gate terminates TLS for this host. |

- A shed names one or more sets. Its rules are the union. Anything not listed
  is refused. There are no deny entries and no expression language.
- A rule set holds no secret value.

### Resolved policy

```json
{
  "version": 1,
  "mode": "gated",
  "audit": false,
  "sets": ["dev-base", "acme-github"],
  "allow": [
    {"host": "registry.npmjs.org"},
    {"host": "github.com", "paths": ["/acme/*"]}
  ],
  "credentials": [
    {
      "name": "github-acme",
      "hosts": ["github.com", "api.github.com"],
      "inject": {"header": "Authorization", "scheme": "basic", "username": "x-access-token"}
    }
  ]
}
```

- `inject.scheme` is `bearer`, `basic` or `raw`. Named kinds such as "GitHub
  token" are resolved to this shape before the policy reaches a gate.
- Credential values travel separately, keyed by `name`.
- `audit: true` keeps the fence, lets the gate allow every public host, and
  records what was reached. It is for building an allowlist before enforcing.
- An unknown `version` or field is a refusal of the whole policy.

### Layers

| Layer | Written by | Holds |
|---|---|---|
| Organisation | The account service | Rule sets, each server's default mode, whether that default is locked, which sets users may pick. |
| Server | The operator, in `server.yaml` | Rule sets and a default, used where the organisation says nothing. |
| Shed | The user, at create | A mode and a list of set names. |

A user picks among the sets a server offers. On a locked server a user cannot
pick a looser mode. No layer computes an intersection.

Defaults, decided on 2026-12-02:

| Server | People | Service clients | Set by |
|---|---|---|---|
| Firecracker and VZ | `open` | `isolated`, as today | The operator, in `server.yaml` |
| Remote | `isolated` | `gated` | The account service's administrator |

A service client may ask for another mode among those its administrator
allows. Where a deployment has no gate, `gated` is not offered, so its
administrator sets a mode the deployment enforces. Nothing falls back to a
weaker mode by itself.

### Where the format travels

| Carrier | Content |
|---|---|
| `server.yaml` and the server's state directory | Rule sets |
| The directory contract's reserved `rules` member | The organisation's rule sets, defaults and locks |
| The compute contract's egress member (new) | The resolved policy for one shed |
| The gate's control channel | The resolved policy and credential values |

The directory contract already says a service does not list a user on a
server that has not declared it enforces a restriction the user's access
depends on. A server would declare that it enforces network rules, and the
service can require that declaration.

## What it will and will not claim

For a gated shed:

- No packet leaves except toward the gate.
- The gate connects only to listed names, at addresses it resolved itself.
- UDP including QUIC, ICMP, IPv6 and raw addresses do not leave.
- The host, the LAN, the tailnet and other sheds are unreachable.
- A credential bound at the gate is not in the guest.

Still true:

- An allowed host is a channel. A shed that may reach a code host can write
  to it. Path rules and narrow tokens reduce this.
- Domain fronting remains for hosts the gate does not terminate.
- Responses come back unredacted. An endpoint that echoes request headers
  returns the injected credential.
- On Google Compute Engine the metadata address and its resolver stay
  reachable.

## Roadmap

| Step | Work | Done when |
|---|---|---|
| 1 | Spikes and the rule format | This page. |
| 2 | The gate and the Firecracker fence. The old proxy, egress profiles and the expression rules are removed in the same step, with nothing kept for compatibility. | The bypass suite passes on Firecracker, and open sheds show no change in create time or throughput. |
| 3 | The VZ fence | The bypass suite passes on VZ, and open sheds stay on vmnet NAT with no helper. |
| 4 | Credentials at the gate | An agent in a gated shed pushes to a private repository and calls a model, and a search of the guest finds no real token. |
| 5 | Cloud, in the account service: the private-address rule, then the gate as an option per deployment. The private-address rule depends on nothing above and can be done at any time. | The bypass suite passes against a real machine. |
| 6 | Rules from the account service | A rule set published once is enforced on all three backends. |

## Decisions

Recorded on 2026-12-02.

| # | Question | Decision |
|---|---|---|
| D1 | One network setting or two | One, with four modes: `open`, `isolated`, `gated`, `none`. |
| D2 | Firecracker fence | nftables on Firecracker, the user-mode stack on VZ only. The speed difference justifies two fences. |
| D3 | VZ before its fence exists | Restricted modes are refused on VZ until step 3. Revisit the VZ fence's speed once the other steps are in place. |
| D4 | Cloud option | Per deployment. The private-address rule first, giving `isolated`. The firewall plus a shared gate (B) is the design for `gated`, and a deployment may run without it. Cloud-native host-name rules (C) are not pursued. |
| D5 | Where the cloud work lives | In the account service, behind the compute contract, with the gate beside the machines. Shed supports an account service on any cloud, and the modes offered may differ between clouds. |
| D6 | How much TLS the gate terminates | Only hosts with a bound credential or a path or method rule. |
| D7 | Rule language | Plain lists. The old proxy and its expression rules are removed entirely. |
| D8 | Default for a new shed | Local servers: `open`. Remote servers: set by the account service's administrator, `gated` for service clients and `isolated` for people, and a service client may choose among the modes it is allowed. |
| D9 | Order | Firecracker, VZ, credentials, cloud, service rules. The rule format must serve local and cloud alike, on more than one cloud. |

Two things still to confirm. D8 keeps today's `isolated` default for service
clients on local servers, which the answer of 2026-12-02 did not address. And
no cloud other than Google Compute Engine has been examined.

## Prior art

| Project | Licence | Use |
|---|---|---|
| [matchlock](https://github.com/jingkaihe/matchlock) | MIT | The per-TAP redirect shape. Its filter is IPv4 only, has no anti-spoofing, and terminates all HTTPS as HTTP/1.1. |
| [iron-proxy](https://github.com/paradigmxyz/iron-proxy) | Apache-2.0 | The guard at dial time and the clock check on cached certificates. |
| [gVisor](https://github.com/google/gvisor) | Apache-2.0 | The VZ stack. |
| [gvisor-tap-vsock](https://github.com/containers/gvisor-tap-vsock) | Apache-2.0 | Reference for the vfkit attachment and a DHCP server. |
| [tokenizer](https://github.com/superfly/tokenizer) | Apache-2.0 | Reference for request re-signing later. |
| [smokescreen](https://github.com/stripe/smokescreen) | MIT | Reference for the blocked-address logic. |
