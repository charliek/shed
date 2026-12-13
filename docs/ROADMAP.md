# Shed Roadmap

One roadmap for shed. It holds the order of the work in progress, what each
step is for and when it is done, and the backlog of smaller items. Where a
discovery page states an order of its own, this page wins.

Last changed: 2026-12-10.

## Where shed is going

Shed gives a developer or an agent an isolated session: a microVM on a
Firecracker or VZ host, or a cloud machine supplied by an account service.
Two kinds of deployment are supported and both stay first class:

- **A standalone server.** One person or a small team, a config file, no
  account service and no outbound connection. This is how most people outside
  a company will run shed.
- **A linked server.** A server enrolled with an account service
  (`auth.directory`). The service holds the company's users, policy, stored
  credentials and, for cloud sheds, the machines.

The work below makes restricted networking and credentials at the gate work
on every backend, then moves identity and policy for linked servers to the
account service, so that a company can see and control who made each shed
and what it may reach.

## Rules every step keeps

1. **A standalone server keeps working.** It never asks for a sign-in and
   never contacts anything. The integration suite passes against a standalone
   Firecracker server and a standalone VZ server with no test changed.
2. **An open shed pays nothing.** Today's network path, no helper, no gate,
   nothing added to boot. Each step that touches networking measures create
   time and throughput for open sheds.
3. **A clean break.** A step deletes the interface it replaces, in the same
   plan. A contract's next version sits beside the old one only while that
   plan is being built and deployed.
4. **The running cloud deployment keeps working.** A step that changes what a
   server, the account service or a service client does ships all sides
   together, with the deployment order written in the plan.
5. **Shed names no cloud and no product.** The account service is a role.
   What it runs on is its own business.

## The order of work

The table is in the order the steps are built. A step keeps its number when
the order changes, so a plan or a page that names "step 4" stays right.

| # | Step | Plan | Status |
|---|---|---|---|
| 1 | One network setting, the gate, restricted modes on Firecracker | 043 | Released in v0.14.1 |
| 2 | Restricted modes on VZ | 044 | Released in v0.15.0 |
| 3 | Credentials at the gate, from the desktop app | 045 | Released in v0.15.0 |
| 8 | Rules from the account service | 047 | Built, release pending |
| 7 | Credentials at the gate, from the account service | 048 | Built, release pending |
| 4 | Service clients at the account service | 046 | Planned. Deferred on 2026-12-10 |
| 5 | `isolated` means the same on a cloud machine | | Decided, not planned |
| 6 | People sign in at the account service | | Designed, decisions recorded |
| 9 | Link certificates | | Outline, constraints recorded |

Steps 1 to 3 and 5, 7 and 8 come from
[Egress control and credentials at the gate](discovery/egress-and-credentials.md).
Steps 4, 6 and 9 are plans A, B and C of
[Identity at the account service](discovery/identity-at-the-account-service.md).
Everything is built and proven on the existing cloud deployment first.
[Cloud sheds on AWS](discovery/cloud-sheds-on-aws.md) follows this list.

### Security and upkeep

Work outside the numbered steps that keeps sheds isolated and their runtimes
current.

| Item | Plan | Status |
|---|---|---|
| Host directories on Firecracker stay inside the shared directory | 051a | In review |
| Open sheds and each other's host directories | 051a | Next |
| Host directories on VZ: an analysis | | After 051a lands |
| Runtimes and cryptography: Firecracker v1.18, guest kernels and image tools, post-quantum key exchange for the Rust clients, release tools | 051 | Planned |

### Why this order

The order was first 1 to 9. On 2026-12-10 step 4 was deferred, because the
orchestrator that uses a service client is itself being changed and step 4
changes it again. Steps 8 and 7 moved ahead of it: they need the gate, which
is released, and nothing from step 4.

- **Step 8 is next.** It needs nothing that is unbuilt, its rule format is
  drafted, and it touches neither the orchestrator nor the cloud path the
  orchestrator uses.
- **Step 7 follows, ahead of step 6.** Until step 6, the service releases a
  credential to a gate when the server asks, as it releases every stored
  credential today. The value stops entering the guest, so this is safer than
  today. Step 6 then adds the person's grant to the same exchange.
- **Step 4 returns when the orchestrator has settled.** It is the first step
  that changes the cloud deployment, and it rewrites the compute contract
  once. Version 2 of that contract carries the caller's token, the actor, and
  the network mode of a create, so steps 5, 6 and 9 and a later cloud gate
  add members to a contract that already has their place. Its plan is re-read
  against all three codebases first.
- **Step 5 needs step 4's contract** and is small. It gives every cloud shed
  made by a service client a stated limit on what it can reach.
- **Step 6 is the largest step** and changes how a person's stored
  credentials are released. If the orchestrator is still changing when step 7
  is done, step 6 goes ahead of step 4, and its plan decides how the compute
  contract's version 2 is split between the two.
- **Step 9 is last** before any second cloud. Its design depends on what a
  shared cloud gate needs from a machine's identity. A short discovery after
  step 6 writes that down (see [Gated cloud sheds](#gated-cloud-sheds)).

### 1. One network setting, the gate, restricted modes on Firecracker

Done. A shed's network is one setting with four modes: `open`, `isolated`,
`gated` and `none`. An unprivileged `shed-gate` process decides by host name
for gated sheds and outlives a server restart. The old proxy, egress profiles
and expression rules are removed. See [Network](reference/network.md).

### 2. Restricted modes on VZ

Done, released in v0.15.0. A restricted VZ shed runs a helper of its own with a
user-mode network stack and the same gate. An open VZ shed is unchanged.

Left open: the resolver shared with Firecracker accepts a DNS reply of the
wrong class, and the helper protocol has no request IDs, so a helper that
stalls during a control call is stopped.

### 3. Credentials at the gate, from the desktop app

Done, released in v0.15.0. A credential held by the desktop app can be marked
to be added at the gate. The guest gets a placeholder. For the hosts named,
the gate terminates TLS with a certificate authority made for that shed and
swaps the placeholder for the value, after the request has passed the shed's
rules. `paths` and `methods` rules use the same termination. See
[Credentials at the gate](guides/credentials-at-the-gate.md).

What later steps build on:

- **Provision contract v3** is the only delivery version. A machine source
  speaks it, and so does the hosted source (step 7). A server or a desktop
  older than v0.15 has no fallback: the desktop says the two share no
  delivery version.
- **The real value is held in the server's memory and the gate**, never on
  disk and never in the guest. After a restart the server asks the source
  again. Step 7 fills the same store from the account service.
- **A gated shed gets no server environment file, and no server mounts
  unless an admin names them**, because either would put the server's own
  credentials in the guest, past the gate. A service client's gated shed
  keeps the mounts its policy names.

Proven on Firecracker and on VZ against a test upstream, and once on VZ with
real tokens: an agent in a gated shed pushed to a private repository and
called a model, and a search of the guest and of the host found no real
token.

Left open: the desktop's check of a credential does not say which values go
to the gate, and a row of the network log does not name the rule set that
decided it.

Not in this step: credentials from the account service (step 7), service
clients, and cloud sheds.

### 8. Rules from the account service

An organisation publishes rule sets, defaults and locks once, through the
directory contract's `rules` member. Every linked server enforces them.

Built (plan 047), release pending. A rule set published once is enforced on
Firecracker and VZ: a person's create, start and assign are held to the
organisation's settings, and a change reaches running gated sheds without a
restart. See [Rules from the account service](guides/rules-from-the-account-service.md).
Cloud machines are not covered until a cloud gate exists (see
[Gated cloud sheds](#gated-cloud-sheds)).

### 7. Credentials at the gate, from the account service

A credential a person stores at the account service can be marked for the
gate, as one on the desktop can after step 3. On a linked Firecracker or VZ
server it reaches the gate and never the guest. The gate, the placeholder and
the server's store of values are step 3's. This step adds the account service
as a second place the values come from. The hosted source moves to
provision contract v3 here, and v2 is deleted: version 3 is the only one.

Built: the account service marks a credential for the gate, the server asks
again at each start and on a timer (`delivery.refresh_interval`), and a bind
or an unbind moves the values with the source. See
[Credentials from the account service](guides/credentials-from-the-account-service.md#credentials-at-the-gate).

Also to look at in this step's discovery:

- Short-lived GitHub tokens minted by the account service (a GitHub App), so
  no long-lived token is stored anywhere.
- Version 2 of the credential plugin interface (`provide`), if the hosted
  source's third contract version needs it.
- Containers inside a shed trusting the gate's certificate authority, and
  what a Docker restart needs. Agents that run Docker in a gated shed meet
  this.
- Already listed above: a client's policy mount can carry a real token into
  a gated shed.

Until step 6 the service releases a credential to the gate when the server
asks, as it releases every stored credential today. Step 6 adds the person's
grant.

This step starts with a short discovery of one more question: whether the
service should also hold the secrets of a service client, and how other
products do it. Two facts from step 3 bear on it. A gated shed started by a
service client receives no gate values today, because only a person's
machine source supplies them. And a client whose policy names a server mount
that holds a credential gets the server's real token in its gated guest,
which the gate passes because it is not a placeholder. Anything the
discovery concludes for service clients is built after step 4.

### 4. Service clients at the account service

A service client of a cloud server becomes an identity the account service
issues and can switch off, with all of its policy held there. Today such a
client is a name in the server's config file with a certificate that lasts up
to a year, and the service acts on the server's word.

- A client is registered at the service and enrols a key with a one-time
  code. It exchanges a ten-minute token from the service for a client
  certificate from the server, valid one hour, and sends a fresh token with
  each create. The server keeps one way of recognising a caller.
- The service holds the client's lease maximum and default, machine limit,
  name prefix, images, sizes and servers allowed, and the network modes it
  may use with a default.
- Compute contract v2: the caller's token on create and extend, the actor on
  every call, the network mode on create, and the modes the service enforces.
  v1 is deleted when both sides are deployed.
- The orchestrator that uses a service client today is updated in the same
  plan.
- Removed: `auth.clients` on a remote-backend server, the leftovers of token
  mode, and the server's own enforcement of client limits for cloud sheds. A
  Firecracker or VZ server keeps `auth.clients`, linked or not.
- Direction for a service client's credentials: the account service holds a
  service client's credentials as a set of their own, set by an operator,
  released only to the gate and never to a guest; designed after step 4.

Done when:

- a client with no entry in any server config creates, runs and deletes a
  cloud shed;
- switching the client off at the service refuses its next create at once
  and its API calls within the hour, with no restart;
- the service refuses a create that names a client without that client's own
  token;
- both audit logs name the actor on every call;
- the orchestrator runs a task end to end on the cloud deployment;
- rule 1 holds.

### 5. `isolated` means the same on a cloud machine

On Firecracker and VZ an `isolated` shed reaches the internet and no private
address. On a cloud machine today the mode covers only who can reach the
machine. The account service adds an egress rule that denies the private
ranges, states it through the compute contract, and a server offers
`isolated` only while the statement holds.

Done when the bypass suite's cases for `isolated` pass against a real
machine, and the metadata address is settled. A firewall rule does not cover
that address: in the spike it kept answering HTTP, DNS, NTP and DHCP under a
rule that named its range. The plan states what a guest can reach or learn
through each of the four, closes what breaks the promise of `isolated`, and
records why anything left open (a machine needs DHCP for its address) does
not. A test covers each. If the promise cannot be kept, a cloud server does
not offer `isolated`.

### 6. People sign in at the account service

A person proves to the account service that they asked for a cloud shed, for
more time on one, and for their stored credentials. Today the service takes
the server's word for all three.

- `shed login` (name proposed) approves the device: the CLI shows a code and
  a link, the person signs in through the company's identity provider in any
  browser on any machine, and the CLI polls. There is no local callback, so
  it works over SSH on a machine with no browser.
- The device's session lasts a period the organisation sets, 30 days by
  default.
- The person's token goes with create, extend and the delivery of stored
  credentials. Start, stop and delete stay on the server's word, with the
  actor recorded, so an admin can still stop or delete any shed.
- SSH keys stay the way into a server and its sheds.
- The desktop app signs in the same way. The phone app follows in a plan of
  its own; until then it cannot create or extend a cloud shed.
- The hosted source, on provision contract v3 since step 7, carries the
  person's grant from here on, and the service refuses a request without it.

Done when:

- a person signs in from a headless machine and creates a cloud shed;
- the service refuses a create, an extend or a delivery for a person whose
  device is not signed in, even when the server asks, with one exception: a
  delivery when a shed starts is accepted on the grant the service recorded
  at that person's create, for that shed and inside the grant's period;
- a session that has ended refuses the next create and leaves running sheds
  and SSH sessions alone;
- rule 1 holds.

### 9. Link certificates

A cloud machine trusts a certificate authority in place of the server's one
key, and each connection from the server carries a short-lived certificate
that names the actor, the shed and the request. The actor then reaches the
guest's own log.

Two constraints are recorded. The trusted key arrives at create and is not
baked into the image. And signing by the account service must not make
reaching a running machine depend on the service being up.

## After this list

In no fixed order. Each needs its own discovery or plan.

### Gated cloud sheds

`gated` on a cloud machine needs a gate the account service runs beside the
machines, and an egress firewall that allows only that gate. A deployment
without one offers `open` and `isolated`.

A discovery follows step 6: what a small gate costs to run, where it can run,
and what it needs from a machine's identity. The expected outcome is a gate
proven end to end on the cloud deployment and optional per deployment, so
that a deployment can turn it off and fall back to `open` and `isolated`.
Whether it is built before or after step 9 is decided there.

Hardening to look at with it:

- Name constraints and rotation for the gate's certificate authority.
- A response that echoes request headers returns the held value to the guest
  (response redaction).

Requirements already recorded:

- A credential is bound to one incarnation of one shed, never to an address
  alone. The service updates the gate's map before an address can be released
  or reused, and the gate refuses an unknown source.
- A credential the machine holds for itself (a link certificate, or a token
  issued at create) can be a second check.
- The values must reach the service's gate, not the server.

### A second cloud

[Cloud sheds on AWS](discovery/cloud-sheds-on-aws.md): one EC2 instance per
shed behind the account service, in a private network. Its decisions are
recorded and its first spikes are run. It waits for the list above.

### More than one server copy

A store interface with files for local servers and Postgres for the cloud
backend, then several copies of a cloud server. Recorded with the AWS
discovery.

### Smaller items

- **The phone app signs in**, after step 6.
- **Sign-in for all access.** A first half: on a linked server a person's
  API certificate is exchanged for a token from a signed-in device, over the
  route step 4 builds for service clients, in place of their SSH key. The
  second half: SSH certificates issued on sign-in, so a person's SSH key
  alone opens nothing on a linked server.
- **Admin pages at the account service** for service clients, events and
  health, with an admin role separate from a person's own use of sheds.

### Backlog

Items with no step yet.

- **Request IDs in the VZ helper protocol.** Today a status read that times
  out stops the helper, which fails closed, and a status report can lag a
  restarted child. Plan 047's push generation is a base for it.
- **Git over SSH through the gate**, and keys passed as query parameters.
- **The four accepted limits of plan 045** stay as recorded in the
  [gate guide](guides/credentials-at-the-gate.md#limits): a rotated value
  after a server crash; a write already under way when a request is revoked;
  no HTTP/1.1 head deadline on terminated connections; a `hosts.yml` copied
  under another name.

### Waiting on other decisions

- **AWS request signing**, with the deferred AWS work.
- **A desktop editor for gate settings, and the desktop's "gate" badge**,
  after the rethink of the clients that follows this roadmap.
- **The phone app's move off token mode**, for the same reason.

## Firecracker Hardening

- Consider reducing `MaxMessageSize` (16MB) or adding streaming for large messages in agentproto.

## Shed Hardening and Orchestration

Follow-ups to service clients and the [network modes](reference/network.md) (see [Security](reference/security.md)). The restricted modes, credentials at the gate and rules from the account service are in [the order of work](#the-order-of-work) above.

- **MSS clamping** on the host's forwarding path, for container traffic on a reduced-MTU path ([#202](https://github.com/charliek/shed/issues/202)).
- **Per-certificate revocation** for service clients in a server's config file, by serial, instead of removing the whole client. Clients of a cloud server stop needing it at [step 4](#4-service-clients-at-the-account-service).
- **Firecracker under its `jailer`** (chroot, namespaces, privilege drop), so a VMM escape is not root on the host.
- **9P over vsock**, so a shed's server mounts are not reachable on the bridge by other open sheds.
- **Restore the bridge and NAT at `serve` start**, so creates work after a host reboot without re-running `shed-server setup` ([#413](https://github.com/charliek/shed/issues/413)).

## Notification Channel Enhancements

Future uses for the persistent agent↔host notification port (1026):

- **Agent-pushed resource metrics** — CPU/memory/disk usage pushed from agent at configurable intervals. Enables `shed status` to show live resource usage without exec overhead.
- **Process event notifications** — agent notifies host when provisioning hooks finish, services crash, or long-running processes exit. Enables reactive orchestration.
- **Log streaming** — structured log events from inside the VM pushed over the notification channel. Alternative to SSH-based log tailing.
- **Provisioning pipeline over persistent connection** — consolidate the sequential exec calls during provisioning into a single persistent connection to reduce vsock connection overhead.

## Other Potential Enhancements

### GPU Passthrough Support

Enable GPU access in Firecracker VMs for ML/AI workloads. This would require:
- VFIO-based GPU passthrough
- Driver installation in rootfs
- Resource allocation management

### Snapshot/Restore

Enable fast VM startup using snapshots:
- Pre-boot snapshots for instant start
- User-triggered snapshots for state preservation
- Snapshot management commands

### Resource Limits

Enhanced resource management:
- CPU quota/throttling
- Memory overcommit policies
- I/O bandwidth limits
- Network rate limiting

### Virtiofs Support for Firecracker

If Firecracker adds virtiofs ([issue #1180](https://github.com/firecracker-microvm/firecracker/issues/1180)), credentials and local-dir mounts could use virtiofs instead of 9P for improved performance. The VZ backend already uses VirtioFS via Apple's Virtualization.framework.

### Intel macOS VZ Support

Expand the VZ backend beyond Apple Silicon to support Intel macOS hosts.

- Add architecture-aware VZ rootfs build support (`linux/amd64` path in `scripts/build-vz-rootfs.sh`)
- Validate vfkit + kernel boot flow on Intel Macs
- Add Intel-specific setup and troubleshooting documentation

### Multi-node Sheds

Support for distributed development environments:
- Multiple VMs working together
- Shared networking
- Service discovery
- Orchestration integration

## General Quality

- Revisit docstring coverage thresholds and expand public API documentation if needed.
