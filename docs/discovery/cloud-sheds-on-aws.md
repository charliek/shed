# Cloud sheds on AWS

Status: discovery (2026-12-02), with the [decisions](#decisions) recorded the
same day. The first spikes ran in a development AWS account on 2026-12-02 and
everything they made was removed. **Deferred on 2026-12-06:** the owner decided
that everything is made to work on Google Cloud with the account service
first (service clients and people signing in, link certificates, the rest of
the egress work), and AWS follows. The AWS account used for the spikes also
has limits that need AWS Support: it refuses to create load balancers, and its
on-demand limit is 8 vCPUs. No product code has been written. The order of
work is in the [Roadmap](../ROADMAP.md), which wins over any order stated on
this page. Related: [Egress control and credentials at the
gate](egress-and-credentials.md) and [Identity at the account
service](identity-at-the-account-service.md).

## Summary

- The compute contract needs no breaking change. An AWS deployment is a second
  cloud adapter inside the account service, an AWS build of the machine
  image, and one change to shed-server so it accepts machines on private
  addresses.
- Start with one EC2 instance per shed in private subnets, reached only
  through shed-server: the direct port of Compute Engine, and what Coder and
  Ona also come down to on AWS.
- AWS closes the Compute Engine spike's gaps: metadata off per instance, the
  resolver filtered or removed per VPC, and security groups that name each
  other. shed's own gate in the VPC stays the enforcement point for `gated`.
- The account service can run several instances with small changes.
  shed-server cannot yet: it is one process with local files.

## The request and its constraints

The owner asked what it takes for shed and the account service to supply
cloud sheds from AWS in a company's account. The constraints given:

- No public address on any machine. Entry only from a short list of known
  addresses (about five ranges, behind a company VPN).
- Sheds are created from the CLI, with the same lease rules as on Google.
- Two classes. Service clients create sheds with a fixed lease, under a
  maximum each customer sets (Nocturn, an orchestrator that runs agents in
  sheds as a service client, is the one that exists). People's sessions are
  extendable to a five-day cap.
- No single node and no fixed address for the control plane.
- Two ways to run shed-server: local with almost no setup, and clustered in a
  cloud with a database (Postgres first) and a secrets manager.
- A company adapts shed at the account service, not by forking shed. shed
  itself names no cloud.

## The recommended shape

### What runs where

- One dedicated account and VPC per deployment, scoped by tag, VPC and
  security group, never by account, so a shared account also works.
- Clients reach a Network Load Balancer, which reaches shed-server in private
  control subnets. shed-server alone reaches a machine, over SSH on a private
  address, and calls the account service, which alone calls AWS (with its
  task role's credentials). No machine has an instance role or metadata.
- shed-server dials in; a machine opens no connection to the control plane.
  Inside the VPC this is the stronger choice: no secret in the guest, and
  `none` and `gated` sheds still take sessions. The contract keeps room for a
  dial-out access kind if a control plane outside the network is wanted.
- One compute contract for every cloud; Google keeps working throughout.
- Machines leave through the gate (`gated`) or a NAT gateway, whose addresses
  are the only fixed addresses in the design.

Compute shapes considered:

| Shape | Five-day sessions | Many short runs | Main cost or risk |
|---|---|---|---|
| 1. One EC2 instance per shed (chosen) | Yes; stop and start keep the disk | Works, a whole instance each | An adapter, an AMI, the private-address change |
| 2. A pod per shed on EKS in an isolated sandbox | With care: Auto Mode nodes live at most 21 days | Yes | Weeks old; systemd and Docker inside untested |
| 3. Firecracker hosts on EC2 | Awkward: a host stop ends every shed on it | Best | shed becomes a scheduler |
| 4. Managed agent runtimes | No (8 hours), or 14 days at EC2 plus 12% | Only without SSH | Entry is an invoke API, not SSH |

Shape 1 proves the contract on a second cloud with the smallest change, and
its image, fence, leases and front door are reused by the others. For density
later, shape 2 is preferred because it adds nothing to shed. Auto Scaling
groups do not fit per-shed machines, since a lease owns each machine's life;
they fit the control plane, the gate and a later host fleet.

### The front door

A Network Load Balancer with two plain TCP listeners (HTTPS and SSH) and a
security group whose only inbound source is a managed prefix list of the
known ranges. TCP pass-through keeps mutual TLS end to end, which Nocturn
requires because it pins shed-server's certificate. Internet-facing is the
default; where the corporate network routes privately to the VPC, the load
balancer is internal and nothing has a public address. The TCP idle limit is
350 seconds by default, and Nocturn's exec calls stream for up to ten
minutes, so the limit is raised or the server keeps the stream alive.

### The fence per network mode

The egress decisions stand: the cloud fence and gate belong to the account
service, behind the contract, and a service offers only the modes it can
enforce. AWS can enforce all four.

| Mode | How AWS enforces it | What needs care |
|---|---|---|
| `open` | Security group allows all outbound; default route to the NAT gateway. Inbound stays port 22 from shed-server's group. | Nothing added to boot or to the path. |
| `isolated` | The same route, with private and link-local ranges kept out. In a dedicated VPC most of this is free. | Security groups only allow, so "all but private ranges" is about 30 public blocks (default quota 60 rules). |
| `gated` | Outbound only to the gate's security group. The gate knows a shed by its source address, which a guest cannot forge. | DNS, below. |
| `none` | No outbound rule. Sessions work because replies to shed-server's inbound connection are tracked. | DNS, below. |

Metadata and DNS, the two holes in the Compute Engine spike, are not blocked
by security groups on AWS either. **Metadata** is an instance option: on for
first boot (the boot unit reads user data), off before the machine is
reported running, with no instance role to steal in between. **DNS** is a
property of the VPC: a DNS Firewall group that allows nothing, or DNS support
switched off, covers a whole VPC, so `gated` and `none` machines need a
second, closed VPC. In `gated` the gate resolves names.

The gate:

| Option | Gives | Lacks |
|---|---|---|
| shed's gate on a small fleet in the VPC (chosen) | The same program and rule format as Firecracker, per-shed rules, credential swap. About $12 a month for a small instance. | Has to be operated: two instances behind an internal load balancer. |
| Network Firewall proxy | Managed host-name rules, selective TLS inspection. | No credential swap. Per-shed rules unconfirmed. About $290 a month per zone plus traffic. |
| The company's central inspection | What the company already enforces. | Nothing per shed. It composes with the first: the gate's own route goes through it. |

The contract's `exclusive` judgement is simpler than on Google. The adapter
reads a few facts exactly: the machines' group has one inbound rule naming
shed-server, no rule names the group itself, the shed subnets hold no other
interfaces, and no subnet assigns public addresses. The cloud adds up the
rules of every group attached to an interface, so the adapter reads all the
groups on each shed interface, or shows that only the machines' group is
attached. Anything unreadable still answers 503.

### Leases and the backstop

The service deletes a machine at the end of its lease, running or stopped,
and reconciles against the cloud every minute. The lease is the only clean-up
rule, and its settings are the customer's policy at the account service.

| Setting | Held by today | Today's value |
|---|---|---|
| A person's first lease, cap, extension | Account service policy | 24 hours, 5 days, extension allowed |
| A client's lease | The client, at each create | Required; never extended |
| The clients' maximum lease | Account service, one value for all clients | 5 days |
| One client's default and cap | shed-server's config (`max_age`) | Changed by edit and restart |
| Machine limits | Service: per person and organisation. shed-server: per client, counted in one process | 4 and 10 |

Gaps: a client's cap sits in shed-server's file apart from the customer's
policy, no per-client machine limit exists at the service (the server's count
is per process), and a mismatch between the two caps shows as a refused
create. Decision A14 moves the per-client numbers to the account service.

EC2 has no built-in expiry like Google's termination time. The backstop is a
one-time EventBridge Scheduler entry per machine, created with the instance,
that terminates it at the cap. It runs without the account service and, unlike
Google's, also removes a stopped machine. The existing sweep and orphan
reconcile work from tags, and the vCPU quota and a budget alarm bound the
account. The account service's permissions can be narrow: launch from one
template into the shed subnets, start, stop and terminate only tagged
instances, and no permission to pass a role.

### Chosen first, and kept possible

Chosen first: one on-demand EC2 instance per shed, one shed-server copy with
file state, the account service on two or more instances, shed's own gate,
and the lease as the only clean-up rule. Not planned, kept possible: an
idle-stop policy (A11), Spot (A8), pods on EKS (A1), an AWS identity for a
shed (A7), a control plane outside the customer's account (A12), DynamoDB
(A21), a signed token for a shed (A31).

Nocturn, later and outside this work: run inside the VPC (A15), stop its shed
between turns (A18), accept `gated`, and Claude Platform on AWS (A16).

## Comparable products

| Product | How it does it |
|---|---|
| Coder | Control plane on Kubernetes with Postgres; one persistent EC2 instance per workspace; the agent dials out; stops idle workspaces. |
| Ona (was Gitpod) | A runner in the customer's VPC dials out to a hosted plane; one EC2 instance per environment in private subnets; idle stop and maximum lifetime. |
| Claude Managed Agents, hosted | Anthropic runs loop and sandbox; secrets substituted at egress, only toward listed hosts. |
| Claude Managed Agents, self-hosted sandbox | Anthropic runs the loop; a worker in your VPC polls outbound and runs tools in your container. Egress and isolation are yours. |
| Claude Managed Agents, fully self-hosted | Private beta: everything in your cloud, models through Bedrock. |
| E2B, Modal, Daytona | Hosted sandboxes with hard caps (24 hours on E2B and Modal) and per-sandbox allow-lists. |
| Devin | A single-tenant VPC the vendor hosts; a fresh VM per session. |

Where shed differs: they all dial out and stop idle workspaces; shed dials in
and has only the lease. None documents a delete that survives the control
plane being down. Host-name rules inside the workspace (Coder, Daytona) can
be bypassed; shed's fence and gate enforce outside it. Anthropic's vault
substitution is the same idea as the credential swap at shed's gate.

Nocturn already uses a shed as the self-hosted sandbox for Claude Managed
Agents, over HTTPS with mutual TLS, with a lease of about 30 hours, in
`isolated`. On AWS it needs TLS passed through, a client cap above its lease,
and capacity and quota failures mapped onto the contract's two codes.

## Availability and storage

### What stops when each part stops

| Part | While it is down | What keeps working | More than one copy |
|---|---|---|---|
| shed-server | No new sheds, sessions or exec. Open sessions drop. | Every running shed and detached agent turns. Leases, because the service enforces them. | Not today |
| Account service | No create, start, stop or extend. Lease deletes pause. | shed-server serves sessions and signs people in from its kept user list until its trust time ends. The scheduled terminate fires. | Yes, small changes |
| Postgres | As the account service. | As above. | Managed standby |
| Gate | `gated` sheds lose outbound traffic (the safe direction). | `open` and `isolated` sheds; inbound sessions. | A stateless fleet |
| A shed's machine | That one shed. EC2 restarts it on new hardware. | Everything else. | No, by design |

shed-server is a single point of access, not of work or of clean-up. These
findings come from reading the code; nothing was run with two instances.

### The account service on several instances

Its code already expects more instances. It keeps no files and no session
store (sign-in state is in sealed cookies), and the lease sweep, refresh,
orphan clean-up, quotas and request replay are guarded by row claims and
locks in the database. Four things need attention: rate limits are counted
per process; writes to a server's inbound rule are not serialised per server
(a race that exists with one instance too); rotating the token-signing key is
a restart with no overlap; and leases are judged on each instance's clock.

### Why two shed-server copies cannot run today

- Each copy would see only its own sheds. Records load at start and the
  periodic pass never adopts a machine it did not create
  (`internal/remote/reconcile.go`, `internal/remote/state/store.go`).
- One copy would delete the other's slow creates. The rule that removes a
  machine still being created after 15 minutes checks only local records
  (`internal/remote/sweep.go`).
- A second copy on the same state refuses to start: the credential source
  bindings file is held under an exclusive lock (`internal/source/file.go`).
  On separate state the two would diverge.
- Jobs, links to machines, sessions and exec streams live in memory on the
  copy that accepted them.
- Its identity is files made at first start: SSH host key, TLS certificate,
  the client CA key, and the key it signs in to the account service with.
  Clients pin the first two.

Separately from copies, the ingress check assumes machines on public IPv4
addresses and a public server source (`internal/config/remote.go`,
`internal/remote/firewall.go`). A private setup today needs `mode: any`,
which turns `isolated` off. This is the one shed-server change AWS needs.

The good part: the records are a cache. The account service holds which
machines exist, their owners and leases, and a server that lost its records
rebuilds them at start, losing only delivery history and in-flight work. On
AWS nothing needs a fixed address: clients pin the server's keys, and the
machines' security group admits shed-server's group, so a replaced or second
copy is admitted at once.

### The state and where it belongs

| Kind | Today | Where it belongs |
|---|---|---|
| VM sheds, snapshots, images, address allocation | Files beside the disks | The host |
| Cloud shed records and delete markers | Files; a cache of the service's list | Shared store |
| Delivery results | Inside each shed's record | With the record |
| Jobs, per-shed locks, request ids, limit counts | Memory, partly mirrored in the record | Shared store, as claims with an expiry |
| Users | Config, or a copy pulled from the account service | Each copy pulls its own |
| Credential source bindings | One file under an exclusive lock | Shared store |
| Service clients and their policy | Config file; restart to change; issued certificates not recorded | The account service (A24) |
| Audit | A rotating file that `shed activity` reads | Its own sink |
| Identity keys | Files made at first start; the machine key from the environment | A secret store |
| Credential streams from a person's machine | Memory of the copy holding the stream | Per copy; not offered in a cluster (A26) |

Only users, bindings and the cloud provider are interfaces today. Unique
names, limits, a client's shed count and "one job per shed" are all enforced
by locks inside the process. The build has no database driver and no C code,
which rules out the common SQLite driver but not the pure-Go one. SQLite with
Postgres (two dialects that differ where clustering needs help), SQL for
everything, and no database at all were weighed and set aside. The decided
shape: clustered mode for the cloud backend only; one store
interface with a file form and a Postgres form and one test suite both pass,
drawn in whole operations since the file form has no transactions; records,
markers, delivery results, claims, limits and bindings shared, and the user
list, links and sessions per copy; audit as a table plus standard output;
an interface narrow enough (create if absent, compare and set, a claim with
an expiry, list by owner) to keep DynamoDB possible; one Postgres instance
with a database and role per service.

### Secrets

Each key is read its own way today, and only the machine key can come from
the environment. In a cluster the server's identity is made once and handed
to every copy. The decided form: every key loadable from the environment or a
file, filled by the platform from its secrets manager (shed keeps no cloud
code), and the keys that sign (the client CA, a link CA) behind a signer
interface: a file locally, a key service in a cloud, where the key cannot be
copied and every signature is logged outside the server.

## Identity and keys

What identifies whom today, from the code:

| Between | Today | Weak point |
|---|---|---|
| A person and shed-server | An SSH key the account service lists, exchanged for a 24-hour client certificate | The root is a long-lived key on a laptop; no sign-in. |
| A service client and shed-server | A certificate bundle lasting 90 days by default, longer where `cert_max_ttl` is raised | Revoked by editing config and restarting; issued certificates not recorded. |
| shed-server and the account service | The enrolment key buys 10-minute tokens; the server names each machine's owner | The service never learns that the person asked. A stolen server identity can act for any listed person. |
| shed-server and a machine | One SSH key per server opens every machine; the host key is whatever the guest published first | One theft exposes every shed; rotation reaches only new machines. |
| The guest and who is acting | Nothing; every session is the same user | A person entering their own shed leaves no audit line. |

A key per shed does not tell requests apart, and every private half still
sits with the server. A short-lived certificate per connection, naming the
actor, the shed and the request, does both and makes rotation routine; it
needs an additive contract member for the CA and an image change. A shed has
no AWS identity by design (AssumeRole credentials last at most 12 hours, 1
hour when the caller runs under a role).

The identity work (sign-in for people and service clients, the actor on every
call, link certificates) moved to [Identity at the account
service](identity-at-the-account-service.md), and its order to the
[Roadmap](../ROADMAP.md).

## Decisions

Recorded on 2026-12-02. Notes are the owner's, lightly edited.

| # | Question | Decision | Owner's note |
|---|---|---|---|
| A1 | Which compute shape is built first | One EC2 instance per shed. | With seams where needed and possible to enable pods on EKS in the future. |
| A2 | Where the control plane runs | shed-server and the account service inside the same VPC. | The architecture diagram looks like it should work, with the enhancements discussed to let shed-server and the account service run on several nodes. |
| A3 | How the known addresses reach it | Support both load balancer schemes; default to internet-facing with a prefix list. | |
| A4 | Dedicated account or the company's shared network | Dedicated account and VPC, not attached to the corporate network. | I'd like to be able to deploy in a shared account too, but it is not required for the MVP. Development will likely be a shared account for simplicity; production can be dedicated. |
| A5 | How the service learns a machine's host key | The guest prints it on the serial console and the adapter reads console output. | Why does a user need to see the host key? I'd expect the CLI to show what is needed about created sheds, and VM creation to happen in the account service as an adapter a company can change for its deployment model. |
| A6 | Which gate for `gated` | shed's gate in the VPC, with the company's inspection behind it where one exists. | Right for this MVP, and the way it is built lets a company choose other options by changing the account service. |
| A7 | AWS credentials for sheds | Not in the first build. | Make sure no AWS credentials are added to the node. A shed identity may be an enhancement later; out of scope now. |
| A8 | Spot for service clients | On demand first; Spot later as a property of a catalog size. | |
| A9 | Adapter and infrastructure code | The AWS Rust SDK in the account service; one reference module kept with its deploy files. | For this MVP use OpenTofu as the reference. A company would use Terraform with its own modules and change this. |
| A10 | Where this is developed | A personal AWS account, one zone, no endpoints. | Use the account the AWS CLI is signed in to, with a new dedicated profile. Use it for discovery and tests as needed, clean up, and keep costs under $10. |
| A11 | Stop idle sheds | No: the lease is the only rule, as today. | Follow the current Google pattern, but keep the policy flexible so it can change. Users manage their sheds within the company's policy; a default lifetime, and possibly a limit on how long a shed can exist, are the safeguard if they forget one. |
| A12 | A control plane outside the customer's account | Not for the first build. If it becomes a goal, host the account service first and keep shed-server in the customer's network. | One account is all that is needed; a company could deploy sheds in several accounts if needed. |
| A13 | A shed as the sandbox for Claude Managed Agents | Yes. | Similar to what Nocturn does now. |
| A14 | Where a service client's lease and limit settings live | With the customer's policy at the account service: a maximum lease, a default and a machine limit per client. | Lease policy, how long sheds live and how they are renewed, belongs in the account service, not shed-server. |
| A15 | Where Nocturn runs, and its sheds' network mode on AWS | Inside the VPC beside shed-server; `isolated` first, `gated` once Nocturn accepts it and a host list exists. | Not decided, but assume it for this work. More agents may grow in the same VPC; cross-account linking may come later and is out of scope. Nocturn itself is out of scope, but should be enabled later. |
| A16 | Claude endpoint for the Managed Agents worker | Anthropic's own API to start. | Claude Platform on AWS is a likely enhancement, as are more models through shed-craze. |
| A17 | How available shed-server must be in the first build | One copy for the proof of concept; the account service on two or more instances. | A single point of failure that may need manual intervention is acceptable for the MVP. Put several shed-server copies on the roadmap as the planned enhancement. |
| A18 | Nocturn stops its shed between turns | No, keep it running for the task's life, as today. | Keep Nocturn changes out of scope; it may keep running on a long autonomous run. Add this to the Nocturn enhancements to consider. |
| A19 | What clustered mode covers | The cloud backend only. | Firecracker and VZ can likely use the same basic interfaces, but stay a single-machine deployment or a personal tailnet. |
| A20 | What stores shed-server's state | Files locally, Postgres for clusters, one store interface with a shared test suite. | With a seam, local can change later. Start simple and pragmatic. |
| A21 | DynamoDB | Not planned; keep the interface narrow enough that it stays possible. | |
| A22 | One Postgres or two | One instance, a database and a role each for shed-server and the account service. | Keep cost down with one, and let a company use two if it wants. |
| A23 | How secrets reach shed-server in a cloud | Injected by the platform; the CA signs through an interface that can be a key service. | Companies will have their own needs and this abstracts them away. |
| A24 | Where service clients are registered | Service clients sign in at the account service. | Move toward the account service doing this for service clients. Keep Nocturn out of scope for the MVP; a follow-up if required. |
| A25 | Where audit goes in a cluster | A table that `shed activity` reads, and the same lines on standard output. | |
| A26 | Credentials from a person's own machine, in a cluster | Not offered. | Remote machines' credentials cannot come from a personal machine as they can now, and this will likely stay the rule. |
| A27 | What shed-server presents to a machine | A short-lived certificate per connection, signed by a CA the machine trusts, naming the actor, shed and request. | Better, and it uses the industry's concepts. It may also help performance and identity later. |
| A28 | Who holds the CA that signs those certificates | The account service (left to the assistant). | Decide this; either is fine. I expected the account service, since the data mostly comes from there and it is the extension point for companies, rather than forking shed. Get the change out first; it can change later. |
| A29 | How people prove who they are | Sign-in at the account service for the CLI, beside SSH keys. | Likely a good change, with SSH keys kept. |
| A30 | How the account service learns who asked | Now: the server states the actor on every call and to the guest. With A29: the person's token is forwarded and required. Changed later: identity decision I11 keeps the actor on calls to the service and leaves the guest until link certificates (roadmap step 9). | Keep the change manageable; mark the rest as roadmap. |
| A31 | How a shed is identified to the gate and outside parties | By its private address; a signed token only when something outside the network must know it. | |

Readings behind four of them:

- **A5.** No user sees the host key. shed-server checks it so it knows the
  machine answering is the one the service just made. The spike found a
  28-second wait.
- **A17.** An outage costs minutes of access while sheds keep running and
  leases are enforced. Several copies come by way of the Postgres store, with
  no network file system step.
- **A24.** The option selected was a registry in shed-server's shared store;
  the owner's note moved registration to the account service, and that is
  the direction taken.
- **A28.** Chosen over shed-server: it is the company's extension point,
  server copies share no signing key, and the service can refuse a
  certificate for an ended lease or a removed person.

## Spike results

Run on 2026-12-02 in the development account (`us-east-2`), on stock Ubuntu
24.04 (the base of shed's cloud image), in a throwaway VPC with no public
address on any instance. Everything was deleted and checked afterwards,
except the development role and a signing key in its seven-day deletion
period. The cost was well under a dollar.

| Spike | Result | What it means |
|---|---|---|
| Create time | Launch to running: 5 to 7 s. To SSH port open: 13 to 16 s, on t3.small and m8i.xlarge alike (four launches). Stop: 22 s. Start from stopped to SSH: 12 s. | No pool of pre-booted machines is needed on this evidence. shed's own image, larger and doing more at boot, was not measured. |
| Host key by console | The key from the console matched the key on disk. The current-output console call showed it 28 s after the guest wrote it (27.7 and 27.5 s). The older form took more than six minutes. | A create takes about 40 s, about 25 of it waiting for the console: on par with Google. A start needs no wait. If it matters later, a one-time secret in user data, proven over the first connection, removes the wait. |
| The fence | With no outbound rule on the sheds' group, shed to shed, shed to control and shed to internet were blocked (TCP and ping). The control instance reached a shed on port 22 and nothing else. | One group with one inbound rule gives "only shed-server gets in, nothing gets out". `isolated`'s public ranges through a NAT gateway were not tested. |
| Metadata | Reachable by default whatever the security groups, and serves the user data. After the switch-off call it answered 403 within 3 s. With no role there were never credentials to read. | As designed: on for first boot, off before the machine is reported running. |
| DNS | Both resolver addresses answered any name, TXT included, with no outbound rule. A DNS Firewall group allowed one name and refused the rest, on both addresses and over TCP. DNS support off silenced both within 5 s, for the control instance too. | Confirmed: either measure covers a whole VPC, so `gated` and `none` need their own VPC. The first build's two modes do not. |
| Borrowed address | A shed sending from another shed's address got nothing through. | A31 holds: the gate can know a shed by its source address. |
| Link certificate | An Ed25519 key in the key service signed a hand-built OpenSSH certificate (317 bytes). The guest, trusting that CA, logged each login with key ID (actor, shed, request), serial and CA. A certificate naming another shed, an expired one and the bare key were refused. Unix-socket forwarding worked with its permission; a terminal was refused without its permission. | A27 and A28 are buildable as decided. Each guest lists only its own shed as a principal. The stock image ships Instance Connect's login hook in its SSH server; shed's image should remove it. |
| Lease backstop | A one-time Scheduler entry terminated a stopped instance 21 s after its minute, then deleted itself. Its role may terminate only instances with one tag; aimed at an untagged instance it was refused. Both attempts are in the audit trail. | The backstop needs no service of ours running, and its permission can be "terminate machines the adapter tagged". |
| Nested virtualization | One launch option on m8i; KVM then worked inside the instance. | It can be a property of a catalog size. |

Not run, and why:

- **The front door**: the account refuses to create load balancers. In shed's
  code the link to machines sends a keepalive every 10 seconds and the event
  stream every 25, but the SSH server and the exec stream send none, so
  whether a quiet session survives the 350-second idle limit is open.
- **`isolated` through a NAT gateway** (public ranges as outbound rules), and
  **a second VPC with DNS closed** for `gated` and `none`: with the egress
  work.
- **Create time with shed's image**: no AWS image exists yet.
- **A link certificate signed on Google**: the Google equivalent of the key
  service has not been tried.
- **A Nocturn task end to end** (Nocturn stays on Google for now) and, for
  density only, **shed's image as an isolated pod on EKS**.

## Not confirmed

- Network Firewall proxy: its price, per-instance rules and region list.
  Nitro Sandboxes and EKS isolated pods: boot time, and whether systemd and
  Docker run unchanged. re:Invent items (IAM for agents, EKS agent identity):
  secondary sources only.
- Whether the account service supports sign-in through an external identity
  provider, which a corporate deployment will require.
- Comparable products' start times and access controls. Claude Managed Agents:
  no session lifetime limit was found, which is not proof there is none.
- Nocturn: whether its worker runs against Claude Platform on AWS with only a
  session secret, and the load balancer's idle timeout figure (from memory).
- Availability: nothing was run with two instances of either service.
- A key-service signer in the account service's own language (the spike
  signed through the command line), and that Instance Connect fails with
  metadata off (inferred, not stated by AWS).
- That shed has no stop-on-inactivity for cloud sheds (the whole server was
  not searched).
- Prices: instance rates were rechecked for `us-east-2`; NAT, endpoint, load
  balancer and disk rates are from notes and memory. The fixed floor was
  estimated at $150 to $200 a month before any shed runs.

## The AWS proof of concept (deferred)

The scope as decided. It is deferred until the Google work is done and the
AWS account's limits are lifted (load balancers allowed, a higher vCPU
limit), and the spikes that could not run have run.

- **shed (this repository).** Machines on private addresses accepted by
  shed-server: an ingress mode where the service manages the rule and reports
  a private source and `exclusive`, and the server only compares. The machine
  image split into shared provisioning and a boot reader per cloud, with an
  AWS reader (name, id and keys from user data, host key printed on the
  serial console) and an AMI bake that needs no public address on the
  builder. A deployment guide for one shed-server behind a TCP load balancer,
  beside [VPS deployment](../guides/vps-deployment.md).
- **The account service.** An EC2 adapter beside the Google one, using the AWS
  Rust SDK: launch, describe, start, stop, terminate, host key from console
  output, metadata off, no instance role, on demand. Trait changes: placement
  in place of zone, instance state in place of operation polling, a security
  group in place of a network tag, database checks that accept names like
  `m8i.xlarge`. The lease backstop as one Scheduler entry per machine. A
  permission policy scoped by tag and held equal to the adapter by a test.
  Role credentials in place of a key file.
- **The cloud setup.** One OpenTofu module: VPC, private subnets, the load
  balancer with a prefix list of known addresses, security groups, one
  Postgres instance. Development uses one zone and no endpoints.
- **Network modes.** `open` and `isolated`. `gated` and `none` need the gate
  and a second VPC with DNS closed, and come with the egress work.
- **Unchanged.** Lease rules, one shed-server with file state, and everything
  on Google.

The store interface with its Postgres form, and more than one shed-server
copy, do not depend on AWS and may come before the EC2 adapter.
