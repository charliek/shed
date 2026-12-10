# Identity at the account service

Status: design written 2026-12-02, with the [decisions](#decisions) recorded
on 2026-12-06. Nothing is built. The order of work is in the
[Roadmap](../ROADMAP.md), which wins over any order stated here. Related pages:
[Egress control and credentials at the gate](egress-and-credentials.md),
[Cloud sheds on AWS](cloud-sheds-on-aws.md).

The plan for step 4, written on 2026-12-06 from a closer reading of the code,
proposes three changes to what this page says about service clients. They are
not decided, and the plan is deferred:

- The token a client presents is opaque, and the server asks the service to
  check it. A client that is switched off is then refused at the exchange at
  once. This page has the server check a signature and an expiry alone.
- A service client cannot extend a lease today, and the plan keeps that. This
  page has a client's extend carry a token.
- The server's address comes from the server's config and is reported to the
  service. This page does not say where it comes from.

The affected sections are rewritten when step 4 is built.

This page covers what changes when service clients and people get their
identity from the account service: the goals, the design, what each kind of
user sees, what is removed, how a server with no account service keeps
working, and how this work sits beside the egress work. It follows the AWS
discovery (cards A14, A24 and A27 to A30) and the egress discovery. Sources:
the shed, account service and Nocturn repositories as read on 2026-12-02.

## Summary

- **One rule holds the design together.** shed-server keeps one way of
  recognising a caller: a short-lived certificate from its own CA for the API,
  and an SSH key for sessions. What changes on a server linked to an account
  service is what a certificate is issued in exchange for, and what the
  service demands before it acts.
- **A server with no account service does not change.** Keys, users and
  service clients stay in its config file. It never asks anyone to sign in and
  never contacts anything. A local-only deployment stays a first-class way to
  run shed.
- **Three plans.** Plan A makes a service client an identity
  at the account service, with its policy there, and records who is acting.
  Plan B adds sign-in for people. Plan C adds link certificates. All three are
  done and working on Google Cloud with the account service before any AWS
  work.
- **The main gain is that the service stops taking the server's word.** Today
  a server can create machines, and ask for stored credentials, for any listed
  person or client. After plans A and B it needs the caller's own token.
- **Separate plans from egress, one roadmap.** Egress steps 2 to 4 are host
  networking and share almost no code with this work, so the plans stay
  separate. Their order is one list in the [Roadmap](../ROADMAP.md). The cloud
  half of egress (steps 5 and 6) is easier after plan A, because it needs
  somewhere to hold each client's allowed network modes.

## Goals

What is true when this work is done, on a server linked to an account service.

1. **The account service is the one place a company manages who may use
   shed.** People and service clients are created, limited and switched off
   there. A cloud server's config file names no client.
2. **The service acts only for a caller who proved they asked.** A create, an
   extend or a delivery of stored credentials carries the caller's own
   short-lived token. A stolen server identity cannot make machines or pull
   credentials for people who are not present.
3. **Every action names who did it,** in shed-server's audit log and in the
   service's.
4. **Switching someone off takes effect in minutes, with no restart.**
5. **A running shed does not depend on the account service being up.**
   Sessions and exec keep working through an outage. Only the calls the
   service itself performs wait for it.
6. **A server with no account service works as it does today,** with nothing
   new to set up.
7. **The old paths are gone, not kept beside the new ones.**

Not goals:

- Replacing SSH keys for people. Sign-in is added beside them (card A29).
  Sign-in for all access is on the roadmap as a later hardening (decision I7).
- An admin web interface for the account service. Operators keep its command
  line for now. See [Kept possible](#kept-possible-not-in-this-work).
- Signing in a client with a cloud identity in place of a stored key. The
  design leaves room for it.
- Changing how a service client uses a shed. Nocturn, an orchestrator that
  runs agents in sheds as a service client, changes only how it signs in. See
  [Kept possible](#kept-possible-not-in-this-work).

## Today

Read from the code. Two words used from here on: a **linked** server is
enrolled with an account service (`auth.directory`); a **standalone** server
is not.

| Who | How they are recognised | Weak point |
|---|---|---|
| A person, at shed-server's API | Their SSH key is exchanged over SSH for a client certificate from the server's CA, valid 24 hours. The CLI, the desktop app and the phone app each do this for themselves. The server looks the key up on every request, so removing a key ends access at once. | The root of access is a long-lived key on a laptop. |
| A person, in a session | The SSH key, on every connection. | The same. |
| A person, at the account service | Sign-in through the identity provider in a browser, held in a cookie for 8 hours. Used to add SSH keys and stored credentials. | The service gives no token to a person or to a command-line tool. It refuses bearer tokens on its pages' API. |
| A service client | A certificate bundle from `shed-server client issue`, valid up to 90 days by default and one year in production. The bundle pins the server's certificate. Its policy is in the server's config file. | Revoked only by removing the client from config and restarting. One certificate cannot be revoked. A new server certificate breaks every bundle. |
| A service client, at the account service | A name an operator registered for a server. It has no credential and no policy of its own. One maximum lease covers all clients, and there is no limit per client. | The server types the name into the request. The service checks only that the name is registered. |
| shed-server, at the account service | An enrolment key signs a 60-second assertion, which buys a 10-minute token. | Nothing in any call says who asked. Start, stop and delete carry only a request ID. |
| Stored credentials | The server asks for a person's credentials by name. The service checks the server's grant and the person's opt-out for that server. | Nothing proves the person asked. shed's own [security page](../reference/security.md) says a server "can ask for anyone the service holds values for". |

Two details matter for the design. First, a client's machine limit
(`max_sheds`) is enforced by shed-server even for cloud sheds, while its
maximum age is sent to the service as the lease. So one client's policy is
already split across two places. Second, the account service signs every
token with a single key and has no overlap when that key changes.

## The design

### The rule

shed-server recognises a caller the way it does today: a certificate from its
own CA for the API, an SSH key for a session. That is one code path for every
server, standalone or linked.

A linked server changes two things around that path:

- **What a certificate is issued for.** A service client's certificate is
  issued in exchange for a token from the account service, in place of an
  operator running `client issue`.
- **What the service demands.** For the calls the service performs, the
  caller sends a fresh token of their own. shed-server passes it on, and the
  service refuses without it.

Accepting the service's tokens directly on every API request was considered
and rejected (decision I2). A token lasts ten minutes, so an account service
outage would cut off running work within ten minutes. A Nocturn task runs for
hours and calls exec throughout. A certificate keeps working through an
outage, and its key never travels.

The exchange needs one route on shed-server that is reachable without a
client certificate. Today the HTTPS port refuses a connection without one.

### A service client, after plan A

1. **Register.** An operator adds the client at the account service: its
   name, the servers it may use, and its policy. The service prints a one-time
   code.
2. **Enrol.** A command (`shed client enroll`, name proposed) makes a key,
   spends the code and writes a credential file: the service's address, the
   client's ID and the private key. This is the same exchange a server uses to
   enrol today. The key has no expiry unless the operator sets one, and is
   switched off at the service (decision I4).
3. **Get a token.** At run time the client signs a short assertion with its
   key and asks the service for a token for one named server. The token lasts
   ten minutes. The answer also gives that server's address and certificate
   fingerprint, so the client needs nothing server-specific in its file
   (decision I5). The server reports that fingerprint when it signs in to the
   service.
4. **Get a certificate.** The client presents the token and a signing request
   to shed-server. The server checks the token's signature against the
   service's published keys, that it names this server, and that it has not
   expired. It issues a client certificate valid for one hour. From here the
   API works as it does today.
5. **Create.** The client sends a fresh token with the request. shed-server
   forwards it in the compute call. The service checks that it names this
   client and this server, applies the client's policy, and records the client
   as the actor.
6. **Switch off.** An operator disables the client. Creates are refused at
   once. The last certificate expires within the hour. Nothing restarts.

The token must name one server, so a server that receives it cannot use it
anywhere else.

This applies to cloud servers only (decision I1). A Firecracker or VZ server
keeps its clients in its config file, linked or not.

### What the service holds for a client

For cloud sheds the service holds all of it (decision I3): the maximum and
default lease, the machine limit, the name prefix, the images and sizes
allowed, and the servers it may use. The allowed network modes join this when
the cloud half of egress arrives. shed-server enforces none of it for cloud
sheds and reports the service's refusal with its reason, as it does for
people now.

### A person, after plan B

1. **Sign in once per device.** `shed login` (name proposed) shows a short
   code and a link. The person opens the link on any device, signs in through
   the company's identity provider as they do for the service's pages, and
   approves the device's key (decision I8). The CLI polls the service until
   the approval arrives. There is no local callback, so this works headless:
   from an SSH session on a machine with no browser, the person opens the link
   on another computer and never pastes a localhost address back into the
   terminal. The device's key is then good for a period the organisation sets
   at the service, 30 days by default. Approving a device needs a fresh
   sign-in (decision I9).
2. **Reach a server as today.** `shed server add`, the certificate and SSH
   sessions are unchanged. The SSH key stays the way in.
3. **Prove it when the service acts.** On create, extend and delivery of
   stored credentials, the CLI gets a ten-minute token for that server and
   sends it. shed-server forwards it. The service checks that the token is the
   owner's, or an admin's, and records the person as the actor.
4. **Without a sign-in,** those three calls are refused with a message that
   names the service and says to run `shed login`. Everything else works.

The desktop app signs in the same way, by opening the link. The phone app
follows in a separate plan after plan B (decision I16). Until then the phone
cannot create or extend a cloud shed; everything else works.

### Which calls need the caller's token

| Call | Today | After | Why |
|---|---|---|---|
| Create a cloud shed | Server names the owner | The owner's token | Spends money and starts a lease in someone's name |
| Extend a lease | Server's word | The owner's token, or an admin person's | Spends money |
| Deliver stored credentials | Server names the person | The person's token, or a grant the service made when it accepted their create | Releases secrets |
| Start, stop, delete | Server's word, no actor | Server's word, with the actor stated and recorded | They stay inside the lease or reduce cost, and a local admin must still be able to stop and delete |
| List, usage, catalog | Server's word | Unchanged | Reads |

This is decision I6. One consequence: a local admin, who exists only in a
server's config, can still list, start, stop and delete any shed, but can no
longer extend a cloud shed. They already cannot create one. Decision I10
confirms this.

One design point for the plan: credentials are also delivered when a shed
starts, when the person may not be at the keyboard. The service can record a
grant for that shed when it accepts the person's create, so the server never
has to hold a token.

### Who is acting

Every compute call gains an actor: the kind (person, client, local admin or
the server itself), the name, and how they came in. The service records it,
marked as proven when a token came with it. shed-server's audit log gains the
lines it lacks today: people's API calls and people's own sessions. The guest
is left out for now (decision I11): link certificates carry the actor to the
guest's log for free when they arrive.

## Who sees what

| Who | Standalone server | Linked server, after plan A | Linked server, after plan B |
|---|---|---|---|
| A person using the CLI | No change | No change | `shed login` once per device. Create, extend and `shed provision` need it. Sessions, exec, list, stop and delete do not. |
| The desktop app | No change | No change | A sign-in prompt that opens the browser, then the same rule as the CLI |
| The phone app | No change | No change | Cannot create or extend a cloud shed until its own plan after plan B; everything else works (decision I16) |
| A person at the account service's pages | Not applicable | No change | A page to approve a device, and a list of their devices with a way to remove one |
| A service client on a cloud server | Not applicable | A credential file from the service replaces the bundle. It gets tokens and certificates by itself. No yearly renewal. | No further change |
| A service client on a Firecracker or VZ server | No change: `auth.clients` and `client issue` | No change (decision I1) | No change |
| The operator of a cloud server | Not applicable | `auth.clients` is refused in config. Nothing to issue or renew. | No change |
| The operator of the account service | Not applicable | Registers clients with their policy, switches them off, reads the audit log with actors in it | Sets how long a device stays signed in |
| A local admin on a linked server | Not applicable | No change | Can no longer extend a cloud shed (decision I10) |

### The shed CLI

- **New:** `shed login`, `shed logout` and a way to see the sign-in's state
  (plan B); `shed client enroll` (plan A). Names are proposals.
- **Unchanged:** `shed server add` and everything after it. A linked server
  already tells the CLI the address of its service, so `shed login` needs no
  address typed.
- **Refusals:** a create without a sign-in says so and names the command. It
  is not an authentication error and does not send the user back to
  `server add`.

### Nocturn

- The `NOCTURN_SHED_CLIENT` variable holds the credential file in place of the
  bundle. Both providers share it, as now.
- Its client gains two steps before the first request: a token, then a
  certificate. Both repeat by themselves. The certificate checks on the bundle
  and the 30-day expiry warning go away.
- Its lease of the task's maximum age plus six hours is checked against
  Nocturn's own cap at the service. Today that cap is shared by all clients.
- Its machine limit moves from the server's config to the service. The
  refusal changes from the server's code to the service's, and Nocturn
  already waits on both.
- Its test double of shed-server gains a token check, and a small double of
  the service's token endpoint is added.
- It stays on the Google deployment. Deploy order matters once: the service
  first, then shed-server, then Nocturn with its new credential.

## Servers with no account service

A standalone server is one config file and nothing else: people are SSH keys
(one implicit admin, or a list under `auth.users`), service clients are
entries under `auth.clients` with a certificate from `client issue`, and
policy is in the file. That stays a first-class way to run shed. Many users
outside a company will run shed this way, so a local-only deployment with no
account service must keep working (the owner's note on decision I12).

The design protects it in three ways:

- **One way of recognising a caller.** Because a linked server still ends in
  a certificate from the server's own CA, the standalone path is the main
  path, exercised by every request on every server. It is not a second mode
  that can rot.
- **The seams already exist.** People come through one lookup with two forms,
  config and the service's list. Plan A gives clients the same shape: config
  on a server with a local backend, the service for cloud sheds.
- **No new requirement.** A standalone server never asks for a sign-in, never
  fetches a key set and never needs a network.

The only changes a standalone operator sees are renames from the clean-up,
such as `auth.token_ttl` becoming a certificate setting.

**Acceptance for this, in every plan:** the integration suite passes against
a standalone Firecracker and a standalone VZ server with no test changed, and
a server started from the shortest documented config runs with no outbound
connection.

## What is removed

The owner asked for the old code and interfaces to go as each change lands,
with no compatibility kept. This is the list.

### shed

- `auth.clients` on a server whose backend is `remote`: refused at config
  load. With it go the mapping of a client's maximum age to a lease,
  shed-server's own machine count for cloud clients, and the reaper's special
  case for cloud sheds.
- Compute contract v1. A v2 carries the actor, the forwarded token and policy
  per client. v1 is deleted once both sides are deployed (decision I12).
- The leftovers of the removed token mode: `auth.token_ttl`, the `authtoken`
  package name, token wording in the SDK and CLI, and the CLI's decoding of a
  mode that no server offers.
- Three places where the docs describe behaviour the code no longer has,
  found while writing this design: what is audited for a client's shed, where
  a shed's user origin is kept, and who ends a cloud client's shed.

### The account service

- The table that registers a client as a name per server. A clients table
  with a credential, a policy and the servers allowed replaces it.
- The single maximum lease for all clients in the compute policy.
- The create path that accepts an owner on the server's word.
- The single signing key with no overlap. Servers now check tokens too, so
  the key set must carry the previous key through a change.

### Nocturn

- Bundle parsing, the pinned-certificate check, the certificate-shape checks
  and the expiry warning.
- The setup step that issues a bundle over SSH on the server host, and the
  documentation for it.

## Is each change worth it

Each change, with what it buys and what it costs. One verdict differs from
the AWS discovery: the actor is not passed into the guest now (card A30,
decision I11).

| Change | Buys | Costs | Verdict |
|---|---|---|---|
| Policy per client at the service | One place for a client's limits. The cloud half of egress needs it for network modes. | Small. A table and a contract member. | Yes. Fold into plan A so the client record is built once. |
| Clients sign in at the service | Switch a client off in minutes with no restart. No yearly bundle. The service checks the client itself. A server certificate can change without breaking clients. | Medium. A token check and one new route in shed-server, client enrolment in the service, Nocturn's client. A client's key has no expiry unless one is set. | Yes. |
| Say who is acting | An audit trail a company can use. Cheap once tokens are forwarded. | Small. | Yes. In plan A. Leave the guest out for now. |
| People prove they asked (plan B) | Closes the largest gap: a server can no longer create machines or pull stored credentials for absent people. | Medium to large. Device approval in the service, `shed login`, and a change in the CLI and the desktop app. The phone app follows in its own plan. | Yes. |
| Sign-in for all access, SSH certificates, no keys | What a security team expects: single sign-on and a second factor in front of every session. | Large. Every editor and tool that uses plain SSH has to go through a certificate the CLI manages. | Later. Not in plan B. Worth doing when a customer asks. |
| Link certificates signed by the service | A copied link key stops being root on every machine. Access after a server compromise ends in minutes. | Medium, plus a new dependency: reaching a machine would need the service to be up, which goal 5 forbids unless certificates are cached. That needs its own design. | Yes. Plan C, the last of the three, before any AWS work (decision I14). |
| The actor passed into the guest now | The guest's log names a person. | An agent protocol change, for a log the guest's own root can edit. | No. It comes with link certificates. |

## The plans and their acceptance criteria

Three plans replace five steps that an earlier order listed apart: policy
per client, the actor on each call, client sign-in, people's sign-in and link
certificates (decision I13). The first three all reshape the same client
record and the same contract, so building them apart means building parts
twice. All three plans are done
and working on Google Cloud with the account service first; AWS comes later.

### Plan A: service clients at the account service

Touches shed, the account service and
Nocturn, and ships to the Google deployment. It can ship in milestones: the
service and shed first, Nocturn second.

Done when:

1. A client registered only at the account service creates a cloud shed,
   runs commands in it and deletes it, on a server whose config names no
   client.
2. A cloud server refuses to start with `auth.clients` in its config, and
   says where clients now live.
3. The service refuses a create for a client when the request carries no
   token from that client, a token for another server, or an expired one. A
   test presents the server's own token alone and is refused.
4. An operator sets a maximum lease, a default lease and a machine limit for
   one client without changing another's. A create over either is refused
   with a reason the client can read. A change applies to the next create with
   no restart.
5. An operator disables a client: its next create is refused at once, and its
   API access ends within one hour, with no restart of anything.
6. Every compute call leaves an audit row at the service that names the actor
   and says whether a token proved it. Every API call and session leaves an
   audit line at shed-server that names a person or a client.
7. With the account service stopped, a client holding a certificate keeps
   running commands in its sheds until the certificate ends. A create is
   refused with a message that names the service.
8. Nocturn completes a task on the Google deployment with the new credential,
   for both providers, with its 30-hour lease accepted under its own cap.
9. The standalone acceptance holds: clients from `auth.clients` work
   unchanged on Firecracker and VZ.
10. The hermetic cloud suite covers the new flow against the reference
    service, compute contract v1 is gone, and nothing on the removal list for
    plan A remains.

### Plan B: people prove they asked

Touches the account service, the CLI and the desktop
app. The phone app is not in plan B: it follows in a separate plan (decision
I16), and may be left unable to create or extend a cloud shed for a while.

Done when:

1. `shed login` signs a device in through the identity provider, on a machine
   with a browser and on one without, including from an SSH session with the
   link opened on another computer and no local callback.
2. Signed in, a person creates and extends a cloud shed and receives their
   stored credentials. Not signed in, each of the three is refused with a
   message that names the command to run, and every other command works. The
   delivery at a shed's start under criterion 3's exception is not refused.
3. The service refuses a create, an extend and a delivery for a person when
   the server presents no token from that person. A test with the server's own
   token alone is refused. One exception: a delivery at a shed's start is
   accepted on the grant the service recorded when it accepted that person's
   create, for that shed only and inside the grant's period (criterion 5).
4. A person removes a device on the service's pages, or an operator disables
   the person: tokens stop at once. Disabling a person also ends the grants
   recorded for their sheds. Whether removing one device ends the grants made
   from it is settled in the plan.
5. A shed stopped and started again still receives its credentials, without
   the person signing in again inside the period the grant allows.
6. The desktop app signs in and passes the same checks. (The phone app passes
   them in its own plan.)
7. The standalone acceptance holds, and a standalone server never prompts for
   a sign-in.
8. With the account service stopped, sessions, exec, list, stop and delete on
   a linked server keep working.

### Plan C: link certificates

Plan C is the last of the three plans and comes
before any AWS work (decision I14). It is not designed here. Before it is
planned it needs an answer to how a machine stays reachable while the service
is down, and a check that the Google deployment can sign with a key it cannot
export.

Two constraints on its design:

- The key a machine trusts arrives at create. It is not baked into the image.
- A certificate signed by the service must not make reaching a running
  machine depend on the service being up (goal 5).

## Where this meets the egress work

Egress steps 2 to 4 (the gate with the Firecracker fence, the VZ fence,
credentials at the gate) are networking on a host. This work is who is
calling and what the service will do for them. They share a few config and
policy files in shed, and nothing in the account service until egress
reaches the cloud. They stay separate plans.

Nothing here had to come before those steps. Steps 2 and 3 are built and
step 4 is being built. No part of this work makes the gate or the fences
easier: on a host the gate finds a shed by its address or its helper process,
not by who owns it.

Where they do touch:

| Where | Egress | This work | What to do |
|---|---|---|---|
| A client's network setting in server config | Step 2 replaces profiles with the four modes | Plan A leaves `auth.clients` alone on local backends and removes it for cloud | No conflict, since decision I1 keeps clients in config on local backends |
| What Nocturn reads back | Step 2 kept the fields Nocturn sends and checks (`network`, `network_profile`, the `network_profiles` feature) | Plan A changes how Nocturn signs in | One Nocturn change, in plan A. |
| Which modes a client may use on cloud | Step 5: the service's administrator sets the default and what a client may choose (egress decision D8) | Plan A creates the client record that holds policy | **Plan A before egress step 5.** Otherwise step 5 adds policy to a table plan A then replaces. |
| The compute contract | Step 5 needs the network mode on create and a statement of the modes the service enforces | Plan A adds the actor, the token and client policy | Plan A writes v2 with all of them, so step 5 needs no further version. |
| A person's credential sent to a cloud gate | Step 5: the service loads it into the gate, with shed-server not on the path | Plan B: the service releases a person's credentials only with that person's token | **Plan B before cloud gates hold people's credentials.** Until then the service would load them on the server's word. |
| The provision contract | Step 4 adds v3 with items for the gate, for machine sources only; the account service stays on v2 | Plan B adds the person's token to a delivery request | Plan B moves the account service to v3 with the person's grant, and v2 is deleted. Marking a stored credential for the gate follows as its own step. |
| Rules from the service | Step 6 uses the directory list's reserved rules member | Nothing, since decision I1 does not put clients in that list | Independent |

The order of this work against egress is in the [Roadmap](../ROADMAP.md).

### A shared cloud gate and re-used addresses

Sign-in for all access (option 2 of decision I7) would not make a cloud gate
safer. Sign-in proves that a person asked for something; it says nothing
about which machine a packet came from. A shared cloud gate that finds a shed
by its address must not hand one person's credentials to a machine that
later receives the same address.

What protects it is machine identity. Any cloud gate plan must meet these
requirements:

- The service updates the gate's map of address to shed incarnation before
  an address can be released or re-used.
- The gate refuses a source it does not know.
- Credential values are keyed to one incarnation of one shed, as the local
  gate does.
- A per-machine credential can be a second check: a link certificate from
  plan C, or a gate token issued at create.

## Decisions

Recorded on 2026-12-06.

| # | Question | Decision | Owner's note |
|---|---|---|---|
| I1 | Which servers take service clients from the account service? | Cloud servers only. A Firecracker or VZ server keeps clients in its config file, linked or not. | For the MVP, service clients take credentials from a cloud server only. This is likely the final state. The only reason to loosen it would be letting users test service clients locally before production, which can likely be done another way. |
| I2 | How does a client show its sign-in to shed-server? | It exchanges the service's token for a client certificate valid one hour, and sends a fresh token only with a create. | |
| I3 | What does the service hold for a cloud client? | All of it: lease maximum and default, machine limit, name prefix, images and sizes allowed, servers allowed. shed-server enforces none of it for cloud sheds. | |
| I4 | What credential does a client hold? | A key it enrols with a one-time code. No expiry unless the operator sets one. Switched off at the service. | |
| I5 | How does a client know it has the right server? | The service vouches: with each token it gives the server's address and certificate fingerprint, which the server reports when it signs in. | |
| I6 | Which calls need the caller's own token? | Create, extend and delivery of stored credentials. Start, stop and delete stay on the server's word with the actor recorded. | An admin must be able to delete a shed if required. |
| I7 | How far does sign-in for people go? | Sign-in proves the person asked, for create, extend and credential delivery. SSH keys stay the way into a server and its sheds. Sign-in for all access stays on the roadmap. | This for now; sign-in for all access is possible later. The owner asked whether doing it now would make a cloud gate safer against sheds re-using addresses, and wants a clean way to stop credentials being used across users. It would not; see [A shared cloud gate and re-used addresses](#a-shared-cloud-gate-and-re-used-addresses), which becomes a requirement on any cloud gate plan. |
| I8 | How does a device sign in? | Device approval at the account service: `shed login` shows a code and a link, the person signs in through the identity provider in a browser and approves the device's key. | A requirement: it must work headless. The owner is often connected by SSH to the machine that runs the CLI and signs in from another computer, and does not want to paste a localhost address from a browser into the terminal. The design meets this: the code and link open on any device, the CLI polls, and there is no local callback. |
| I9 | How long does a device stay signed in? | A period the organisation sets at the service, 30 days by default. Approving a device needs a fresh sign-in. | |
| I10 | What can a local admin do to a cloud shed? | List, start, stop and delete any shed, recorded as a local admin. Not create, as today, and no longer extend. | |
| I11 | Where is the actor recorded? | At shed-server and at the service now. In the guest when link certificates arrive. | |
| I12 | How do the contracts change? | A v2 beside v1 while the plan is built; v1 deleted when both sides are deployed. | A local-only deployment with no account service must keep working, as many users outside a company will use shed that way. |
| I13 | How is the work cut into plans? | Three plans: A (clients, their policy, the actor, Nocturn), B (people), C (link certificates). | Get all three done and working on Google Cloud with the account service first. AWS is later. |
| I14 | When are link certificates built? | At the end of this work, before AWS. The page had recommended after the AWS proof of concept. | |
| I15 | What is the order against the egress work? | Something else: AWS is deferred, the egress and identity roadmaps are merged into one, and Nocturn is updated along the way. The order is in the [Roadmap](../ROADMAP.md). | |
| I16 | When does the phone app change? | After plan B, in a separate plan. Until then the phone cannot create or extend a cloud shed; everything else works. | Get everything working outside the phone app first. It is acceptable for the phone app to be broken for a while, while the owner decides whether to keep maintaining it. |

## Kept possible, not in this work

- **The account service managing a service client's secrets.** The not-goals
  say only how Nocturn signs in changes. That is true to start, but the
  account service could in future manage the secrets of a service client such
  as Nocturn. It is not in the first work, and it needs its own discovery of
  how others do this and the trade-offs.
- **An admin web interface for the account service.** The door stays open.
  Over time the account service's web pages could gain an admin section for
  service clients, metrics, events and health, with an admin role distinct
  from a person's own use of sheds: the same person signs in on the CLI as
  themselves and has an admin role or mode in the dashboard. It is not in the
  first work.
- **Hardening the exchange of a person's SSH key for a client certificate.**
  Today a person's SSH key is exchanged over SSH for a client certificate.
  Hardening that exchange is not in plans A or B. On a linked server the same
  SSH key also opens every session, so hardening only the certificate
  exchange gains little. The hardening that counts is sign-in for all access
  (SSH certificates issued on sign-in, option 2 of decision I7), which stays
  on the roadmap. Plan B is built so that step is small later: a signed-in
  device already holds a key the service has approved. Plan A adds a route
  that exchanges a service token for a certificate. Reusing it for people is
  the first half of sign-in for all access. The owner decided on 2026-12-06
  to keep the SSH key exchange for now and to keep that reuse possible.

## Not confirmed

- **How much the service's token endpoint has to change.** It comes from a
  shared sign-in library and is built today for servers only, with people
  switched off. Adding clients looks like a second kind of row behind the
  same lookup. Device approval for people is new and has not been sized.
- **The phone app.** It lives in another repository that was not read. All
  that is known is that it enrols the way the desktop app does.
- **Delivery at start and refresh.** The provision contract names both
  reasons. How often a server sends them today was not checked, and that
  decides how long the grant in plan B has to last.
- **Nocturn against a server with the four network modes.** Nocturn requires
  a feature named for network profiles and reads a profile field back. Both
  are still present after egress step 2, as read in the code on 2026-12-06.
  No live run against such a server has been made.
- **Operators at the account service.** An operator is whoever can run its
  command line on the host, labelled by their user name. Registering clients
  raises the value of that access. A signed-in admin surface is outside this
  work and worth a decision of its own later.
- **Sizes.** "Small", "medium" and "large" here are judgements from reading
  the code. No plan has been drafted.
