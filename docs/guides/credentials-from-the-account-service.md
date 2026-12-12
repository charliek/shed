# Credentials from the account service

On a server that takes its users from an [account service](user-directory.md), the service can also be where those users' credentials come from. When one of them creates a shed, or runs `shed provision`, the server asks the account service for the files and environment variables the shed should hold, unless the person has chosen one of their own machines to answer instead (see [Answering from a machine of yours](#answering-from-a-machine-of-yours)). By default the person needs no desktop app running and no machine bound. The service can also mark a credential for the [gate](#credentials-at-the-gate), so that a gated shed never holds its value.

This page is for the admin of such a server and for the people on it. The wire format is the hosted source in [The provision contract](../reference/provision-contract.md) (section 3b); what the server does with the answer is the same as for any source, in [Credential delivery](../reference/delivery.md). The hosted source speaks version 3.

## What the server does

| Server | The shed's user | Who answers |
|---|---|---|
| not a directory server | anyone | the user's pinned machine |
| a directory server | a local admin (named in the server's config) | the user's pinned machine |
| a directory server, Firecracker or VZ backend | any other user (a person) | the account service, until the person binds a machine; then that machine |
| a directory server, remote backend | any other user (a person) | the account service, and nothing else |

For a directory user, when the account service answers (the person has bound no machine, or the backend is `remote`):

1. The server signs in to the service for the scope `deliveries:request`, with the key it enrolled with (a separate token request from the one that pulls the user list).
2. It makes one call, `POST <issuer>/v1/deliveries`, with the request document: the shed's name, backend and repository, the person's name, and a deadline.
3. The service answers with the items for that person, or says it has none. The server checks the answer with the same rules as any source and writes the items into the shed.

There is no fallback between the two. If the service has no source for the person here, delivery is `not_applicable`. If it is unreachable, or refuses, the delivery fails with a reason ([below](#when-the-service-does-not-deliver)). A machine is never tried for a person who has not bound one, and the service is never tried for one who has: a bound machine that is offline is `source_offline`. On a server whose backend is `remote`, a person cannot bind a machine (a local admin there keeps their pinned machine).

## What an admin sets up

Nothing new in the server's configuration. A server with `auth.directory` set and enrolled as in the [User Directory](user-directory.md) guide asks the service for deliveries automatically. There is no setting to turn it on or off and no second enrolment.

Two things to know:

- **Whether the service delivers is the service's choice.** It decides which servers may ask and for which people. A server the service does not allow to ask is treated as `not_applicable`; the server remembers that for five minutes (`shed users refresh` and a new enrolment clear it) and `shed source status` says so.
- **Upgrading to v0.12 changed who is asked.** From the first start of a v0.12 server, a pinned machine no longer delivered to directory users, and their bindings on that server were removed (the server logged each). From v0.13, on a Firecracker or VZ server, a person's binding made by choice is kept across restarts while the name is still theirs, the server is enrolled with the same account service and the backend is not remote; the [upgrade page](../upgrades/v0.12-to-v0.13.md) lists when it goes. Put the values into the account service first, then upgrade the servers and the desktop apps together. A person can bind a machine again on a Firecracker or VZ server, by choice: connecting never binds one. See [Upgrade: v0.12 to v0.13](../upgrades/v0.12-to-v0.13.md).

## What a person does

At the account service, in whatever way it offers, a person stores what their sheds should hold (an SSH key, a GitHub token, API keys, an envsecrets login, named files) and may limit it, for example to certain servers. Shed takes no part in that and has no command for it.

Then, on the server, nothing different: `shed create` and `shed provision <name>` deliver as before. `shed provision <name> --status` shows who answered:

```text
Last:      2026-11-25T10:00:00Z (create) accepted from the account service
```

`shed source status` shows that the service is the source. On a Firecracker or VZ server it also says a machine of yours can answer instead:

```text
$ shed source status
Credential source for you on my-server: the account service (https://accounts.example.test). A machine of yours can answer here instead: shed source use <machine>.
No machine of yours has connected to this server yet: open the desktop app signed in to it.
```

On a server whose backend is `remote`, no machine of a person's can answer, and `shed source use` and `shed source unbind` refuse (`409 SOURCE_IS_SERVICE`):

```text
$ shed source status
Credential source for you on my-server: the account service (https://accounts.example.test); no machine answers here.
```

Use the account service for what to store. Everything stored there is usable by a shed, so store a key made for sheds and a fine-grained, expiring token, not a personal one. See [Security](../reference/security.md#a-hosted-credential-source).

## Answering from a machine of yours

On a server whose backend is Firecracker or VZ, a person can make one of their own machines answer in place of the account service. The machine replaces the service: the two are never merged, and while a machine is bound the service is not asked, even if the machine is offline.

1. Open the desktop app on that machine, signed in to the server. The server remembers the machine; it does **not** bind it. Connecting never binds a person's machine.
2. Choose it, either way:
    - in the desktop app's **Credentials** view, **Answer from here** on the server's row;
    - on the command line, `shed source use <machine>` (the machine is listed by `shed source ls`).
3. The machine's stream connects within about 30 seconds (at once from the app).

To go back, use **Stop answering from here** in the app or `shed source unbind`. The account service answers again from the next delivery, and the server keeps listing the person's machines, so choosing one again needs no new connection. A bind or an unbind made while a delivery is in flight does not move that delivery to the other source. On a server with a gate, a bind or an unbind also takes the replaced source's [gate credentials](#credentials-at-the-gate) away (the server drops them before the command returns, and the gate stops using them as soon as it takes the shed's new state), and the source now chosen is asked for them ([below](#a-bind-or-an-unbind)).

A local admin is unaffected: their first machine to connect is still bound. Where and how a machine is chosen is in [Credential source](../extensions/source-binding.md).

## Credentials at the gate

The hosted source speaks [provision contract v3](../reference/provision-contract.md#version-3) (its sections 1 and 3b are the authority for the wire). A person can mark a GitHub token, or an environment value, "at the gate" at the account service, and the service says so in its answer. What the server does with the mark depends on the shed:

| The shed | What the person's shed gets |
|---|---|
| `gated`, on a Firecracker or VZ server | A [placeholder](credentials-at-the-gate.md); the [gate](../reference/network.md#gated-sheds) holds the value and swaps it into requests to the hosts the service named. The value is never in the shed |
| `open`, `isolated` or `none` | The placeholder only: the value is not delivered. See [A shed that is not gated](credentials-at-the-gate.md#a-shed-that-is-not-gated) |
| any shed on a remote (cloud) server | The credential delivered as usual, the value in the shed: the remote backend has no `gated` mode |

How to set up each credential at the gate, the placeholder and the limits are in [Credentials at the gate](credentials-at-the-gate.md). This section is what is different when the account service is the source.

### Start and refresh

The server asks the account service for a gated shed's values at each start, and again every `delivery.refresh_interval` while the shed runs. A value changed at the service reaches the gate within about one interval (each shed's next ask is spread between 0.75 and 1.25 times the interval, so the server's asks do not arrive together).

| Key | Default | Meaning |
|---|---|---|
| `delivery.refresh_interval` | `10m` | How often a running gated shed's gate credentials are asked for again (1 m to 1 h). `0` or unset is the default; there is no way to turn the timer off |

The timer runs only on a server with `auth.directory` and a gate (Firecracker or VZ), and only for a shed whose person the account service answers. A person who has bound a machine is not on the timer (their machine answers, on the [desktop's terms](credentials-at-the-gate.md#restarts-stop-and-start)), and a local user never is. What a person sees in `shed network show`:

| Situation | The credential shows |
|---|---|
| The service answered with the credential | `held`, with the new value at the gate |
| The person deleted it at the service, or unmarked it | `missing (not in the source's last answer, or the answer said nothing for this person; restore it there, then shed provision)` (the API's reason `not_in_answer`) |
| The service now binds it to other hosts or headers than the shed has | `missing (the source binds it to other hosts or headers than the shed has; shed provision takes the new binding)` (the API's reason `binding_changed`). `shed provision` takes the new binding |
| The service is unreachable at a refresh | `held`: the gate keeps what it holds |
| The service is unreachable at a start | `missing (source offline)`; the server asks again after 30 seconds, 2 minutes and 10 minutes |

An answer that says nothing for the person (an empty set of gate credentials, the server not allowed to ask for the person, or the scope refused) removes every value of theirs from the gate. A service older than version 3 answers a start or a refresh without a `gate` member; the server treats that as no answer, and keeps the values it holds.

A start and a refresh write no file, and a credential the shed did not already have waits for `shed provision`.

### A bind or an unbind

`shed source use`, the desktop's **Answer from here**, a move to another machine and `shed source unbind` all change who answers for the person. On a server with a gate, the server drops them before the command returns, and the gate stops using them as soon as it takes the shed's new state. `shed network show` reads `missing (source offline)` until the new source answers. The server then asks the new source. A machine just bound is not connected yet, so the first ask fails and is retried after 30 seconds, 2 minutes and 10 minutes, and asked again when the machine's stream connects; after an unbind, the account service answers again.

### What a person does

- **Mark the value at the service.** Replace a token that was already in a shed, as the next point says.
- **A token delivered before it was marked stays where it was delivered.** The shed's `hosts.yml` or environment file still holds it, and marking the credential does not remove it. Make a new token, mark the new one, revoke the old one, and run `shed provision` in each shed (or create it again). Until then the old token is in the guest.
- **A copy of a marked value kept in another credential is left out.** If the same value is also stored in an entry that is not marked, the server leaves it out of the sheds on a server with a gate, because it cannot tell the copy from the marked one. Store a value once, marked.

### What it costs the server and the service

The server sends at most 8 asks a second (480 a minute) for the timer. The account service limits start and refresh requests to 600 a minute for each server, so one server's timer alone never reaches it. The figures are arithmetic from those limits, not a measurement.

| Interval | Running gated sheds of people at the full interval | Calculation |
|---|---|---|
| 10 minutes (default) | 4,800 | 480 a minute x 10 minutes |
| 1 minute (the least) | 480 | 480 a minute x 1 minute |

Past that, the interval stretches instead of requests being refused, and the server logs one line an hour that says how many sheds wait. The service's 600 a minute is shared with source changes; 6,000 sheds at 10 minutes would fill it, which one server's cap prevents.

## When the service does not deliver

A delivery that cannot finish prints the usual warning and records a reason; the shed starts regardless.

| What you see | Meaning | What to do |
|---|---|---|
| `delivery: not_applicable`, no warning | the service has no source for you on this server, does not offer delivery, or does not let this server ask | store values at the service, or ask its admin to allow the server; then `shed provision <name>` (a refusal of the server is remembered for five minutes) |
| `source_offline` | the service could not be reached, or was busy; or the machine you bound is not connected | `shed provision <name>` when it is back, or when the machine is connected (or `shed source unbind` to return to the service) |
| `source_timeout` | no answer within `delivery.timeout` | `shed provision <name>` |
| `source_disconnected` | the reply ended before it was complete | `shed provision <name>` |
| `source_refused` | the service refused this server's sign-in or its request | the server's enrolment may be disabled or stale; see [Enrolling again](user-directory.md#enrolling-again) |
| `answer_refused` | the reply broke a contract rule, or held the token the server presented | the service is misbehaving; tell its admin |

The server never shows the service's own error text; the reason is all it keeps. See [Credential delivery](../reference/delivery.md#failure-and-the-warning).

## A name that moves between the sets

A shed is owned by a name. If the name moves between the server's local admins and the account service, it is a different person. Each shed records at create which it was, and a delivery after the move is refused with `SHED_ORIGIN_CHANGED` and nothing is requested. Create a new shed. Sheds that predate this behaviour are stamped once, from the server's first start with it, in `<state_dir>/delivery/origin-migration.json`; do not edit that file. See [Credential delivery](../reference/delivery.md#where-a-sheds-user-came-from).

## Trying it

The repository's [reference server](user-directory.md#try-it-with-the-reference-server) speaks the hosted source for tests: a `deliveries.json` control gives each user canned items, no source, or a fault. It is not a service to run for real.
