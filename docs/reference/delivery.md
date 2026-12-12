# Credential delivery

When a shed is created, and when its user runs `shed provision`, shed-server asks that person's **credential source** for the files and environment variables the shed should hold: an SSH key, a GitHub token, API keys, an envsecrets login, named files. The source answers, the server checks the answer, and the shed's agent writes it into the shed. The shed keeps working from those files afterwards; nothing is asked per use.

A credential source is one of two things: a **machine source** (the shed desktop app on the machine the person bound with **Use this machine** or `shed source use`) or, on a server that takes its users from an [account service](../guides/user-directory.md), the **account service** itself, for the users it lists. [Who is asked](#who-is-asked) says which.

The documents and the transport are specified in [The provision contract](provision-contract.md). This page says what the server does with them. For what to deliver and what that costs, see [Credentials in a shed](../guides/credentials-in-a-shed.md).

## When delivery runs

| Moment | Delivery |
|---|---|
| `shed create` | Yes, once, as part of the create. |
| `shed provision <name>` | Yes, on a running shed, by its user. |
| `shed start` | No bundle. A start of a gated shed that holds [gate credentials](#gate-credentials) asks its machine source for their values only, after the start. |
| A snapshot restore | No request. The files are already in the snapshot. |
| `shed reset` | No request. Reset clears the delivered items and marks every step owed. |

A create's and a provision's delivery is never done in the background and never retried by the server. A failure is a recorded outcome and a warning; the shed starts regardless. The one request made outside those two, for gate credentials' values at a start or after a restart, is described under [Values after a start or a restart](#values-after-a-start-or-a-restart): it runs after the start's lifecycle lock, never holds the start, and writes no file.

## Who is asked

The server asks the source of the **shed's user**, and only that user can cause a delivery: they created the shed, or they run `shed provision` on it. An admin cannot provision another user's shed.

Which source is asked depends on the server's own configuration and on the shed user's name, and on nothing else (not on whether the account service is reachable, nor on who made the request):

| Server | The shed's user | Source |
|---|---|---|
| not a directory server | any name | the pinned machine |
| a directory server (`auth.directory`) | a name in the local-admin set | the pinned machine |
| a directory server, Firecracker or VZ backend | any other name (a person) | the account service, until the person binds a machine with `shed source use`; then that machine, instead of the service |
| a directory server, remote backend | any other name | the account service, and nothing else |

A person who has not bound a machine is never asked through one, and there is **no fallback** in either direction: when the account service has nothing for them or cannot be reached, the delivery is `not_applicable` or fails with a reason below, and no machine is tried; once they bind a machine the service is not asked, and a bound machine that is offline is `source_offline`. Connecting never binds a person's machine; only `shed source use` or the desktop app's **Answer from here** does, and `shed source unbind` returns them to the service while the server keeps listing their machines. On a server whose backend is `remote` a directory user (a person) cannot bind a machine; local users and local admins there keep their pinned machine, as in the table. The source is chosen when the request is made: a bind or an unbind during a delivery does not move that delivery to the other source. The same rule applies to a create, a `shed provision`, a delayed cloud create and a resumed one. See [Credentials from the account service](../guides/credentials-from-the-account-service.md) for what the service does with the request.

No request is made, and the state is `not_applicable` with no warning, when:

- the user is a directory user and the account service has no source for them on this server (it answers `NO_SOURCE`), does not offer delivery, or does not let this server ask. The server remembers a refusal of delivery or of the server for five minutes, and asks again after that, or after `shed users refresh` or a new enrolment;
- the user is a local user with no bound machine: none was bound with `shed source use`, and no machine has connected as their source yet (the first that does is bound; see [below](#what-limits-a-sources-answers)). Such a person sees the behaviour that existed before delivery;
- the shed was created by a service client, or the create used a script key (`shed provision` with a script key, or by a service client, is refused with `403`);
- the shed was restored from a snapshot.

A bound machine that is not connected ends the delivery at once as `source_offline`. The server waits only for a connected source, up to [`delivery.timeout`](#configuration), because a source may have to run a passphrase command.

### What limits a source's answers

A local user does not have to bind a machine on purpose: the **first machine that connects** for a user (the desktop app, signed in to that server) becomes the user's source. The desktop app opens a delivery stream to **every server in its shed config**, and answers each request without a prompt. So with a provider enabled, any server in that config can ask for that provider's items.

A provider's `only` rules (in the app's `delivery.toml`, see [Provisioning](../desktop/credentials.md#the-only-rules)) are what narrow this, and they do not all protect the same way:

| Rule | Judged by | Holds against a dishonest server |
|---|---|---|
| `only.servers` | the source: the server the request came in on, by its name in the source's own config | Yes |
| `only.backends` | matched against the backend the request says the shed is on | No: the server writes the request |
| `only.repos` | matched against the repository the request names | No: the server writes the request |

A provider enabled with no `only.servers` therefore delivers to any configured server that asks, for any shed name, backend and repository it puts in the request. **Give every enabled provider an `only.servers` list** naming the servers you trust with it. Whether a provider with no `only.servers` should deliver nowhere instead is an open decision.

## The four steps

Create and `shed provision` run the same four tracked steps, in this order:

| Step | What it does |
|---|---|
| `stage1` | Writes the answer's stage 1 items (the home directory, and the environment file) before the clone, so a private clone can use a key or token. |
| `clone` | Clones the repository, if the shed has one. |
| `stage2` | Writes the stage 2 items, which land in the project directory (a repository's `.env`, for example). |
| `install` | Runs the repository's install hook. |

The bundle is requested once, before stage 1, held in memory until stage 2 is written or skipped, and never stored by the server. For a gated shed, the server also hands the bundle's [gate credentials](#gate-credentials) to the gate before stage 1, so the clone can use them.

Each step is in one of four states, saved durably after each step:

| State | Meaning |
|---|---|
| `done` | The step completed. |
| `skipped` | The step had nothing to do, with a reason. |
| `failed` | The step was tried and failed, with a reason. |
| `owed` | The step was never reached, or something it depends on is not `done` or `skipped`. |

A step is attempted only when what it depends on is `done` or `skipped`.

| Step | Depends on |
|---|---|
| `stage1` | nothing |
| `clone` | nothing (a public repository needs no credential; a private one fails quickly and is recorded `failed`) |
| `stage2` | the bundle and the clone |
| `install` | stage 1, the clone and stage 2 |

So a create whose source is offline ends with stage 1 `failed`, the clone `done` for a public repository, and stage 2 and install `owed`. The shed starts either way. The startup hook on create runs only after an install step that is done (or that found no hook), as before, so with an offline source neither the install hook nor the startup hook runs on create; both wait for `shed provision`. The startup hook still runs on every start.

!!! note "The install hook now waits for the clone"
    Before delivery, the install hook ran whatever happened to the clone. It now runs only after stage 1, the clone and stage 2 are done or skipped. A bound source that is offline therefore holds back the install hook, even for a public repository, until `shed provision` runs with the source connected.

### Skipped steps

| Reason | Skips |
|---|---|
| `not_applicable` | stage 1, stage 2 |
| `no_items` | stage 1 or stage 2: the answer had no item for it |
| `no_repo` | clone |
| `local_dir` | clone and stage 2: the project directory is a host directory (`--local-dir`) that outlives the shed, so nothing is written into it |
| `no_project_dir` | stage 2 |
| `no_hook` | install |
| `no_provision` | install: created with `--no-provision` |
| `image_too_old` | stage 1, stage 2: the shed's image has an agent that cannot take items (the failure is recorded; see [Old images](#old-images)) |
| `from_snapshot` | every step |
| `adopted` | every step (a cloud shed adopted at server start-up whose history is unknown) |

`--no-provision` skips the install hook only, and records it as skipped (`no_provision`); `shed provision` retries only owed and failed steps, so it does not run that hook later. It does **not** skip delivery.

## The record

The server keeps a record per shed and returns it in the shed document as `delivery` ([HTTP API](api.md#delivery-in-the-shed-document)). It holds no value, no content and no problem text beyond what the source chose to send.

| Member | Meaning |
|---|---|
| `state` | `none`, `not_applicable`, `delivered`, `partial` or `not_delivered` |
| `steps` | the four steps, each with a state and, for `skipped` and `failed`, a reason |
| `last` | the last attempt: its time, `create` or `provision`, its outcome, the failure if any, and the source that was asked (`kind` `machine` with its id and name, or `service`) |
| `items` | each item the shed holds or was sent: name, provider, stage, kind, target (a path or a variable name), a fingerprint, when it expires, when it was written, and its result |
| `expired` | the names of items whose `expires_at` has passed (the shed document, not the contract's record) |
| `owed` | the steps that are owed, in the order they run (the shed document) |

The states are decided in this order: `none` (no record, or an adopted cloud shed), `not_applicable` (no request was made and nothing failed), `delivered` (every step done or skipped, no failure recorded and no problem reported), `partial` (something is in the shed as written), `not_delivered` (nothing is).

An admin viewing another user's shed sees the `state` alone, with `withheld: true`.

`shed provision <name> --status` prints the record. `shed list` shows the state in a `DELIVERY` column when any listed shed has one to show.

## Failure and the warning

An answer that is not accepted (the source offline, a timeout, a refused answer) writes nothing to the shed. A write failure can leave the items before the failed one written, and the record says which. `shed provision <name> --status` shows what the shed holds and what is owed.

A delivery that cannot finish prints a fixed warning that names the command that finishes it:

```text
Credentials were not delivered (<reason>). Run: shed provision <name>
```

For `image_too_old`, which no `shed provision` can finish, the warning names the recreate instead:

```text
Credentials were not delivered (image_too_old). Recreate the shed from a current image.
```

| Reason | Meaning |
|---|---|
| `source_offline` | a machine is bound but not connected; or the account service could not be reached or was busy (`429`, `5xx`) |
| `source_timeout` | no answer within `delivery.timeout`; or the account service did not answer in time |
| `source_disconnected` | the source's stream ended before it answered; or the account service's reply ended before it was complete |
| `source_refused` | the account service refused this server or its request (its sign-in was refused, or it answered with a status the contract treats as a refusal). Never given for a machine |
| `answer_refused` | the answer broke a contract rule (the rule is recorded), including a reply that echoes the token or assertion the server presented (`echoes_credential`) |
| `write_failed` | an item could not be written (the item's name and a closed result are recorded) |
| `image_too_old` | the shed's image has an agent that cannot take items |

The create streams the warning as progress. On the remote backend, whose create answers `201 starting`, the outcome is read from the shed document.

## Re-delivery, expiry and reset

- **`shed provision`** requests a bundle with the reason `provision`, then runs the four steps in order, each only if it is `owed` or `failed` (stages 1 and 2 are written again whenever a bundle arrives). On a shed whose create finished, it is a re-delivery and nothing else. If the install hook runs and succeeds for the first time here, the startup hook runs after it. `--no-provision` recorded the install as `skipped`, so a provision does not run it.
- **A file item replaces its target.** Delivery never deletes a file: an item delivered before and absent from the new answer stays on disk and in the record, marked `not_in_last_answer`.
- **Expired items.** An item may carry an expiry. `shed start` does not fetch a new one; it prints one warning per expired item (`Warning: delivered item <name> has expired. Run: shed provision <name>`). The files stay where they are.
- **The clone under `provision` never removes anything.** An existing work tree of the repository is `done`; any other existing directory fails the step with `project_dir_exists` and is left alone.
- **One at a time.** A second provision on the same shed is refused with `409`. A stop or delete waits for the step in hand. On the remote backend a provision is refused while a job for that shed is in flight.
- **`shed reset`** wipes the shed's disk. It clears the delivered items, marks every step owed, asks no source, and its output names `shed provision`.

## Where values go

The agent writes each item with its own file mode (`0600` or `0400`), under the shed user's home or the project directory, without following a symbolic link at any step of the path. Environment values go to one file, `~/.config/environment.d/50-shed-delivery.conf` (`0600`), replaced whole at each delivery. The agent reads that directory after `/etc/environment.d` when it builds a command's environment, so the values reach commands and sessions started afterwards. A process already running (a tmux server, a roost session, a craze hub) keeps the environment it started with. That includes a new tmux session or window opened inside a tmux server that was already running: it inherits the server's environment, not the new values. To pick up a re-delivered value there, end that tmux server (`tmux kill-server`) or run the command through `shed exec`.

The agent reads every `*.conf` file in `~/.config/environment.d`, not only the delivered one, so a person can add their own. It reads them **literally**, unlike systemd's `environment.d`: each line is `KEY=VALUE`, trimmed at its ends, with blank lines and `#` comments ignored, and the value is everything after the first `=`, byte for byte. There is no quoting and no `${VAR}` expansion: a value written `"abc"` or `${HOME}/bin` reaches commands with the quotes or the `${HOME}` in it. A variable the contract refuses (`PATH`, `HOME`, `LD_*`, `SHED_*` and the rest) is skipped. Files are read in lexical order and a later line for the same key wins.

The files are plain files. They are in snapshots and on a stopped cloud shed's disk.

### What "no values" covers

The server never records, logs or returns a delivered value: not in the record, the log, the audit log, the activity feed, an API response or an error. The record's `fingerprint` is a keyed hash that lets a person tell two deliveries apart, not a hash of the value anyone can check.

For a hosted source the same holds on the server's side of the call: the text of anything the account service sends back (an error's message, a token error's description, a redirect target, a body that does not parse) is classified and dropped, and a reply that contains the token or assertion the server presented is refused. The server's token request and the call carry no value, only the request document.

It does not cover:

- **What the account service holds.** It stores and sends the values; see [Security](security.md#a-hosted-credential-source).
- **A repository's own output.** The clone's and the install hook's output (a hook that prints `$TOKEN`) is the repository's, not delivery's.
- **What the source chooses to send.** A fingerprint and a problem message come from the source; the contract bounds them but a source decides their text.
- **The shed's disk and environment.** The value is in the shed, readable by the shed user and by anything running as it, including coding agents. The exception is a [gate credential](#gate-credentials) in a gated shed: the shed holds its placeholder, and the value stays at the gate.

## Gate credentials

A machine source may mark a credential **add at the gate**. Its value then never enters the shed: the shed holds a placeholder, and the [gate](network.md#terminated-hosts) writes the value into requests to the hosts the credential names ([the guide](../guides/credentials-at-the-gate.md) shows how to set it up). This needs [provision contract v3](provision-contract.md#version-3), which a machine source speaks beside v2 and the account service, as the hosted source, speaks ([the guide](../guides/credentials-from-the-account-service.md#credentials-at-the-gate)). A [credential plugin](credential-plugins.md#gate-credentials) cannot mark one.

**What the source sends.** An answer on a v3 request may carry a top-level `gate` member: a list of `{name, value, rules}`, where each rule is `{host, header, scheme, username?}` (`scheme` is `bearer`, `basic` or `raw`). The source still puts the real value in its items, wherever the tool expects it (`hosts.yml`, an environment variable, craze's `providers.toml`). It does not write the placeholder.

**What the server does.**

1. **Judges the answer** by the version of the request it sent, never by the version the answer claims. A `gate` member on a v2 request is refused as an unknown member. The `gate_` rules (the family in [the contract](provision-contract.md#version-3)) refuse a name outside `[a-z0-9][a-z0-9._-]{0,63}`, a value that is not 16 to 1,024 bytes of `[A-Za-z0-9._~+/=-]` or that holds `shedgate_`, equal or nested values, a rule host that is not an exact host name, a header that is not a token or is `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`, `Keep-Alive` or `Proxy-*`, and any more than 64 credentials or 16 rules to a credential.
2. **Substitutes**, in one left-to-right pass. It replaces each gate value, wherever it occurs in an item's decoded content or an environment value, with the credential's placeholder, before anything is written. Occurrences that overlap are refused, so the result never depends on the order of the credentials. The size rules are judged again on the result.
3. **Refuses what is left.** If a value still occurs anywhere in the answer outside the gate credential's own `value` (item content, environment values, problem messages, the fingerprint, the answer's `id`, any name or item path, and the `gate` member's own names and rule fields) in any form it knows (raw, base64 standard or URL-safe at the three alignments, percent-encoded, hex, or with JSON `\u` or `\/` escapes), the whole answer is refused: `answer_refused`, rule `gate_value_in_item`, naming the place and never the value. A value that a placeholder's fixed `shedgate_` would complete, or that a substitution would leave part of, is refused too. This is a guard that refuses known encodings and accidental copies, not a proof; see [Limits](../guides/credentials-at-the-gate.md#limits).
4. **Sends the values to the gate, not the shed.** In a gated shed, the server keeps each value in memory for that shed incarnation and pushes it to the gate beside the shed's rules, before stage 1. In a shed that is **not gated**, it drops the values at once and keeps only the placeholders. `shed create` and `shed provision` then print one line per credential, `Credential <name> is a placeholder only in this <mode> shed: its value is held only by a gated shed.` (a provision prints it when it was delivered or partial), and `shed network show` says `placeholder only`. A gate credential's value never enters an `open`, `isolated` or `none` shed.
5. **Keeps the shed's whole set.** An accepted `create` or `provision` answer's `gate` member replaces the credentials the shed had: one it leaves out is gone, and an answer with no `gate` member (or a v2 answer) leaves the shed none.

**The placeholder** is `shedgate_` and 32 random lower-case base32 characters, made once per shed incarnation and credential name and kept with the shed's metadata (it is not secret). A `shed provision` or a restart keeps it; a credential new to the shed gets a new one. A fork and a shed made from a snapshot are new incarnations with none: run `shed provision` there.

**The record keeps its shape.** A v3 answer refused by a `gate_` rule is recorded as `answer_refused` with that rule in `last.failure.rule`. No new member, result or reason is added, so a reader that knows only v2's record reads it unchanged; one that checks `rule` against v2's list may not recognise a `gate_` name, and only a v3 source can cause one. The per-credential state (`held`, `missing`, `placeholder_only`, `host_not_allowed`, `ca_not_installed`) is not in the record: read it with `shed network show`.

### Negotiating v3

A machine source opens its stream with `X-Shed-Delivery-Versions: 2,3`. A server of this release that sees exactly one such header, well formed and naming `3`, answers `200` with `X-Shed-Delivery-Version: 3` and sends v3 requests on that stream. Anything else (no header, a malformed or repeated one, a list without `3`) is v2, and the response carries no `X-Shed-Delivery-Version`. A source treats a stream as v3 only when the response says `3`. The hosted source stays on v2.

A source answering a **v2** request must never send a value marked for the gate: it leaves out each item that holds one and reports a `missing_input` problem for it. So a new desktop against an older server (or behind a stripped header) delivers no gate credentials and leaves those items out, and an older desktop against this server delivers as before.

### Values after a start or a restart

Values are in memory only, so a stop, a start or a restart can leave the gate without them. In that case the server sends a request with the reason `start` (at a start) or `refresh` (after a restart of the server or the gate) to the shed user's **machine source**, and only when its stream is v3. A source never gets one on v2. The hosted source gets them too, on version 3 requests, and on a timer ([below](#the-account-service-as-the-source)).

| Event | What the server does |
|---|---|
| `shed stop` | Drops the values, at the gate and in memory |
| `shed start` by the shed's person | Asks the source (`start`), after the start, for the shed's credentials |
| `shed start` by a script key or a service client | Asks for nothing: no person's source answers for them. The credentials show `missing (not asked for)`, also after a server restart, until `shed provision` or a person's start |
| Restart of `shed-server` | The gate keeps what it holds. The server asks (`refresh`) once, only if a credential's value is missing at the gate |
| Restart of the gate alone | The server pushes its state again from memory; the values resume. On VZ the shed's network helper replays what it holds |
| An answer that does not come at a start | The credential shows `missing (source offline)`. The server asks again after 30 seconds, 2 minutes and 10 minutes while the shed runs, then waits for the next start or provision |
| The user list from the account service is not trusted | The values are withheld from the gate, never cleared; the credential shows `missing (withheld...)`. They are pushed again when the list is trusted |
| `shed assign`, a change of the shed's origin, or the user's removal from a trusted list | The values are cleared. A failed clear closes the shed at its gate rather than leave the old user's values swapping |

- The answer is judged by the whole contract, but **no item is written**: the server drops every item body and problem at once, takes only `gate`, and keeps only the names the shed already has. A credential new to the shed waits for `shed provision`.
- Before the values are applied the server checks again, under the shed's lock, that the shed's user and origin are unchanged and that it is the same incarnation. An answer is applied only if its request is newer than the last one applied, and it **replaces the whole set**: a credential the person stopped marking loses its value.
- It never holds a start. It runs after the lifecycle lock, within the contract's deadline.
- Requests for values use **at most half** of a user's request slots, so they never keep an explicit `shed provision` out, and wait for a slot within their deadline.

### The account service as the source

For a person the account service answers (a server with `auth.directory` and a gate, Firecracker or VZ), the same requests go to the service as a [hosted request](provision-contract.md#version-3) of version 3, and the server also sends `refresh` for each running gated shed every `delivery.refresh_interval` (10 minutes by default, from 1 minute to 1 hour, `0` the default; the timer cannot be turned off). Each shed's next request is due between 0.75 and 1.25 times the interval, and the server sends at most 8 a second (480 a minute), under the service's own limit of 600 a minute for start and refresh. One server therefore keeps the interval for up to 4,800 running gated sheds of people at 10 minutes (480 x 10) and 480 at 1 minute; past that the interval stretches, and one log line an hour says how many wait. A person who bound a machine is not on the timer, and a local user never is.

| The service | The credential |
|---|---|
| answers with it | `held`; the answer replaces the whole set at the gate |
| answers without it | `missing (not in the source's last answer, or the answer said nothing for this person; restore it there, then shed provision)` (the API's reason `not_in_answer`) |
| binds it to other hosts or headers | `missing (the source binds it to other hosts or headers than the shed has; shed provision takes the new binding)` (the API's reason `binding_changed`) |
| cannot be reached at a refresh | the gate keeps what it holds (`held`) |
| cannot be reached at a start | `missing (source offline)`, retried |
| has nothing for the person (an empty gate set, the server not allowed to ask for them, the scope refused) | every value removed |
| answers without a `gate` member (a service older than version 3) | no answer: nothing changes, values kept |

`shed source use`, **Answer from here** and `shed source unbind` take the replaced source's values away: the server drops them before the command returns, and the gate stops using them as soon as it takes the shed's new state. `shed network show` reads `missing (source offline)` until the new source answers, and the server then asks the new source. See [Credentials from the account service](../guides/credentials-from-the-account-service.md#credentials-at-the-gate).

## Where a shed's user came from

A shed is owned by a name, and on a directory server the same name can move between the local-admin set and the account service. Each shed therefore records, at create, whether its user was `local` or `directory` (its `user_origin`), on Firecracker, VZ and remote alike. A delivery to a shed (a create's, or `shed provision`) is checked against the user's origin now, before any source is chosen:

| Status | Code | When |
|---|---|---|
| `409` | `SHED_ORIGIN_CHANGED` | the shed's recorded origin differs from the current origin of its user's name. Nothing is requested and the record is unchanged. Create a new shed. |
| `409` | `SHED_ORIGIN_UNKNOWN` | the shed has no known origin: the one-time stamp below could not be saved (no delivery until a start stamps it), or it is a cloud shed recovered from a VM with no origin label, recorded `unknown` (no delivery until it is recreated; see [Remote backend › Server restarts](remote-backend.md#server-restarts)). |

A shed made before this behaviour has no recorded origin. The **first start** of a server that knows it decides, once, each such shed's origin from that start's configuration and records the decision in `<state_dir>/delivery/origin-migration.json`. Every later start stamps an unstamped shed only from that file, never from the current configuration, so a name that moves afterwards does not change what was decided. Do not edit or delete the file.

## Old images

The agent's protocol number is 2. The server checks it before it asks a source or sends any value. An agent below 2 can never take a delivery, so both stages are **skipped** as `image_too_old`, with that failure recorded (state `not_delivered`, or `partial` if an earlier delivery's item is still recorded as written) and the warning above. Because they are skipped rather than failed, the clone, the install hook and the startup hook run on that image as they did before delivery, and nothing is left owed. Recreate the shed from a current image to receive delivery. The `delivery` token in `features` ([HTTP API](api.md)) says a server does delivery.

### Sheds created before delivery

A shed created before delivery has no record (state `none`). `shed provision` on it runs the four steps from what the server knows: on the remote backend the record's old flags say the clone and the install hook ran. On Firecracker and VZ the server kept no `--no-provision` flag, so `shed provision` on such a shed created with `--no-provision` **runs its install hook**, which never ran there (after that, the hook's state file stops it running again). Recreate the shed instead if that hook must not run.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `delivery.timeout` | `30s` | How long a delivery waits for the answer of a connected source (1 s to 10 m). A bound source that is not connected is not waited for. |
| `delivery.refresh_interval` | `10m` | How often the account service is asked again for a running gated shed's [gate credentials](#the-account-service-as-the-source) (1 m to 1 h; `0` is the default; no way off). Only a server with `auth.directory` and a gate asks, and only for a person the service answers. |
| `audit.enabled` | on in `mtls` mode | The [audit log](configuration.md#audit-log) records the delivery and lifecycle events behind the activity feed. `false` turns the default off. |

A create can wait up to `delivery.timeout` when the bound source is connected and slow.
