# Network

Every shed has a **network mode**, chosen when it is created and fixed for its life. The mode says what the shed's processes can reach on the network. This page covers the modes, the rule sets a `gated` shed reads, how a gated shed reaches the internet through the gate, [the rules an account service publishes](#rules-published-by-the-account-service), which backend enforces which, where the setting appears, and how the Firecracker firewall that holds a restricted mode is kept in place.

Egress profiles, the egress proxy and the `egress` config block were removed in v0.14; see the [upgrade guide](../upgrades/v0.13-to-v0.14.md).

## Modes

| Mode | Meaning |
|---|---|
| `open` | No restrictions. The default. |
| `isolated` | Internet only. On Firecracker and VZ the shed cannot reach the host, the local network or other sheds. On a remote server the account service's network keeps machines from reaching one another and lets only the server reach them; outbound is not filtered, so a machine reaches any public address, including a port the server's host exposes to the internet (see [Remote backend](remote-backend.md#ingress-and-the-firewall-modes)). |
| `gated` | Only the hosts in its rule sets, reached through the server's gate. Firecracker and VZ. See [Gated sheds](#gated-sheds). |
| `none` | No outbound network. |

A shed record that carries no mode (created before network profiles existed) reads as `open`.

## Which backend enforces which

| Backend | `open` | `isolated` | `gated` | `none` |
|---|---|---|---|---|
| Firecracker | yes | yes | yes, while the gate can run | yes |
| VZ (Apple Silicon builds) | yes | yes | yes | yes |
| VZ (other builds) | yes | no | no | no |
| Remote | yes | yes (held by the network's topology) | no | no |

A server publishes the modes it enforces in `network_modes` of `GET /api/info`. A mode the backend cannot enforce is refused at create and at config load (`422 NETWORK_PROFILE_UNSUPPORTED` at create), never accepted and left unenforced. A VZ server lists all four on an Apple Silicon build and `open` alone on any other (a build without the per-shed network helper). A Firecracker server lists `gated` whether or not its gate can run right now: a gated create on a host where the gate cannot start (no `shed-gate` user, for one) is refused with `503 NETWORK_ENFORCEMENT_UNAVAILABLE` and the reason.

## Where the setting appears

| Place | Name | Values |
|---|---|---|
| Create request | `network` | the four modes; omitted means `network.default_profile` |
| Create request | `network_rules` | rule-set names; only with `gated`. Omitted means the server's `network.default_rules` (or a service client's `policy.rules`) |
| `shed create` | `--network`, `--rules` | the four modes; a comma list of rule-set names |
| Shed record | `network_profile` | the four modes |
| Shed record | `network_rules` | the rule-set names a gated shed was created with; omitted for any other mode |
| Shed record | `network_rules_organization` | the names among a shed's sets that the account service published ([below](#rules-published-by-the-account-service)); only on a server linked to one |
| Shed record | `network_outside_settings` | `true` when the shed is outside the organization's settings for people; only on a linked server |
| Shed record | `network_rules_missing` | the names among them the server no longer has ([a missing set](#a-rule-set-the-server-no-longer-has)) |
| Server config | [`network.default_profile`](configuration.md#network-modes) | the four modes (default `open`) |
| Server config | [`network.default_rules`, `network.rule_sets`, `network.gate`](configuration.md#network-modes) | the sets a gated create gets, the server's own sets, the gate's user, ports and audit switch |
| Service client policy | `auth.clients.<name>.policy.network` | the four modes (default `isolated`) |
| Service client policy | `auth.clients.<name>.policy.rules` | the rule sets every gated shed of the client gets |
| `GET /api/info` | `network_modes` | the modes this server enforces |
| `GET /api/info` | feature tokens `network_modes`, `network_rules` | the server knows four modes; it reads `network_rules` and answers the [network routes](api.md#network-routes) |

The wire names keep the word `profile` (`network_profile`, `network.default_profile`); the value is called a network mode.

The CLI refuses `--network gated` and `--network none` against a server that does not advertise `network_modes`, and `--rules` and the `shed network` commands against one that does not advertise `network_rules`, before it sends anything.

## Refusals

A create is checked in this order, and the first refusal is the answer: the mode's name, then the rule sets, then the backend, then a service client's policy. On a server linked to an account service that has published rules, a person's create takes the [order below](#the-create-order) instead.

| Code | Status | Meaning |
|---|---|---|
| `INVALID_NETWORK_PROFILE` | 400 | `network` is not one of the four modes |
| `INVALID_NETWORK_RULES` | 400 | `network_rules` came with a mode other than `gated`, names a set the server does not have, is malformed, or the sets together hold more than 1,024 entries |
| `NETWORK_RULES_REQUIRED` | 400 | A `gated` create named no sets and the server has no `network.default_rules` (a service client's `policy.rules` counts) |
| `NETWORK_MODE_NOT_ALLOWED` | 403 | A person's create gets a mode the organization's settings do not allow (linked servers; [below](#what-a-person-is-held-to)) |
| `NETWORK_RULES_NOT_ALLOWED` | 403 | A person's create names a rule set that is not published while the organization's settings allow only published ones |
| `NETWORK_OUTSIDE_SETTINGS` | 409 | A person's shed is started or assigned while its mode or rule sets are outside the organization's settings: recreate it. Never an answer to a create |
| `NETWORK_SETTINGS_UNKNOWN` | 503 | The server has received published rules and does not know the settings in force now; a person's create, start or assign waits for a good pull |
| `NETWORK_PROFILE_UNSUPPORTED` | 422 | The backend does not enforce the mode (anything but `open` on a VZ build without the network helper; `gated` and `none` on a remote server) |
| `POLICY_VIOLATION` | 403 | A service client asked for a mode or rule sets other than its policy's |
| `NETWORK_ENFORCEMENT_UNAVAILABLE` | 503 | The server cannot install or keep the firewall rules a restricted mode needs, cannot run the gate for a `gated` shed, or (on VZ) cannot verify a restricted shed's [network helper](vz-operations.md#the-network-helper), so it refuses to create or start the shed rather than run it unguarded |
| `NETWORK_LOG_BUSY` | 429 | A read or follow of a shed's [network log](#the-audit-log-and-shed-network-log) is over the server's or the caller's bound; carries `Retry-After` |

A create body that carries an `egress` field is refused with `400`, naming the field: an older client asking for egress profiles would otherwise get an unfiltered shed without knowing.

## Fixed at create

No route changes a shed's mode or the rule-set names it was created with. `shed create --from-snapshot` takes the mode afresh, from `--network` or the server default. A service client's sheds always take its `policy.network` (and, when gated, its `policy.rules`), and a create that asks for another is refused. What a set contains is read from the server's config, not stored with the shed: see [Rule sets](#rule-sets).

## Rule sets

A rule set is a named list of hosts a `gated` shed may reach. A shed stores the **names** of its sets, never their entries. The server turns the names into the gate's policy from its current config when the shed starts, and, for running sheds, when the server starts. The config is read when `shed-server` starts and not again: an edited set reaches running sheds at the next server restart, which is cheap, because [the gate keeps running](fc-operations.md#the-gate).

### Format

Sets live under `network.rule_sets` in `server.yaml` (see [Configuration](configuration.md#network-modes)):

```yaml
network:
  default_rules: [github, packages]
  rule_sets:
    staging:
      allow:
        - host: api.staging.example.test
        - host: "*.cdn.example.test"
        - host: db.staging.example.test
          ports: [5432]
```

| Field | Rule |
|---|---|
| Set name | `[a-z0-9][a-z0-9-]{0,39}`: lower-case letters, digits and `-`, not starting with `-`, at most 40 characters |
| `allow` | A list of entries. An empty list (`allow: []`) is valid: a shed that names only that set is gated and reaches nothing |
| `host` | A lower-case DNS name, or `*.name`. No address literal, no bare `*`, no `*` anywhere but as the whole first label, no trailing dot. An internationalised name is written in its ASCII (`xn--`) form |
| `ports` | Optional, each 1 to 65535. Absent means 80 and 443. A port other than 80 and 443 needs an exact host: a wildcard entry may name only 80 and 443. A present `ports` must be a non-empty list |
| `paths`, `methods` | Optional lists that limit the entry to some requests; the gate terminates TLS to check them. See [Paths and methods](#paths-and-methods) |
| Any other key | Refused at load, naming the set and the entry |
| Limits | 64 sets, 256 entries per set, 1,024 entries in one shed's resolved policy (more than that and the shed gets no policy: it is closed) |

### Paths and methods

An entry may carry `paths`, `methods` or both, so that a host is reachable only for some requests:

```yaml
network:
  rule_sets:
    widgets:
      allow:
        - host: api.example.test
          paths: ["/v1/widgets/*", "/v1/status"]
          methods: [GET, POST]
```

| Field | Rule |
|---|---|
| `paths` | Each is an exact absolute path (`/v1/status`) or a prefix ending in `/*` (`/v1/widgets/*`, which matches `/v1/widgets/` and everything below it, never `/v1/widgets`). No other `*`, no query or fragment, no percent-encoding, no `;`, no dot segment, no empty segment; at most 256 characters and 64 paths. Matched against the path the gate forwards, never the query |
| `methods` | Upper-case HTTP method tokens, compared exactly (`GET`, `POST`). At most 16. `CONNECT` and `TRACE` are refused in a rule |
| The host | An entry with `paths` or `methods` names an **exact host** (no wildcard) and admits **port 443 only**: omit `ports`, or give `[443]`. Port 80 for that host is refused, so a plaintext request cannot go around the rule |
| What is allowed | With `paths` only: any method on those paths. With `methods` only: those methods on any path. With both: both must match |

**The entries of a shed's rule sets are a union.** A request is allowed when any entry for the host and port allows it, and an entry with neither `paths` nor `methods` allows every method and path. A narrow entry limits a host only when no other entry the shed uses allows that host plainly. The built-in `github` set names `api.github.com` plainly, so narrow it with a set of your own that replaces it ([operator sets](#operator-sets-and-default-rules)).

A host that carries such an entry is **terminated** ([below](#terminated-hosts)), so a shed with one needs the CA in its guest.

**Wildcards.** `*.example.test` matches one or more labels to the left of `example.test` (`a.example.test` and `a.b.example.test`) and never `example.test` itself; list both when you need both.

**Ports.** An entry allows a host on its ports, and only those. `host: github.com` allows ports 80 and 443; `host: github.com` with `ports: [22]` allows port 22 and not the web ports; list `[22, 443]` for both. What a port rule admits depends on the port: see [other ports](#other-ports).

### Built-in sets

Shed ships four starter sets, embedded in the binary: `github`, `packages`, `containers` and `models`. `shed network rules` lists them with their entries, and marks each as built in.

No entry is a wildcard: every host was seen exactly, or is named for a reason given below. An entry listed with 80 and 443 has no `ports` (the default).

**`github`**: git hosting (clone, fetch and push over HTTPS and SSH, release downloads, the API).

| Host | Ports |
|---|---|
| `github.com` | 80, 443 |
| `github.com` | 22 |
| `api.github.com` | 80, 443 |
| `raw.githubusercontent.com` | 80, 443 |
| `release-assets.githubusercontent.com` | 80, 443 |
| `gist.github.com` | 80, 443 |
| `codeload.github.com` | 80, 443 |
| `uploads.github.com` | 80, 443 |

**What `github` admits.** Like any git host, `github` admits arbitrary publishers' content, not only yours: any public repository can be cloned and any release downloaded. Two of its hosts are shared-content hosts with that reach on their own: `raw.githubusercontent.com` serves any file of any public repository, and `release-assets.githubusercontent.com` serves every publisher's release uploads. They are in the set because the recorded runs needed them: a coding agent fetches files from `raw.githubusercontent.com` at start-up, and toolchain installs (mise and the tools it installs) download release assets from `release-assets.githubusercontent.com`. The last three are the hosts the [GitHub credential at the gate](../guides/credentials-at-the-gate.md#the-github-token) binds. `codeload.github.com` serves any public repository's archive, the same reach as `github.com`; `gist.github.com` and `uploads.github.com` can carry writes, as a push to `github.com` already can. A set meant to admit only trusted publishers should not include `github`; write your own set naming the hosts you need.

**`packages`**: the Ubuntu archive (`ports.ubuntu.com` is the arm64 mirror), the image's Docker and GitHub CLI apt sources, the npm, Python, Go and Rust package registries, and the hosts that install a missing language toolchain.

| Host | Ports |
|---|---|
| `archive.ubuntu.com` | 80, 443 |
| `security.ubuntu.com` | 80, 443 |
| `ports.ubuntu.com` | 80, 443 |
| `download.docker.com` | 80, 443 |
| `cli.github.com` | 80, 443 |
| `registry.npmjs.org` | 80, 443 |
| `pypi.org` | 80, 443 |
| `files.pythonhosted.org` | 80, 443 |
| `proxy.golang.org` | 80, 443 |
| `sum.golang.org` | 80, 443 |
| `index.crates.io` | 80, 443 |
| `static.crates.io` | 80, 443 |
| `nodejs.org` | 80, 443 |
| `dl.google.com` | 80, 443 |
| `static.rust-lang.org` | 80, 443 |
| `sh.rustup.rs` | 80, 443 |
| `mise-versions.jdx.dev` | 80, 443 |

**`containers`**: Docker Hub (its registry, token service and both blob CDNs) and the GitHub container registry with its blob host.

| Host | Ports |
|---|---|
| `registry-1.docker.io` | 80, 443 |
| `auth.docker.io` | 80, 443 |
| `production.cloudfront.docker.com` | 80, 443 |
| `production.cloudflare.docker.com` | 80, 443 |
| `ghcr.io` | 80, 443 |
| `pkg-containers.githubusercontent.com` | 80, 443 |

**`models`**: the coding agents' model and sign-in endpoints, as far as each agent's sign-in.

| Host | Ports |
|---|---|
| `api.anthropic.com` | 80, 443 |
| `platform.claude.com` | 80, 443 |
| `api.openai.com` | 80, 443 |
| `auth.openai.com` | 80, 443 |
| `api2.cursor.sh` | 80, 443 |
| `models.opencode.ai` | 80, 443 |

**Known omissions.** These are left out on purpose or were not seen; add any you need in a set of your own:

| Host | Why it is not in a built-in set |
|---|---|
| `ab.chatgpt.com` | An experiments and feature-flag endpoint one agent calls at start-up and sign-in: it looks like telemetry, and sign-in was reached without it |
| `tuf-repo-cdn.sigstore.dev` | Checks a downloaded tool's signed attestation; seen once, not needed for the install to finish |
| `objects.githubusercontent.com` | An older release-asset host; not seen |
| An image's own apt sources | A third-party apt repository an image adds is the image's, not shed's: name it in your own set |
| What an agent calls once signed in | No agent was signed in during the run, so session APIs and any later hosts are not recorded |


The contents come from recorded runs: a shed with audit on and an empty rule set ran a clone, package installs, builds, a container pull and each coding agent in the image as far as its sign-in, and the hosts the gate would have refused were reviewed by hand. They are a starting point, not a promise that a tool you use works under them. Anything that looks like telemetry is left out. Read the entries with `shed network rules` before relying on a set, and write your own set for anything else.

### Operator sets and default rules

A set in `network.rule_sets` with a built-in set's name **replaces that built-in whole** (it does not extend it), and the server logs that at start (`Rule set "github": network.rule_sets.github replaces the built-in set of that name`). `shed network rules` marks such a set as the server's own, replacing the built-in.

`network.default_rules` names the sets a `gated` create gets when it names none. With no sets named and no default, a `gated` create is refused with `400 NETWORK_RULES_REQUIRED` (a gated shed that reaches nothing is what `none` is for; an empty set still asks for it on purpose). A service client's gated sheds get its `policy.rules`, or the server's `default_rules` when it names none, and a create that names other sets is refused with `403 POLICY_VIOLATION`.

### Audit mode

`network.gate.audit: true` is one server-wide switch. With it on, a gated shed may reach any **public** host, and every request its rules would have refused is recorded with the verdict `would_deny`. Private, host and metadata addresses stay closed: the gate's address guard still applies. Use it to find what a shed needs, then turn it off. `shed network show` and the desktop's Network section both say when audit is on. On a server that has received [published rules](#rules-published-by-the-account-service) audit is off for a person's gated sheds whatever this says; it keeps working for a local admin's and a service client's.

### A rule set the server no longer has

A stored shed that names a set the server no longer has (removed from `rule_sets`, or a malformed name) gets **nothing** from that name, never the old content and never a refusal to start. Missing rules make a shed stricter, not looser. The server logs a warning (`gated shed <name> names rule set(s) … that this server does not have; they give it nothing`), and `shed list -vv`, `shed network show` and the desktop all show the missing names. An operator set that replaced a built-in and is later deleted counts as missing too: the shed does not fall back to the built-in's hosts.

## Rules published by the account service

A server that takes its users from an [account service](configuration.md#users-from-an-account-service) can be given an organization's **network rules**. The organization publishes them once, at the service, in the directory answer's `rules` member ([directory contract](directory-contract.md#rules-version-1)), and every linked server enforces them for the people the service lists. The set-up is in the guide [Rules from the account service](../guides/rules-from-the-account-service.md). This section is what a server does with them.

What is published:

- **Rule sets**: named lists of hosts, in the format of [`network.rule_sets`](#format). They are the organization's, and a person may name them in `shed create --rules`.
- **Settings for people**: the modes a person may choose (`modes`), the mode of one who names none (`default_mode`), the sets of a gated shed that names none (`default_rule_sets`), and whether a person may name only published sets (`published_rule_sets_only`). An organization may give one server settings of its own, which replace the default ones whole for that server.

Nothing here changes a standalone server: with no `auth.directory`, the answers of `GET /api/network/rules` and `GET /api/sheds/{name}/network` and what `shed network` prints are byte for byte what they were. A server linked to an account service adds its members even before anything is published (`origin` on each set, `people: null`, `revision: 0`), and enforces nothing new until rules arrive.

### Where a set's name comes from

A rule set's name is looked up in this order, and the first that has it wins: the organization's published sets, the server's own (`network.rule_sets`), the built-in ones. A published set therefore replaces an operator or built-in set of the same name, for a local admin too. `shed network rules` shows each set's origin:

| Origin | Meaning |
|---|---|
| `organization` | Published by the account service |
| `operator` | The server's own, under `network.rule_sets` |
| `built_in` | From the binary |

A shed stores the names it was created with in three lists, by the origin that won each name when it was created: `network_rules` (operator and built-in), the server's, and `network_rules_organization`. A stored organization name resolves only to a published set, never to an operator or built-in one: when the organization stops publishing it, the name gives the shed nothing ([the same as a missing set](#a-rule-set-the-server-no-longer-has)), and the shed is not outside the settings for that.

### Who is held to the settings

A shed is **bound** when it belongs to a person of the account service: its owner is not a service client and its user's origin is `directory` (a shed of an unknown origin that has a user counts as bound, so a shed made before origins were recorded is held until it is recreated or assigned). A local admin's sheds, a service client's sheds and a standalone server's sheds are never bound. Each shed records the origin of its user when it is created (`local` or `directory`).

The settings bind only once the server has **received published rules**: it holds a kept copy whose rules are version 1, or a refusal marker (below). Before that, creates, starts and assigns are as they always were.

### What a person is held to

For a bound shed, the first row that matches decides. (A server's list of people is **trusted** until its trust time ends; see [Security › Users from an account service](security.md#users-from-an-account-service).)

| Server has received published rules | List trusted | Owner in the list | Refusal marker present | Create | Start | Assign |
|---|---|---|---|---|---|---|
| no | any | any | n/a | as before | as before | as before |
| yes | any | any | yes | `503 NETWORK_SETTINGS_UNKNOWN` | `503` | `503` |
| yes | no | n/a | no | `503 NETWORK_SETTINGS_UNKNOWN` | `503` | `503` |
| yes | yes | no | no | `403 FORBIDDEN` | `403` | `403` |
| yes | yes | yes | no, `people` empty | as before, the published sets in the catalog | start | assign |
| yes | yes | yes | no, settings known | [the create order](#the-create-order) | `409 NETWORK_OUTSIDE_SETTINGS` when outside, else start | `409` when outside, else assign |

A shed is **outside the settings** when its mode is not in `people.modes`, or `published_rule_sets_only` holds and the shed stores an operator or built-in set name. A removed organization set makes a set missing, not a shed outside.

A person's certificate stops authenticating when the list's trust time ends, so the public answer then is `401`, not one of the `503` rows. The `503` rows are reached while a refusal marker exists with a trusted list, at an SSH connection that would wake a stopped shed, and by a queued or resumed cloud launch.

A **running** gated shed is not assigned to a person on a server that has received published rules: `409 SHED_NOT_STOPPED` (`shed <name> is running with network gated: stop it first, then assign it`). A stopped shed, or a running one in another mode, goes through the rows above. Assign on a remote server stays `501`.

### The create order

For a bound caller with the settings known, a create is checked in this order:

1. The mode's name, when given (`400 INVALID_NETWORK_PROFILE`).
2. The mode: the one asked for, else `people.default_mode`, else the server's `network.default_profile`.
3. A mode not in `people.modes` is `403 NETWORK_MODE_NOT_ALLOWED`.
4. The sets: those named, each by the origin that wins its name. A `gated` shed that names none gets the organization's `people.default_rule_sets` when it has them, otherwise the server's `network.default_rules`, unless `published_rule_sets_only` is on, in which case none (and step 5 answers `NETWORK_RULES_REQUIRED`). A shed in any other mode gets no default sets.
5. The final selection is checked as a named one always is: sets only with `gated` (`400 INVALID_NETWORK_RULES`), each name known (`400`), at most 64 names and 1,024 resolved entries (`400`); under `published_rule_sets_only` a name that is not the organization's is `403 NETWORK_RULES_NOT_ALLOWED`; `gated` with none is `400 NETWORK_RULES_REQUIRED`.
6. The backend enforces the mode (`422 NETWORK_PROFILE_UNSUPPORTED`). A default the backend refuses is refused, never weakened.

### Start, assign and launch

The same check runs again as late as it can: on Firecracker and VZ under the shed's lock, after the gate or the helper is set up and just before the VM process starts; on the remote backend before each request to the account service that creates or starts a machine, retries included. A settings change after that point treats the shed as running: it is not stopped, and its record shows `network_outside_settings`. A refused launch is cleaned up (a gate entry or helper is removed). `shed reset` is not a start and is not checked; the start after it is. A cloud start refused this way leaves the shed `stopped` with `status_reason` `network_settings` (outside the settings) or `network_settings_unknown`; a create kept for a later pass stays `starting` with the latter.

### A change reaches running sheds

When the published rules change (or the server first receives them, or loses the right to use them), the server pushes the new state to every **running gated** shed; open, isolated and `none` sheds are not touched. Nothing is restarted.

- **Firecracker.** The gate is given the new state and acknowledges it. If the state is too large for the gate, the sheds that name organization sets are left out (closed, with the gate state `down` and the reason "the organization's rule sets do not fit in the gate's state") and the rest are pushed. If the gate does not acknowledge, every gated shed is closed until it does.
- **VZ.** Each gated shed's helper is given the new state. A push that fails puts the shed in none's state at once (`rules_not_applied` on its [fence](#the-fence-for-a-gated-shed)); if that is not acknowledged the helper is asked to stop, and if it does not answer it is ended by its launch record: the helper is paused, its stack processes are found in the process table, and each is verified (process ID, start time and arguments) before it is killed and verified gone. A server that is stopping never ends a helper: the next server adopts it and pushes. The shed is retried every few seconds with no second publication. A start that races a revision pushes again when the revision changed under it.
- **Remote.** Published sets are held and shown, never used (a remote shed cannot be `gated`); the settings for modes apply at admission and launch.

Each re-push carries a **generation** number. The server reports the revision as **in force** to the account service only once every backend has acknowledged the newest generation, or has verified that each shed it could not update has no network. A shed started before a revision arrived counts as running: it is held to the new rules by the re-push, not stopped.

A host that a new set needs terminated (a `paths` or `methods` entry, or a credential) on a running shed that has no CA is refused (`no_ca`) until the shed's next start, which makes and installs one. `shed network show` says so (`CA: missing`) and so does the desktop.

### Failure behaviour

| Event | Result |
|---|---|
| A pull's `rules` member is refused and the server holds version-1 rules | The pull fails and the kept copy stays. The server goes on enforcing the kept rules as if the pull were late; the account service shows it at the older revision |
| A first document is refused (no version-1 rules kept) | The pull fails and `rules-refused.json` is written beside the kept copy. People's creates, starts and assigns are `503` until a good pull, across a restart |
| The marker cannot be written, read or removed | The server behaves as if it exists, logs it and tries again at each pull |
| The kept copy cannot be written after a good pull | The list is installed as today and the copy removed; a restart remembers no revision until the next good pull |
| The trust time ends | The layer empties with the users, people cannot sign in, gated sheds are re-pushed, and the copy leaves the marker `trust_ended` with its revision, so a queued launch gets `503` |
| The account service is rolled back or restored below what the server accepted | The server keeps its rules for its trust time; the service answers its pulls `503 RULES_SERVER_AHEAD` and its operator republishes |
| The server stated a lower version (a downgrade) | The service withholds the people: [Upgrading](../upgrades/v0.15-to-v0.16.md) |
| The shed-server is down | The gate (Firecracker) and the helpers (VZ) outlive it and keep enforcing the last state they were given. Nothing bounds how long |

### The kept copy never goes down

The server never accepts rules below what it has accepted: while its kept copy holds version-1 rules, a pull whose `rules` is version 0, absent or at a lower revision is a failed pull (`rules_refused:revision`) and the copy stays. A rolled-back or restored account service therefore cannot switch restrictions off. An equal revision with other content is accepted (the content, not the revision, is what changed). The refusal marker, `<state_dir>/directory/rules-refused.json`, records what the copy cannot: a refused first document, and a copy removed at the trust end. A new enrolment removes it. [`shed users status`](cli.md#shed-users-status) shows the state.

## Gated sheds

This section describes Firecracker, where the gate is a program on the host. On VZ the same decisions are made inside the shed's [network helper](#restricted-modes-on-vz); the rule sets, audit mode and refusals below are the same.

A `gated` shed has an address and a link, and everything it sends to the network is carried by **the gate**, `shed-gate`, a small program the server runs on the host (see [Firecracker operations](fc-operations.md#the-gate)). The server's firewall redirects the guest's packets to the gate, so every process, container and boot-time service in the guest is covered, whatever it does with its own settings. Nothing is configured inside the guest, with one exception: a shed whose rules [terminate](#terminated-hosts) a host gets the shed's CA and six variables (see [The CA](#the-ca)). A gated shed that terminates nothing is as it was: no proxy variable, no certificate, no change to the image.

### How a gated shed reaches the internet

| The guest sends | The gate does |
|---|---|
| A DNS query (UDP or TCP port 53, to **any** address, including the guest's configured `8.8.8.8`) | Answers it itself, from the host's resolvers, for names its rules cover. Other names are refused (`REFUSED`). `AAAA`, `HTTPS` and `SVCB` queries for a covered name answer with no records: no IPv6, no encrypted-hello hints. The shed's own name (its guest's hostname, which `sudo` and boot services look up) is answered with the shed's own address, and with no records for other types, without a log line; another shed's name is any other name |
| TCP to port 443 | Reads the server name from the TLS ClientHello, checks it against the rules, resolves it itself and connects. For most hosts the bytes are passed through untouched. For a host the shed [terminates](#terminated-hosts) (one with a bound credential, or a `paths` or `methods` entry), the gate ends the TLS connection and checks each request |
| TCP to port 80 | Reads each request's `Host`, checks every request on the connection against the rules, and passes it on. A refused request is answered `403`, naming the host |
| TCP to any other port | Allows it only when the rule names that exact host and port, and the address is one the gate itself resolved for that host a short time ago. Otherwise it resets the connection |

Names are resolved **outside** the guest, so the address a guest sends to is never the address the gate connects to: an allowed name sent to a different address still reaches the real host, and a raw address (`curl https://203.0.113.9`) has no name and is refused. A name that resolves to a private, link-local, host or metadata address is refused too.

### Server mounts

A gated shed gets **no server mounts** unless they are named. A server mount such as `~/.config/gh` would put the server's own credentials in the guest, and the gate passes them, because they are not placeholders. So an admin's `shed create --network gated` with no `--mounts` stores none (also when the server's default mode is gated and `--network` is not given), and `--mounts all` there means none too. An explicit list (`--mounts claude,gh`) is honoured. The CLI refuses `--network gated --mounts all`: name the mounts instead. A person's sheds never get server mounts, and a [service client](security.md#service-clients)'s sheds keep its policy's `server_mounts`. A mount over a place that delivery writes (for example `~/.config/gh`) makes the writer refuse that item (`other_filesystem`), so a delivered credential is not written through a mount into the host's directory.

### Other ports

On ports 80 and 443 the gate decides by **name**. On any other port a rule admits an **address and a port**: the gate cannot see a name inside an unknown protocol, so it allows the connection when the address is one it resolved for the allowed host. Another site served from that address on that port is reachable. Keep such rules to exact hosts that you trust on that port.

### Terminated hosts

The gate terminates TLS for a host only when it has to: the shed has a [gate credential](../guides/credentials-at-the-gate.md) with a rule for the host, or an entry for the host carries `paths` or `methods`. Every other allowed host on 443 stays a pass-through, byte for byte as before, and an `open` shed pays nothing: no CA is made and nothing is installed.

For a terminated host the gate ends the guest's TLS connection with a certificate it signs, then makes its own TLS connection to the real host, which it verifies against the gate host's system roots. It serves HTTP/1.1 and HTTP/2 (a client that offers no ALPN gets HTTP/1.1), carries event streams without buffering, and checks **each request** before it forwards it. A WebSocket upgrade is carried over HTTP/1.1 only. The gate's own connection to the real host uses HTTP/2 when the host offers it, and HTTP/1.1 otherwise or for a WebSocket.

| Check | Refused with a `403` (the upstream sees nothing) | Audit reason |
|---|---|---|
| The host | A `Host` or absolute-form URL that is not the TLS server name, with the port absent or 443; userinfo | `bad_request` |
| The method | `CONNECT`, `TRACE` and `TRACK`, always; any method no entry allows | `method_refused` |
| The path | A path no entry allows; a path with a percent-encoded `.`, `/` or `\`, a `;`, a dot segment or an empty segment, or a `%` that does not decode twice. These refusals apply to every terminated host, whatever its rules, a credential-only host included | `path_refused` |
| An upgrade | Anything but a WebSocket upgrade over HTTP/1.1 | `bad_request` |
| A bound header | A request that carries the credential's header twice | `bad_request` |
| The rules at this request | A host the shed's current rules no longer admit or terminate | `not_in_rules`, or `revoked` when the shed changed under the request |

A refusal is a `403` whose body is the fixed line `shed gate: refused`, naming nothing. A failure upstream is a `502` with the fixed line `shed gate: the upstream could not be reached`; a shed at its connection cap gets a `503`. Redirects are not followed, and the outbound host, `Host` header and dial address all come from the TLS server name, never from the request's URL.

On a request that passed, the gate swaps a credential's placeholder for its value ([What the swap does](../guides/credentials-at-the-gate.md#what-the-swap-does)). The swap needs the same checks to have passed: the host allowed, and any `paths` and `methods`. It never happens on port 80, and never for an audit-mode `would_deny`. A change to the shed's rules cuts a connection whose host is no longer allowed or is newly terminated, and a request on a kept connection is checked against the new rules. A request that was swapped is cut, even while the gate is still connecting to its upstream, once its credential's binding is removed or the gate holds no value for it any more, so the value is not sent after the change; a WebSocket is cut also when the value changes, while an ordinary request outlives a new value.

#### The CA

A shed that terminates a host has its own certificate authority, made when the shed needs it. It is ECDSA P-256 with a path length of 0, valid three years and made new when less than 90 days remain. Its key is in a file of mode `0600` (`gate-ca-key.pem`) in the shed's metadata directory, never inside the shed record, never in a snapshot, and never in a fork. The gate signs a certificate for each terminated host on demand, valid 24 hours, naming that host alone and signed by that shed's CA only. A shed that terminates nothing has no CA. Deleting the shed deletes its key. The key is in memory at the gate (and on VZ in the shed's network helper) too.

The server puts the certificate in the guest, and six variables that point other trust stores at it, through the agent, as root, at create and at every start of a shed that terminates a host. The files and variables are listed in [the guide](../guides/credentials-at-the-gate.md#the-ca-and-the-six-variables). The guest change is made only for such a shed; an install that fails at create fails the create, and one that fails at start is a warning, with `CA not installed` in `shed network show`. The server does not restart Docker, so a container does not trust the CA.

### What is refused and how it fails

A refusal is fast, and looks like a refusal rather than a hang:

| What | How it fails |
|---|---|
| A TCP connection the gate does not allow (an unlisted name, a raw address, an unlisted port) | The gate **resets** it. The kernel has already completed the guest's handshake, so a plain close would look like success |
| An unlisted HTTP request | `403` with the host named |
| A request to a [terminated host](#terminated-hosts) that a rule or a check refuses | `403`, and the request never reaches the host |
| An unlisted DNS name | `REFUSED` |
| Other TCP to the host or beyond, from outside the redirect | Reset by the host |
| UDP other than port 53, ICMP, and anything else to the host or beyond | ICMP "administratively prohibited" |
| Traffic to the shed from the network | Dropped |
| IPv6 | Dropped |

Two limits apply to every shed: a cap on concurrent connections, and ten seconds to produce a server name or a request head. A shed that exceeds its DNS query rate gets no answer to the excess.

### The audit log and `shed network log`

The gate writes one JSON line per decision: the time, the shed's name and incarnation, the verdict (`allow`, `deny` or `would_deny`), a reason, the host, the port and the protocol (`tls`, `http`, `tcp`, `dns`), and a second line when a connection closes, with its byte counts and duration. It records no request content: no path, header or body. A request on a [terminated host](#terminated-hosts) adds three fields: `method`; `credential`, the name of each credential the gate swapped into the request (only when a swap happened, never a value); and `rule`, the `paths` pattern that allowed it (the rule's own text, not the request's path). The gate rotates the file by size (10 MiB, three rotated files kept; see [Firecracker operations](fc-operations.md#the-gate) for where it lives).

An allow line that a rule decided (reason `in_rules`) also carries `rule_set`: the names of the [rule sets](#rule-sets) whose entries allowed it, comma separated, each once, in the order the shed's sets are applied (by name). It names every set you would have to remove from the shed for the line to stop being allowed, so an entry that two sets both give names both, and a TCP connection to an address that several allowed names share names the sets of all of those names. It appears on TLS, terminated connection and request, HTTP, TCP and DNS lines. It is never on a refusal, a `would_deny` line, a close line, or any line no rule decided (the default refusal, a DNS query the gate refuses, and the address guard's and the fence's refusals; an allowed query keeps its sets even when the upstream resolver answers `REFUSED`). It is not `rule`, which is one `paths` pattern of a terminated request, and not `credential`, which is what was swapped in: a terminated request can carry all three. Sets published by the account service appear under the names the service gave them, the same names `shed network show` lists. A standalone server writes it too.

`shed network log <shed>` and the desktop read it through the server, which returns only the lines of **the shed that holds the name now** (matched by name and creation time), so a shed deleted and made again under the same name starts with an empty log. The reasons:

| Reason | Meaning |
|---|---|
| `in_rules` | A rule allows it |
| `not_in_rules` | No rule allows the name and port. With audit on, the verdict is `would_deny` |
| `blocked_address` | The address is private, link-local, a host address, the metadata address or one of the gate's own ports; or every address the name resolved to is |
| `no_server_name` | A TLS ClientHello with no server name |
| `bad_name` | A name that is not a valid host name: an address literal, a trailing dot, non-ASCII |
| `not_tls`, `not_http` | Bytes that are not a ClientHello, or not HTTP/1.x. A connection the guest closes before sending any byte is not one: it asked for nothing, so it gets a close line (reason `closed`, nothing carried) and no decision, and `--denied` and the desktop do not list it. Clients that race several connections and drop the losers make these |
| `bad_request` | A request refused whatever the rules: two authorities, an absolute URL that disagrees with `Host`, `CONNECT`, an `h2c` or other non-WebSocket upgrade, or a malformed DNS query. On a terminated host, a request that is malformed or that the checks above refuse |
| `not_resolved` | Another port, to an address the gate did not resolve for an allowed host (or no longer holds as valid) |
| `no_address`, `upstream_unreachable` | The name has no usable address, or the gate could not reach it |
| `unknown_source`, `no_policy` | The source is not a shed of this gate, or the shed's policy was refused: it is closed |
| `rate_limited`, `too_many_connections`, `timeout` | The shed's limits |
| `revoked` | A change to the shed's rules no longer admits a connection that was open, or a terminated request's rule or credential binding was removed while it was open: the gate closed it |
| `path_refused` | A request to a terminated host whose path no entry allows, or which the gate refuses whatever the rules (an encoded slash, a dot segment, a `;`, a bad `%`). A `403` |
| `method_refused` | A request to a terminated host whose path an entry allows, but not with that method, or any `CONNECT`, `TRACE` or `TRACK`. A `403` |
| `no_ca` | A host the shed terminates, but the shed has no CA that can sign: the connection is reset |
| `tls_handshake` | The guest's TLS handshake with the gate on a terminated connection failed |
| `wrong_listener` | A connection reached the generic TCP port with an original port of 53, 80 or 443: another table's redirect, not this fence's |
| `no_original_destination` | The redirected connection's original destination could not be read |
| `closed` | A close line |

A change to a shed's policy takes effect on connections that are already open: the gate closes a connection whose admitting rule is gone. A download whose rule is still present is left alone.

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

## Restricted modes on VZ

On an Apple Silicon build, VZ holds `isolated`, `gated` and `none` itself, with no firewall rules on the Mac. Each restricted shed gets its own **network helper**: a small process pair the server starts before the VM, which runs a user-mode network stack. The shed's network card is not on vmnet's NAT; it is a socket the helper owns, so every packet the guest sends, from any program, container or boot-time unit, ends in the helper's stack. The published images boot as they are, and a shed that terminates no host has nothing configured inside it (one that does gets the CA, as on Firecracker: see [Terminated hosts](#terminated-hosts)). See [VZ operations](vz-operations.md#the-network-helper) for the helper's files, lifecycle and troubleshooting.

An `open` VZ shed is unchanged: it keeps vmnet's NAT, no helper runs for it, and nothing is added to its create, start, stop or delete. As on Firecracker, a shed's mode is fixed at create, so a shed does not change between open and restricted.

The guest sees a private link that is the same for every restricted shed and never routed anywhere:

| | |
|---|---|
| Network | `192.168.127.0/24` |
| Gateway | `192.168.127.1` (the helper) |
| Guest | `192.168.127.2` |
| Address, DNS, NTP | Given by the gateway's DHCP server: DNS and NTP are the gateway, MTU 1500, a one-day lease |

The gateway answers DNS and NTP (from the Mac's clock) in every restricted mode, so a guest keeps its time in `none` too.

### What each mode reaches on VZ

| Mode | TCP | DNS (UDP or TCP 53, any address) | Other UDP | ICMP |
|---|---|---|---|---|
| `isolated` | Public addresses and `network.allow_cidrs`, every port | To the gateway: the gate's resolver, any public name; an A record inside a blocked range is withheld (other record types pass unchanged; every connection is still checked). To another address: relayed like any UDP | Public addresses and `network.allow_cidrs`, through a relay | Echo to the gateway, and to public addresses and `network.allow_cidrs` through a relay |
| `gated` | Ports 80 and 443 by `Host` and by TLS server name; other ports by the rules, decided before the guest's handshake completes | The gate's resolver, whatever address the guest asked | Refused (ICMP administratively prohibited) | Echo to the gateway only |
| `none` | Reset at once | `REFUSED` at once | ICMP port unreachable | Echo to the gateway only |

In every restricted mode the Mac's own addresses, its loopback services, the local network, the tailnet, private ranges and the cloud metadata address are refused, and so is the helper's own `192.168.127.0/24`. The one exception is `isolated`: `network.allow_cidrs` can permit a range it lists (a private or link-local one, the cloud metadata address included, as on Firecracker), but never the Mac's own addresses, loopback or `192.168.127.0/24`. A refusal is immediate (a reset, `REFUSED` or an ICMP error), so a program fails at once instead of waiting out its timeout. The gate's rule sets, built-in sets, [audit mode](#audit-mode), audit log and error codes are the ones a Firecracker `gated` shed uses; `shed network show`, `shed network log` and the desktop's Network section serve VZ unchanged.

A `gated` VZ shed's audit file is `network-audit.jsonl` in the shed's instance directory. It is kept when the shed stops, so `shed network log` still serves it, and removed with the shed. `isolated` and `none` write none.

### What differs from Firecracker

| | Firecracker | VZ |
|---|---|---|
| What carries the traffic | nftables tables and the `shed-gate` program on the host | A per-shed helper (user-mode stack) |
| Throughput | The host's | About 2 Gbit/s at most; a restricted shed is slower than an open one at high rates |
| ICMP | Echo as the host's firewall lets it | Echo to the gateway, and in `isolated` to public addresses. No traceroute beyond the gateway |
| IPv6 | Dropped | Absent: the stack is IPv4 only |
| `isolated` DNS | The guest's chosen resolver, if the firewall lets it | Through the gateway's resolver (any public name; A records in blocked ranges withheld); another public address by relay |
| Resolvers | The host's, which the firewall lets the gate reach | The Mac's (`scutil --dns`, read every 30 s) or `network.gate.resolvers` |
| `network.gate.user`, `network.gate.ports` | Apply | Refused at load: the helper runs as the server's own user and listens on no port |
| `network.gate.resolvers` | Refused at load | Applies |
| `network.allow_cidrs` | `isolated` only | `isolated` only, and never the Mac's own addresses, loopback or `192.168.127.0/24` |

A restricted create is as fast as an open one: the guest takes its lease about 1.2 s after the VM starts, in the first pass of the image's network setup.

## The fence for a gated shed

The same two nftables tables that hold `isolated` and `none` hold a `gated` shed. For a gated shed's address the server's rules:

- Drop forwarding from and to it, in both directions. This is the only thing separating it from the other bridges on the host.
- **Redirect** its TCP to the gate, before Docker's own rules, so a published container port is never reached: port 80 to the gate's HTTP port, 443 to its TLS port, every other port to its generic TCP port. All of its UDP and TCP port 53 traffic, whatever address it was sent to, is redirected to the gate's DNS port.
- Accept at the host's input only connections that were redirected to the gate's four ports (each carrying that listener's [mark](#the-connection-mark-bits-shed-reserves)), plus the shed's own host-directory (9P) ports. Everything else to the host is refused as for a `none` shed.
- Accept nothing because a connection is "already established". A connection opened while a table was missing is cut when the table returns.
- Drop other UDP, ICMP and all IPv6, as for `none`. The bridge table's anti-spoofing is unchanged.

The gate's four listeners bind **only** the bridge's gateway address, on the ports in [`network.gate.ports`](configuration.md#network-modes) (defaults 15080 HTTP, 15443 TLS, 15000 other TCP, 15353 DNS). A shed that is not `gated` is in none of these rules: **an open shed pays nothing**. It uses today's network path, no gate is started for it, and nothing is added to its boot.

A gated shed starts in this order: the fence is installed, the shed's policy is pushed to the gate and acknowledged, and only then does the VM start. It stops in the reverse order: the gate drops the shed's policy and closes its connections, then the fence entry goes, then the address is released. A shed is never running with a fence and no policy the server believes is loaded. While the gate is down (it died, or is being replaced) the gated sheds are **closed** and recover when it is back, with nothing touched in the guest.

**An address is never read as the next holder's while the old shed's traffic waits at the gate.** The gate knows a shed by the address its traffic comes from. Before it acknowledges a state that removes a shed, it replaces its four listening sockets: each successor is bound on the same port (`SO_REUSEPORT`) and served, then the old socket is closed, and its loop is waited for. What the removed shed left queued and unread (a connection in an accept queue, a DNS datagram in the receive queue) goes with the old socket: the kernel resets the connections and drops the datagrams. What was read before was given the removed shed's identity, and the removal revokes it. So the address is free for another shed as soon as the gate acknowledges. The gate refuses to run while `net.ipv4.tcp_migrate_req` is on (the kernel would hand the queue to the successor), and while another socket shares its ports. When a failed create's removal is **not** acknowledged and the gate cannot be verified stopped, the address, the TAP and the fence entry are kept, recorded on disk (`gate-reserved/` beside the instance directory, so a restart keeps them; one whose write fails is written again on every retry), and the removal is retried every second; after a restart the TAP is set down and fenced as `none` until the gate acknowledges.

**The gate's own traffic is fenced too.** The gate connects out on the sheds' behalf, as its own user. Its address guard refuses private, host and metadata addresses before it connects, but a host rule (a Docker or Kubernetes `OUTPUT` DNAT, say) could rewrite a public destination the gate dialled into one of those ranges after the guard has looked. While a gated shed exists, the `inet` table's `output` chain sends every packet of the gate's user (`meta skuid`) through a `gate_egress` chain, which runs after the host's NAT and refuses (a reset for TCP, unreachable otherwise) the host's own addresses and the blocked ranges, and drops IPv6. Replies to connections other hosts opened to the gate (a guest's, on any server's bridge: servers on one host share the default gate user) pass first; only what the gate itself dials is judged. The one exception is the host's resolvers, read from `/etc/resolv.conf` (a systemd-resolved host's `127.0.0.53`, say), on port 53 only and only as the destination the gate dialled (a dial a host rule rewrote to a resolver is refused), so the gate can resolve names. The table watch reads the file again on every check, renders the fence with new resolvers, and then restarts the gate with them. If the gate's user cannot be resolved, the server starts no gate (gated creates answer `503`).

**A stored mode the server does not know is fenced as `none`.** A shed record whose `network_profile` is not one of the four modes (an edited or corrupted record) is not treated as `open`: its TAP is fenced as `none`, the server logs an `ERROR` naming the shed and the mode, and `shed network show` and the API's `policy_error` say so. An empty mode (a shed from before network modes) stays `open`.

**The fence's state is reported beside the gate's.** [`GET /api/sheds/{name}/network`](api.md#get-apishedsnamenetwork) carries `fence` for a running shed that is not open: `open`, or `closed` with a reason code, about this shed alone: `rules_held` (the server's rules are held and this shed's entry is not vouched for, so its TAP is down), `tap_down` (its TAP is down for now: a gated shed waiting for the gate), `tables_claimed` (another server on the host holds the tables' name), `fence_unverified` (the server's rules are not applied and verified) or `rules_not_applied` (the account service's published rules changed and could not be applied to this shed yet; see [below](#a-change-reaches-running-sheds)). A shed whose entry the kept tables vouch for stays `open` through a hold. The details (other sheds, processes, TAPs, servers) are only in the server's log. `shed network show` prints it as `Fence:`, and the desktop's Network section shows a closed fence as a warning.

## How the firewall is kept

The rules live in two nftables tables the server owns (`bridge` and `inet`, named from the server's `name`). The bridge table also binds each `open` shed's address to its port (its MAC and IPv4 address, and nothing else; see [Security › Who may connect](security.md#who-may-connect-to-a-sheds-9p-servers)), so a server with any shed has it, and an `open` shed is served host directories only while its binding is applied. While any shed exists the server keeps the tables in place:

- **Detection: a table watch, every second while a `gated` or `none` shed exists or the rules are held** (every 30 seconds otherwise: only `isolated` and `open` sheds). Each tick compares both tables with the listing recorded after the last successful apply, so a deleted table, a flushed chain or a removed set element is found, not only a missing table. A difference is reapplied at once.
- **Limits on the check and on the repair**, each separately: 2 seconds on the one-second watch, 15 seconds on the 30-second one. When either fails or runs out of time, the TAP devices of the guarded sheds are set down, so a shed is cut off rather than left unguarded, and every `open` shed's 9P servers (its host directories and server mounts, listeners and live connections) are closed until that shed's next start verifies its binding. They are closed the same way when the binding was applied once and can no longer be verified (`nft` removed, the tables unlistable), on every tick until it can be. After the tables are checked, the watch puts back the bridge's `no_linklocal_learn` option when something reset it, and closes the `open` sheds' 9P servers the same way when it cannot.
- **Closure latency.** A change made by something else is found at the next tick, so the rules are back, or the guarded TAPs down and the `open` sheds' 9P servers closed, at most one interval plus the two limits after it: about 5 seconds on the one-second watch, about 60 seconds (30 + 15 + 15) on the 30-second one. Until then the change is in force. These are the bounds the code sets; a host too loaded to run the watch can take longer.
- **What the guests moved while the rules were gone.** Once the tables are back (by the watch, at start, or when a hold ends), and when an `open` shed's binding is applied or verified, the server deletes the host's neighbour entries for an `open` shed's address that name another MAC, and the bridge's forwarding entries for its MAC on another port than its TAP, and logs each one. Meanwhile frames to an `open` shed's MAC or address leave the bridge only through its own TAP, so such an entry delivers nothing to another port.
- **Start-up rebuild.** The server rebuilds the rules from the shed records when it starts. When it cannot list the sheds, cannot read one shed's metadata, or finds one of its own Firecracker VM processes that no readable record explains, it **holds**: it renders nothing from the partial state, and keeps the tables as they are when they are present. A VM is the server's own when its `--api-sock` is in the server's socket directory, so another server's VMs never count, whatever their TAPs are called. The TAP such a VM holds open (read from `/proc`) is set down, and set down again on every tick while the process runs; a kept table is trusted for a readable guarded shed only when it holds that shed's entries and the current rules, one by one, and the shed's TAP is set down otherwise. When the server cannot read `/proc` at all it holds too, and logs why. While held, a create or start of a guarded shed, a delete of any shed (an `open` one's binding stays in the kept tables), and a change to a guarded shed's host directories are refused with `503 NETWORK_ENFORCEMENT_UNAVAILABLE` naming the reason; creates and starts of `open` sheds go ahead, but a new or newly started `open` shed is served no host directory while the hold lasts (its `--local-dir` or `--add-dir` is refused with the same code). The rebuild is retried on every watch tick. The hold ends when every shed can be read, every one of the server's VM processes is explained (it has exited, or its record reads again), and the complete rules are applied and verified within the two-second limit; until then the rules stay held and the guarded TAPs stay down. A TAP with no VM process (a create interrupted before its VM started) does not hold anything: the rebuild drops its entries.

`shed-server network teardown` removes the tables and stops the gate; see [Firecracker operations](fc-operations.md#removing-the-tables-and-the-gate).

### What this does not cover

- While `shed-server` is not running, nothing repairs a deleted table, and a shed keeps whatever access the host's other rules give it. The same holds when `shed-server` cannot start (it cannot read its instance directory, for one): the tables it left stay as they were, but nothing watches or repairs them until it runs again.
- When a running guarded shed's metadata file is lost, the server finds its VM process (by the server's socket directory and the shed's name) and holds, setting the TAP that VM holds down until the process exits or the record reads again, whatever happens to the tables meanwhile. A stopped shed whose metadata file is lost has no VM and no record: nothing says it was guarded, and a start through the API is refused because the shed is unknown. Keep the instance directory on storage that does not lose files.
- A host with the `br_netfilter` kernel module loaded is not verified. The server warns when it starts a gated shed there.
- While a table is missing, a gated shed on a normally set-up host can reach more than the host's own services, because `shed-server setup`'s masquerade and forward accepts cover the whole bridge: the internet and other bridges open too. The one-second watch bounds that window to a few seconds, and connections opened in it are cut when the table returns; while the server is stopped it is unbounded. See [Security › What a gated shed can claim](security.md#what-a-gated-shed-can-and-cannot-claim).

### The connection mark bits shed reserves

On Firecracker hosts, the fence of a `gated` shed reserves the connection-tracking mark bits `0x0f000000`. When it sends a gated shed's connection to the gate, it writes the gate listener's value into those bits (and keeps every other bit of the mark). The host then accepts a connection to the gate, and the gate's replies, only when those bits name the listener on that port. Do not let another host tool write, clear or restore those bits: for example, a firewall that saves and restores the whole conntrack mark, or a rule that sets `ct mark` without a mask. If one does, gated sheds' connections to the gate fail and are closed; they are not let through. A guest cannot set a conntrack mark. Only another table on the host can, which needs root on the host.
