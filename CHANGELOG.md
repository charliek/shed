# Changelog

All notable changes to this project will be documented in this file.

<!--
  `**Ships:**` convention: each release entry opens with a `**Ships:** …`
  line naming the components that tag actually shipped, using the
  canonical tokens `server`, `desktop` (comma-separated, with no alias).
  Older entries name components since retired (`machine-rc`, `sx`, `host-agent`)
  or the old spelling `server/CLI`; a new entry that names one of them, or any
  other token, is refused.
  A component ships iff
  its version manifest equals the tag (server: .claude-plugin/plugin.json;
  desktop: desktop/VERSION) — see
  RELEASING.md "Component selection". ENFORCED by
  scripts/release/release-plan.sh on stable tags (a mismatched, missing,
  unknown, or duplicate token fails the release); prerelease tags have no
  entry and are exempt. shed-desktop's pre-monorepo changelog stays in the
  archived charliek/shed-desktop repo.
-->

## v0.16.0 — 2026-12-12

**Ships:** server, desktop

A server that takes its users from an account service now enforces the network rules its organization publishes there: rule sets and settings for people, under a revision the server states and never goes below. The clients drop the last of the bearer-token mode: a stored server entry is `mtls` or `open`. A standalone server's API and CLI output is unchanged.

**Upgrade note.** **Upgrade every server linked to an account service before its organization publishes rules**: while a document is published, the service withholds the people from a server that does not state rules version 1. Rename `auth.token_ttl` to `auth.cert_ttl` in `server.yaml` before upgrading (the old key fails config load). A client entry with no `auth_mode` or with `token` is refused by the new CLI and desktop: run `shed server update NAME --refetch` for an mtls server, or remove and re-add an open server's entry. The Go `sdk` module is mtls-only (an API break). See the [v0.15 → v0.16 upgrade guide](docs/upgrades/v0.15-to-v0.16.md).

### Rules from the account service (plan 047, #529, #530)

- **The directory contract's "Rules, version 1"**: the directory answer gains a `rules` member (rule sets, settings for people and per server, a revision), and each pull carries three request headers stating the rules version the server enforces and the revisions it has accepted and put in force. The contract's corpus (`tests/directory-contract/v1/`) holds the valid and invalid documents both sides test against; the in-tree reference server serves them.
- **Enforcement**: a person's shed is held to the published settings at create, start, assign and just before launch (modes, rule sets, a per-server override); a disallowed mode or set is `403`. A change re-pushes running gated sheds under a generation (Firecracker gate, VZ helper, remote backend); a VZ helper that cannot apply it is quarantined. Running sheds outside the new settings are listed (`shed list -vv`, `outside_settings`), never stopped for you.
- **Never below the kept copy**: the server keeps the accepted rules in `users.json` and refuses an answer with an absent or lower revision (`rules_refused:revision`); a refused first document leaves `rules-refused.json`, and people's launches answer `503 NETWORK_SETTINGS_UNKNOWN` until a good one arrives. `shed users status` shows the revision in force.
- **Audit mode** (`network.gate.audit`) never applies to a person's shed.
- **API and CLI**: `shed network rules`, a shed's network view and the desktop show each set's origin (`built_in`, operator, organization), the people's settings and the revision; a standalone server's output is byte-equal to v0.15 (goldens under `internal/api/testdata` and `cmd/shed/testdata`).

### Clients: two entry modes (plan 047, #531)

- **`mtls` or `open`**: the CLI, the desktop and the shared Rust core no longer speak bearer tokens. An entry with no `auth_mode` or any other value is refused before anything is dialled; only `shed server update NAME --refetch` (mtls) or remove-and-add (open) changes an entry's mode.
- **An mtls entry never sends a request without a certificate**: the CLI, the roost provider, tunnels and the desktop require pinned HTTPS and a usable certificate first, and fail locally otherwise. A certificate the server refused is never presented again and is kept refused until it expires; a valid certificate is kept when its renewal fails; a leaf within 10 s of expiry is not offered.
- **Bootstrap bundles** are read strictly and are usable only when `mtls`.
- **The `sdk` module**: `AuthModeToken`, `Bundle.Token`, `WithToken`, `TokenProvider` and `bootstrap.Run` are removed (`bootstrap.RunWithCSR` replaces the last); `ErrClientCertificateRefused` is new; a client holding certificates ignores `HTTPS_PROXY`.

### Fixes from v0.15.0 (#527)

- The built-in `github` rule set also allows `gist.github.com`, `codeload.github.com` and `uploads.github.com`.
- The deb's postinst creates the `shed-gate` user before restarting the server, so an upgraded Firecracker host serves gated creates without `shed-server setup` (packaged defaults).
- `auth.token_ttl` is renamed `auth.cert_ttl`.
- The gate's resolver refuses an upstream reply for another class; a gated Firecracker shed whose VM exits on its own leaves the gate at once; a gate call no longer loses an answer queued before the channel closed; the VZ helper keeps a hello its child sent before exiting.
- A failed delivery's log line names the item; the desktop's credential Check lists what a delivery would hold at the gate (names and hosts, no values).
- `update-version.sh` checks that `cargo` runs before it writes anything.

### Tests and docs

- New: `tests/integration/test_published_rules.py` (`make test-integration-published`, FC and VZ), the open-entry case in `test_harness_selfcheck.py`, and the [Rules from the account service](docs/guides/rules-from-the-account-service.md) guide; the Network reference, the user-directory guide and the [v0.15 → v0.16 upgrade guide](docs/upgrades/v0.15-to-v0.16.md) are updated.
- The desktop harness waits for a fake host to run each operation before returning (a macOS CI race).

## v0.15.0 — 2026-12-08

**Ships:** server, desktop

VZ gets the restricted network modes Firecracker gained in v0.14 (`isolated`, `gated` and `none`), and a gated shed on either backend can use a GitHub token or a model key without holding it: the shed holds a placeholder, and the gate swaps in the real value on its way out. Rule sets gain `paths` and `methods`. Open sheds, and everything on the remote backend, are unchanged.

**Upgrade note.** Upgrade the server and the desktop app together: credentials at the gate need both, and an older desktop simply sends none. **Before any rollback to v0.14 or earlier, delete every restricted VZ shed**: an older server starts it open. Also take `network.gate.resolvers` and any rule-set `paths` or `methods` out of the config, and on a VZ server set `network.default_profile` and every service client's `policy.network` to `open`. A gated shed created before this release keeps its server mounts, which can carry the server's own credentials (for example `gh`) into the guest; recreate it. See the [v0.14 → v0.15 upgrade guide](docs/upgrades/v0.14-to-v0.15.md).

### Restricted modes on VZ (plan 044, #521, #522)

- **A per-shed network helper**: an `isolated`, `gated` or `none` VZ shed on Apple Silicon gets its network from a user-mode stack (gVisor's `tcpip`, pinned; not linked on Linux) that vfkit hands the guest's NIC to, so every guest packet ends in shed's code. A holder keeps vfkit's socket and a stack child parses traffic; they authenticate each other and acknowledge each state only once it applies. About 45–55 MB per restricted shed. **Open VZ sheds are unchanged**: vfkit's command line is byte-identical and nothing extra runs.
- **Per mode**: `isolated` reaches public addresses and `allow_cidrs` (TCP, a UDP relay and ICMP echo); `gated` goes through the same gate core, rule sets, audit log, log route and desktop Network section as Firecracker; `none` refuses at once. The Mac's LAN, loopback, the tailnet, private ranges and the metadata address are refused in every restricted mode. No IPv6; throughput about 2 Gbit/s.
- **Lifecycle**: one teardown path verifies vfkit gone before the helper; a teardown that cannot be verified leaves the shed in `error` ("network enforcement unverified", `503 NETWORK_ENFORCEMENT_UNAVAILABLE`) and is retried. A server restart adopts each helper and keeps its connections; a helper it cannot verify gets its shed stopped and is never signalled.
- **A start refuses a mode the server cannot enforce** (`503 NETWORK_ENFORCEMENT_UNAVAILABLE`), so rolling forward from here is safe.
- **Config**: `network.gate.resolvers` is new (VZ only); `network.gate.user` and `network.gate.ports` are refused on a VZ server. A restricted create whose socket paths would exceed macOS's limit is refused up front, naming `vz.socket_dir`.

### Credentials at the gate (plan 045, #524)

- **Add at the gate**: a person's desktop can mark the GitHub token (`[github] at_gate`) or an API key (`[[api-keys.gate]]`, with presets for `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` and `CODEX_API_KEY`) to be held at the gate for named hosts. A `gated` shed holds only a placeholder (`shedgate_…`); a shed that is not gated gets the placeholder too, and `shed create` and `shed provision` print a notice. The value lives in the server's memory and the gate only, and is asked for again after a restart or at `shed start`.
- **TLS termination, only where needed**: for a credential's hosts, and hosts with a `paths` or `methods` rule, the gate ends the guest's TLS with a per-shed CA (installed in the guest only then), checks each request and swaps the placeholder on its way out. Every other allowed host stays a pass-through. HTTP/2, HTTP/1.1, WebSocket and event streams work; a request is cut when its rule, binding or value is withdrawn.
- **`paths` and `methods`** in a rule-set entry (an exact host, port 443 only); `shed network rules` and `shed network log` show them, and the log names the credential.
- **Provision contract v3** beside a frozen v2 (`tests/provision-contract/v3/`), for machine sources, with version negotiation. The server refuses a whole answer that would put a marked value into the guest in any encoding. The hosted source and contract v2 are unchanged.
- **`shed network show`** lists each credential's state (`held`, `missing`, `placeholder_only`, `host_not_allowed`, `ca_not_installed`), never its value.
- **Server mounts**: an admin's gated shed created without `--mounts` gets none (a mounted credential directory would put a real token in the guest, which the gate passes). A named list is honoured, a service client keeps its policy's `server_mounts`, and `shed create --network gated --mounts all` is refused.
- The gate speaks protocol 2 and replaces an older Firecracker gate on upgrade; the gate and the server refuse core dumps.

### Desktop

- The credentials form gains **Add at the gate** for the GitHub token and API keys. Every marked value is kept out of every other file or problem the desktop sends: copies, symlinks, every `.env` shape, every token in gh's `hosts.yml`, and providers that run late. craze's `providers.toml` is held back while any key is held at the gate.
- The Network section shows VZ sheds too.

### Tests and docs

- New live suites: `tests/integration/test_network_gated_vz.py` (the VZ bypass suite) and `tests/integration/test_gate_credentials.py` (credentials at the gate, with a root search of the guest and a negative control). `scripts/check-release-symbols.sh` fails a release build that carries any `gatetest` seam.
- New: the [Credentials at the gate](docs/guides/credentials-at-the-gate.md) guide and the [v0.14 → v0.15 upgrade guide](docs/upgrades/v0.14-to-v0.15.md); the Network, VZ operations, configuration, security and desktop credentials pages are updated.

## v0.14.1 — 2026-12-04

**Ships:** server, desktop

The first published release of this work: v0.14.0 was tagged but its release build stopped at the macOS linter (two Linux-only helpers in `internal/netpolicy` were unused on macOS; now in the Linux file, #520). Everything below is new since v0.13.0.

A shed's outbound network becomes one setting with four modes, and Firecracker enforces two new ones: `none` (no network) and `gated` (only the hosts in its rule sets, through a new program, `shed-gate`). The egress proxy is removed.

**Upgrade note.** A server config with an `egress:` block will not start: delete it first. Sheds that had egress in force keep two stale proxy files to remove by hand. **Before any rollback to v0.13, delete every `none` and `gated` shed**: v0.13 runs them as `isolated`, with full internet access. On each Firecracker host that will run gated sheds, run `sudo shed-server setup` once after installing (it creates the gate's user). A unit written by an older `shed-server install` needs `KillMode=process`. Upgrade the server and the desktop app together. See the [v0.13 → v0.14 upgrade guide](docs/upgrades/v0.13-to-v0.14.md).

### One network setting (plan 043, PR A)

- **The egress proxy is gone**: egress profiles, expression rules, `shed create --egress`, `shed egress …`, the `/api/egress/*` routes, the egress audit stream, the `shed-egress-proxy` binary and its packaging, and the desktop's egress pane and **Egress profiles** section. An `egress` key in the config, or `egress` in a create body, is refused by name.
- **Four modes**: `open`, `isolated`, `gated` and `none`, through config, API, record, CLI and every backend. `/api/info` lists the backend's `network_modes` (feature token `network_modes`); a mode a backend does not enforce is `422 NETWORK_PROFILE_UNSUPPORTED`. VZ enforces `open` only; remote `open` and `isolated`.
- **`none` on Firecracker**: the guest has an address and a link and reaches nothing; host directories still work. What it sends is refused at once (TCP reset, ICMP administratively prohibited), so a `none` shed creates as fast as an open one.
- **A stricter fence**: the table watch compares table contents, not just presence, every second while a guarded shed exists, repairs within two seconds and sets TAPs down if it cannot; the start-up rebuild holds the existing rules when it cannot read every shed (guarded changes `503` until it can) and finds its own Firecracker processes' TAPs. Frames to a reserved link-local MAC can no longer reach host listeners (this was also true of `isolated` before).

### Gated sheds on Firecracker (plan 043, PR B)

- **The gate**: `shed-gate`, an unprivileged process (its own user, no capabilities) that the server starts with the first gated shed and stops after the last, and that outlives a server restart. It admits TLS by server name, HTTP by `Host`, other TCP by host and port, and answers DNS itself; raw addresses, other protocols, IPv6, the host, the local network, other sheds and private or metadata addresses (even when a name resolves to one) are refused. A policy change closes connections it no longer admits. The deb installs it; the brew formula does not.
- **The fence**: every packet a gated shed sends is redirected to the gate or refused. Each redirect carries its listener in conntrack mark bits `0x0f000000`; no rule accepts a gated shed's traffic because a connection is established; a gated shed's TAP comes up only after the fence verifies and the gate acknowledges it. The gate's own outbound connections are checked in the kernel after NAT. Before confirming a shed is gone, the gate rebinds its listeners and drops anything that shed left queued (needs `net.ipv4.tcp_migrate_req` 0, the default). A failed create keeps its address reserved until the gate confirms.
- **Rule sets**: named lists of hosts (exact or `*.` wildcards) with optional ports, in `network.rule_sets`; `network.default_rules`; a service client's `policy.rules`. Four built-in sets, recorded from real runs: `github`, `packages`, `containers` and `models` ([the list](docs/reference/network.md#built-in-sets)). An audit mode admits every public host and records what would have been refused.
- **API and CLI**: `shed create --network gated --rules a,b`; `GET /api/network/rules`, `GET /api/sheds/{name}/network` (mode, rules, the gate's and the fence's state) and `GET /api/sheds/{name}/network/log` (newest first, `verdict`, `since`, `follow`; matched by name and creation time, never name alone), announced by the `network_rules` feature token; `shed network rules|show|log`.
- **Two servers on one host**: a server claims its nftables table name with a lock and an owner record under `/run/shed-netpolicy/`; one whose name gives the same table refuses guarded modes (`503`). Each needs its own gate ports and `state_dir`.
- **An open shed pays nothing**: no gate, no gated rule and nothing added to its boot (create and agent times measured equal to v0.13.0).
- **`shed-server setup`** creates the gate's user and its input accept; `shed-server network teardown` also stops the gate.

### Desktop

- A shed's details gain a read-only **Network** section: the mode, a gated shed's rule sets and warnings (a closed fence first), and its recent refusals (newest fifty, repeats folded), refreshed every five seconds while open. Against an older server it shows the mode alone.

### Tests and docs

- `tests/integration/test_network_gated.py`, the bypass suite: every probe from an open, a gated and a `none` shed against tripwires on every host address, with two negative controls. Network-namespace cases for every fence rule.
- New: the [Network](docs/reference/network.md) reference, the desktop [Network](docs/desktop/network.md) page, and the [v0.13 → v0.14 upgrade guide](docs/upgrades/v0.13-to-v0.14.md); the egress page is deleted, and the API, CLI, configuration, security and Firecracker operations pages are updated.

## v0.14.0 — 2026-12-04

Tagged, not published: the release build stopped at the macOS linter. Its changes shipped in v0.14.1.

## v0.13.0 — 2026-12-02

**Ships:** server, desktop

A person of the account service may choose one of their own machines as their credential source on a Firecracker or VZ server, and the desktop app gains credential plugins.

**Upgrade note.** The first start on v0.13 rewrites `source-bindings.json` as **file version 2**, and a shed-server older than v0.13 refuses that file and will not start. **Keep a copy of `source-bindings.json` before upgrading** if a rollback might be needed: restoring it lets the older server start, and loses every binding change made since. Upgrade the server and the desktop app together: **Answer from here** needs both. See the [v0.12 → v0.13 upgrade guide](docs/upgrades/v0.12-to-v0.13.md).

### A person's own machine as their source (plan 042, part A)

- **The rule.** On a server with `auth.directory` whose backend is Firecracker or VZ, the account service answers a person (a user from its list) until they bind a machine with `shed source use` or the desktop app's **Answer from here**. A bound machine replaces the service: no merging and no fallback, so a bound machine that is offline is `source_offline` and the service is not asked. `shed source unbind` (or **Stop answering from here**) returns them to the service and keeps their machines listed. On a remote-backend server nothing changes: the service answers and nothing else can. Local users keep their pinned machine as before.
- **Connecting never binds a person.** Their machine that opens the delivery stream is remembered and refused `409 SOURCE_IS_SERVICE` until they choose it. An admin may bind, move and clear a person's pin, but only among machines that presented that person's own credentials certificate.
- **Bindings file version 2** records each user's origin (`local` or `directory`) and the account service its people belong to (`directory_issuer`); a user may have remembered machines with no binding. At every start a person's entry is kept only while the name is still theirs, the account service is the same and the backend is not remote; each removal is logged.
- **API and CLI.** `GET /api/sources` (and a person's `POST /api/sources/use` answer) gains two optional members, `machine_source` (`allowed` or `refused`) and, with a machine bound, `fallback`; older clients ignore them. `shed source status`, `ls`, `use` and `unbind` and their `--json` output say which source answers and how to choose a machine.
- **Desktop.** The account service's row offers **Answer from here** where the server allows a machine; a bound person's row offers **Stop answering from here**, one compare-and-clear unbind with no pause. The stream re-checks every 30 s where machines are allowed (300 s where refused), so a bind made from the CLI connects within about 30 s.
- The provision contract stays at version 2; section 3a and its refusal table now describe the server's rule (text only, no fixture changed).

### Credential plugins (plan 042, part B)

- **Plugins.** A small program in any language, registered by hand under `[plugins.<name>]` in `~/.config/shed/delivery.toml`, delivers credentials into a shed at each create and each `shed provision`, as files in the home or project directory or as environment variables, named `<plugin>.<name>` and held to every rule of the provision contract. The Credentials view sets one up from a form the plugin describes, and enables, disables, scopes and configures it; the app never registers a plugin or changes its command.
- **Protocol version 1** ([reference](docs/reference/credential-plugins.md)): `describe` and `provide`, one JSON document on stdin and one on stdout, strict and versioned by negotiation, with a closed list of refusal classes. A plugin's problems are codes; the words anyone sees are the app's. Its stderr and a problem's `detail` go only to `<state>/delivery/plugins/<name>.log` (0600 in 0700) and never cross IPC or reach a server.
- **Limits.** Four plugin processes at once; `describe` has 5 s and never runs on the delivery path; a Check's plugins share 60 s; one deadline bounds every pipe and the program's start; 6 MiB of stdout, 1 MiB per file.
- **Safety.** No plugin is described or run while `delivery.toml` or its directory is writable by group or others or not owned by the user; every write is then refused until it is repaired, and the built-in providers keep working. The program is checked before each run (a regular file owned by the user or root, not group or other writable). Every revision the view shows is keyed with the machine's fingerprint key, and a save or a Check refuses a command edited by hand behind the form.
- **Check** names each plugin it would run (`the plugin hello`) and lists the items without values. New IPC ops: `delivery.plugin_reload` and `delivery.check_plan`.
- **Examples and guide.** `examples/credential-plugins/hello` (a walkthrough in the [guide](docs/desktop/credential-plugins.md)) and `examples/credential-plugins/onepassword`, which delivers a vault's tagged items through the `op` CLI.

### Docs

- New: the [v0.12 → v0.13 upgrade guide](docs/upgrades/v0.12-to-v0.13.md), the credential plugins [reference](docs/reference/credential-plugins.md) and [guide](docs/desktop/credential-plugins.md), and two discovery pages on egress control and credentials at the gate (`docs/discovery/`). Every page that stated v0.12's rule for people is rewritten.

## v0.12.0 — 2026-11-27

**Ships:** server, desktop

The account service becomes a credential source for the users it lists, and the provision contract moves to version 2.

**Upgrade note.** On a server with `auth.directory`, a pinned machine **stops delivering to directory users the moment the server is upgraded**, and their bindings there are removed at start (each is logged). Put their values into the account service first, then upgrade the servers and the desktop apps together. Local admins keep their pinned machine. See the [v0.11 → v0.12 upgrade guide](docs/upgrades/v0.11-to-v0.12.md).

- **Desktop: cloud sheds on the Sheds pane.** A shed whose machine comes from the account service wears a `Cloud` tag and a meta line with its size and time left (`2 vCPU · 8 GB · running · deleted in 5h 10m`; amber within the warning time, red once the lease has ended). Its details panel shows the image, created, run time, lease end and cap, with **Extend** (presets clipped to the cap and a custom hours field; a refusal shows fixed words; an extend with no answer is never sent again: the shed's next listings settle whether it was applied, and its extends wait until then). A refused cloud create shows fixed words in the New shed sheet, never the server's text. A usage line sits under a cloud server's heading, Restart is not offered on a cloud row, and Delete asks first. See [Cloud sheds](docs/desktop/cloud-sheds.md).
- **Provision contract version 2 (a flag day with the desktop app).** `tests/provision-contract/v2/` replaces v1. It adds the hosted source (section 3b: a separate token request for `deliveries:request` and one `POST /v1/deliveries` per request), the reasons `create`, `provision`, `start` and `refresh`, the problem codes `timed_out` and `expired`, `last.source.kind` (`machine` or `service`), the failure reason `source_refused`, and the rule `echoes_credential`. A v0.11 desktop app cannot read a version 2 request, so move the server and the app together.
- **The account service as a source.** For a user from the directory list, a create or `shed provision` asks the account service and nothing else, with no fallback to a machine. The choice is made from the server's configuration alone. Text the service sends back is classified and dropped, never logged or stored. No configuration is added.
- **Directory users have no binding.** `GET /api/sources` answers a `{kind: service, url}` entry (with `state: not_delivering` while the service is remembered not to deliver here); the other source routes answer `409 SOURCE_IS_SERVICE`. `shed source status`, `use` and `unbind` and `shed provision --status` say "the account service".
- **Shed origin.** A shed records whether its user was local or from the directory. A delivery after the name has moved between the sets is `409 SHED_ORIGIN_CHANGED` (`SHED_ORIGIN_UNKNOWN` for a shed with no record). Sheds from before are stamped once, by the first successful origin migration at a start (until a decision is recorded nothing is stamped and the next start decides again; once it is, a shed whose stamp failed is stamped from it at a later start), recorded in `<state_dir>/delivery/origin-migration.json`.
- **A Credentials view.** The desktop app gains a fifth sidebar entry between Agents and Activity: where each server gets your credentials (this machine, another machine, the account service, nobody), what this machine gives (one row per provider from its descriptor, with Set up, Edit, Turn off and Remove, and no way to turn a provider on before its required fields are filled), Check (what a shed or a new backend and repo would get, saying first which commands it runs), and Recent deliveries.
- **Preferences reduced.** Preferences keeps General and Terminal; Provisioning, Source machine and Preview are gone. IPC: new `delivery.describe`, `sources.list`, `source.unbind`, `delivery.recent`, `credentials.dump`, `sidebar.dump`, `ui.fill_check`, `ui.press_check`, `ui.press_source_unbind`; `delivery.preview` takes a backend and repo; `ui.prefs_section`, `ui.press_delivery_toggle` and `ui.preview_delivery` are removed.
- **A stop that sticks.** "Stop answering from here" unbinds and pauses that server in `paused-servers.json`, so the app does not bind itself again; only "Answer from here" lifts it, even if the server leaves the config and comes back meanwhile. A `409 SOURCE_IS_SERVICE` on the delivery stream is a settled state, rechecked every five minutes, not a reconnect loop.
- **Compare-and-clear and compare-and-swap.** `POST /api/sources/unbind` takes an optional `machine_id`: the binding is cleared only while it still names that machine, else `409 SOURCE_MOVED` and nothing changes (`shed source unbind` sends none, as before). The desktop app's stop sends this machine's id on every unbind, so on a v0.12 server it never clears a machine that took over meanwhile (`source_moved`, or `moved_after_unbind` at the re-check); a v0.11 server gets the plain unbind, without that guarantee. `delivery.set` takes an optional `base`, and a provider's table changed since the form read it is refused `conflict`, unwritten: the Credentials view's Save sends it and, on a conflict, discards the form with its notice. The `SHED_ORIGIN_UNKNOWN` message now says a shed made before v0.12 is recorded by the first successful origin migration (a failed one is retried at the next start), and one made after that by an older server stays unknown.
- Docs: a new guide, [Credentials from the account service](docs/guides/credentials-from-the-account-service.md); the delivery, security, CLI and API references.
- **`shed list` forgets deleted sheds.** The shed locations the CLI caches in `~/.shed/config.yaml` (`sheds:`) now drop a shed its server no longer lists, after that server answers; a server that could not be reached keeps its entries. `shed ssh-config` does the same. Before, sheds deleted elsewhere (cloud ones especially) stayed there for good.
- **Desktop: dialogs hold the keyboard.** Every dialog is a modal for assistive technology and the keyboard: focus moves into it when it opens (a confirmation's Cancel first), Tab stays inside, and focus returns to the control that opened it; with two dialogs open, the one drawn on top has the keyboard.
- **Images: the `base` and `full` images bake craze 0.5.0** (0.11.0 baked 0.4.1), and the
  tests run against it. In a shed built from them, the desktop's create sheet lists craze's
  `antigravity` provider (Google's Antigravity CLI, `agy`), which craze 0.5.0 added between
  `claude` and `native`, dimmed until `agy` is installed. A shed keeps the craze its image
  baked; recreate it to pick up the new one.

### Cloud sheds from the account service (plan 041, server side)

A remote server no longer talks to a cloud: it holds no cloud credential and makes no cloud call. Every cloud shed's machine comes from the account service the server is enrolled with, over the new **compute contract**, and the service deletes each machine when its **lease** ends.

**Breaking: the remote config, and old cloud sheds.** `remote.environment`, `sizes`, `default_size`, `default_image`, `image_aliases`, `max_run_duration` and `gce` (and `provider: gce`) are removed and refused by name; a remote server needs `auth.directory`; the `run_limit` status reason is gone. A server whose state directory holds records or delete markers written by the old server **refuses to start** and names each one: delete every cloud shed with the old binary first. Read the [cloud sheds upgrade guide](docs/upgrades/remote-compute.md) before you upgrade; the server, the account service, the clients and any orchestrator move together.

- **The compute contract v1** (`tests/compute-contract/v1/`, with a reader's guide in `docs/reference/compute-contract.md`): the catalog, create, start, stop, delete, operations, the list, labels, extend, usage and ingress, idempotent by `request_id` and `shed_id`, with fixtures and a manifest, and an in-tree reference service (`make directory-ref`) that implements every rule.
- **Leases.** Each cloud shed has an end the service enforces (running or stopped; no server timer deletes anything), a cap and a warning time. `shed extend NAME --hours N` (or `--by 6h`) moves it, via `POST /api/sheds/{name}/extend` with an optional `request_id` so a retried request moves the lease once; the refusals are `EXTEND_NOT_ALLOWED`, `LEASE_AT_CAP`, `LEASE_ENDED`, `PERSON_INACTIVE`, `COMPUTE_DELETING` and `COMPUTE_UNAVAILABLE`.
- **Cloud facts.** Every remote shed record carries a `cloud` object (provider word, size, disk, image, created, started and stopped times, and the lease with `warn_s`), omitted members meaning unknown. `shed list` gains `SIZE` and `LEASE` columns (`!` under the warning time), `-v` the image and the machine's run time, `-vv` a `Cloud:` block, and a footer per server (`Cloud: 3 of 4 machines (2 running, 1 stopped) · organization 7 of 10`) from the new `GET /api/cloud/usage`. `shed delete` of a cloud shed says it deletes the machine and its disk. The `lease` feature token advertises all of it.
- **The lease banner.** Within its warning time, entering a cloud shed prints one line on stderr (`shed: this cloud shed is deleted at 14:30 UTC (in 1h 20m); extend with: shed extend NAME --hours N`): from the server for a session with a terminal, from the CLI for `shed exec` without one and for `shed attach`, never for a command a program reads. `SHED_LEASE_BANNER=0` as an SSH environment request opts a session out.
- **New API codes.** `COMPUTE_LIMIT_REACHED` (reason `person` or `organization`), `COMPUTE_POLICY_REFUSED` (reason `size`, `lease`, `image`, `access`, `person`, `client`), `COMPUTE_DENIED`, `COMPUTE_UNAVAILABLE` and `COMPUTE_DELETING`; the error body gains an optional `reason`. A service client's create may carry `lease`.
- **Behaviour.** A local admin lists, stops and deletes any cloud shed and extends a person's (it starts and enters only a service client's), but cannot create one (`COMPUTE_POLICY_REFUSED`, reason `person`); `shed assign` on a cloud shed is `501 FEATURE_UNSUPPORTED`. A create is cleaned up only when the service refused it; one whose outcome is unknown is kept `starting (cloud_unreadable)` and run again under the same request id. A server whose service is down starts degraded (reads and sessions work; mutations are `503 COMPUTE_UNAVAILABLE`). A machine's `access` address must be in the new `remote.access.allow` (default: any unicast address outside loopback, link-local, unspecified and multicast). Static firewall mode now writes its configured sources when the service's ingress is writable, and only compares when it is not; `isolated` sheds need an exclusive ingress, which a Compute Engine adapter can prove only for a single `/32` IPv4 source, so use `auto` mode or `static` with one `/32`.
- **Docs and tooling.** The remote backend reference is rewritten around the service; `docs/reference/guest-contract.md` names what an image must run; `scripts/remote/gce-setup.sh` now prints only the image bake's setup; `make dev-compute-ref-up|-grant|-down` run the reference service for the remote dev server (with `transport: local`, no cloud), and `make test-integration-compute` runs the cloud cases hermetically.

## v0.11.0 — 2026-11-24

**Ships:** server, desktop

v0.11.0 replaces ask-per-use credentials with credential delivery. When a shed is created, the
server asks your desktop app for the files and environment variables it should have (an SSH
key, your GitHub token, API keys, an envsecrets login, named files) and writes them into the
shed, on Firecracker, VZ and cloud sheds alike; `shed provision` delivers again. The three
credential helpers, the desktop app's Approvals and the `extensions` image are gone: images
are now `base` and `full`.

**Read the [v0.10 → v0.11 upgrade guide](https://github.com/charliek/shed/blob/v0.11.0/docs/upgrades/v0.10-to-v0.11.md)
before you upgrade.** A server whose config lists `ssh-agent`, `aws-credentials` or
`docker-credentials` in `extensions.enabled` does not start, a config or script naming the
`extensions` image must name `full`, and the server and the desktop app should be upgraded
together. Sheds you keep still hold the old helpers; the guide says how to switch them off.

- **Desktop: sheds only.** The desktop app no longer reads `machines:` as a host
  list, no longer implies a `localhost` host, and no longer offers LaunchModal,
  `rc.kill`, or an opencode transcript. `shed roost-provider` lists running sheds
  only. A `machines:` block already in `~/.shed/config.yaml` is preserved as an
  opaque YAML subtree on save — YAML formatting and indentation may be normalized
  on re-encode — and is not interpreted. An interactive roost session,
  or a host you used to name under `machines:`, belongs in the `roost` app. The
  shared Rust client is now `shed-lane`, `shed-core`, `shed-roost`, `shed-craze`,
  `shed-app` and `shed-desktop-core` (plus `shedctl`; the credential broker crates went in
  part B below). The opencode adapter crate is gone.
- **Images: the `base` and `full` images bake craze 0.4.1** (0.10.1 baked 0.2.0). In a
  shed built from them, the desktop's create sheet lists craze's `claude` provider, which
  craze 0.4.0 added, and no longer lists `gx`, which it removed. A shed keeps the craze its
  image baked; recreate it to pick up the new one.
- **roost-session 0.0.26: images bake it and the desktop installs it** (0.10.1 pinned 0.0.21).
  It is the last roost release that speaks session protocol 6, the protocol this shed speaks;
  roost 0.0.27 and 0.1.0 speak protocol 7, which shed does not speak yet, so a host running one
  of those still gets the protocol report and is never touched. A host already running a
  protocol-6 `roost-session` (0.0.20 to 0.0.25) is compatible and is not upgraded; a shed keeps
  the roost-session its image baked.
- **Credential delivery (plan 039, part A).** A shed can now be given the credentials its
  person already has: an SSH key, the token their own `gh` holds, API keys, an envsecrets
  login, named files. When a shed is created, and when its user runs the new
  `shed provision <name>` (`--status` prints the record), shed-server asks the person's bound
  credential source (the desktop app) for them and the in-shed agent writes them. A start
  contacts no source. New: the provision contract (`tests/provision-contract/v1/`,
  `make provision-ref`), `shed-agent apply-items` and a per-user `~/.config/environment.d`
  read, the routes `/api/delivery/requests`, `/api/sheds/{name}/provision` and
  `/api/activity`, the `delivery` and `activity` feature tokens, a `delivery` record in the
  shed document and a `DELIVERY` column in `shed list`, the config key `delivery.timeout`
  (default 30s), the desktop's Preferences → Provisioning section with `delivery.toml`
  and delivery state on each shed, and the crates `shed-source`, `shed-provision` and
  `shed-provision-providers`. `parcel` and `envsecrets` are installed from the stridelabs apt
  repository in the `full` images and the cloud image (`envsecrets` no longer comes from mise).
  See `docs/reference/delivery.md`.
  - **Behaviour changes.** The install hook now waits for the clone and for delivery: it runs
    only after stage 1, the clone and stage 2 are done or skipped, so a bound source that is
    offline holds it back until `shed provision`. A create on the remote backend resumed after a
    server restart (or a failed cloud read) asks no source: when one would be asked, its owed
    steps wait for `shed provision` (its bundle was in memory only); when none would be (a service
    client's shed, a script key's create, a user with no bound machine), they run as before. The
    audit log is on by default in `mtls` mode (`audit.enabled: false` turns it off) and now records
    shed lifecycle and delivery events. The agent protocol is 2: a shed from an older image still
    boots, its stages are skipped as `image_too_old` (warning to recreate the shed), and its clone
    and hooks run as before. `shed reset` clears delivered items and names
    `shed provision`. `--no-provision` skips the install hook only, not delivery, and `shed provision` does not run a hook skipped that way.
  - **Follow-ups.** Actions the server takes on its own (remote sweeps and reconcile) are not
    audited yet. The ask-per-use credential helpers and the `extensions` image went in part B, below. The first machine that connects
    for a user is bound as their source, and the app streams to every configured server; of the
    `only` rules only `only.servers` is judged on the person's machine (`only.backends` and
    `only.repos` match what the server wrote), so a provider enabled with no `only.servers`
    delivers to any configured server that asks. Set `only.servers` on every provider; whether a
    provider with no `only.servers` should deliver nowhere is an open decision.
- **Credential delivery, part B: the ask-per-use model is removed (plan 039).** Credentials
  now reach a shed only by delivery; nothing is asked per use and nothing is approved.
  - **Removed.** The three in-VM helpers (the SSH agent, the AWS credential endpoint and the
    Docker credential helper), their guest overlay and `internal/ext`; the `extensions` image
    (the images are now `base`, with roost-session and craze, and `full`, which adds `strix`,
    `prox`, `parcel` and `envsecrets`; the cloud image has the same two variants, families
    `shed-base-amd64` and `shed-full-amd64`); `--image extensions` is an unknown alias. The
    desktop app's in-process credential broker and its Approvals (the pane, badge, banner, tray
    list, Touch ID and Linux polkit gates, the signing check, `extensions.yaml`, the broker
    audit log); the crates `shed-broker` and `shed-broker-harness`, the wire suite
    `tests/broker-wire`, and the polkit policy in the `.deb`. The bus stays: `internal/plugin`,
    `/api/plugins`, the credentials scope, the SDK clients, the agent's proxy and health frame,
    and the generic `extensions:` key.
  - **Breaking.** A server config naming `ssh-agent`, `aws-credentials` or
    `docker-credentials` in `extensions.enabled` fails to load, with a message naming the
    upgrade guide. A config or script naming the `extensions` image, and a cloud environment
    naming the `extensions` image family, must change to `full`. A shed made before this
    release keeps running but gets nothing delivered until it is recreated. See
    `docs/upgrades/v0.10-to-v0.11.md`.
  - **Desktop.** The sidebar is Sheds, Agents, Activity and System. Activity lists each
    configured server's own feed (`GET /api/activity`), merged newest first; a shed's detail
    shows its delivery and its egress profile and recent blocks; egress profiles are listed in
    System. The app mints its control certificate through `shed-source`, keeping the machine
    identity and certificate store paths. The source rows moved to Preferences → Provisioning;
    the app has no unbind (`shed source unbind`, below, clears a pin).
  - **Docs.** New `docs/guides/credentials-in-a-shed.md` (the five providers, AWS and registry
    sign-in inside a shed, and the trade stated plainly: a usable credential is inside the shed
    while it runs); the source-binding, extensions and architecture pages are rewritten for
    delivery and the bus alone.
- **`shed source unbind` clears a credential source.** A pin could only be moved; now
  `shed source unbind` (`POST /api/sources/unbind`; an admin can add `--user`) clears it. The
  server forgets the pin and the machines it remembered for that user and closes their
  streams. Until a machine is bound again, a create asks no source and runs its install hook
  (an offline pin holds the hook back). The first of the user's machines to connect next is
  bound, so a desktop app that is still running takes the source back within about 30 s. With
  no pin it changes nothing and says so. The Rust client has the matching `source_unbind`.
- **`shed source status` no longer prints `connected ()`** for a source connected only by its
  delivery stream; it prints `connected.`.
- **A `--repo` create prints `Cloning repository...` once**, not twice, on every backend
  (create and `shed provision` alike).
- **A cloud `--repo` create with no `.shed/provision.yaml` no longer waits about 3.75 s** for
  the config: the retries for a host mount that has not settled (VZ, `--local-dir`) are skipped
  on the remote backend, whose project directory is on the VM's own disk.
- **`shed-server directory enroll` run several times at once no longer fails with `openat
  enrol.lock: no such file or directory`** on macOS: the lock file is created exclusively and
  opened on its own, so two runs racing to create it each get the lock or "another enrolment
  is running".

## v0.10.1 — 2026-11-20

**Ships:** server, desktop

v0.10.1 is the first release of the 0.10 line. v0.10.0 was tagged, but its release job
stopped at a lint step before it built any server or desktop artifact (see the v0.10.0 entry
below). The two are the same code: everything this entry and the upgrade guide say of 0.10.0
is true of 0.10.1, and 0.10.1 is the version you install.

The 0.10 line lets a server take its users from a remote account service as well as from its
config, runs sheds as cloud VMs as well as on the server host, and retires the separate
credential daemon: the desktop app is the only credential broker. It also brings the work of
the unreleased 0.9.1:
opt-in mount selection, the isolated network, service clients with HTTPS exec, the audit log,
and fixes for #409, #284, #410, #412, #304 and #109. A shed server can now have named users,
each of whom sees and enters only their own sheds; each user's credential requests go to one
machine of theirs; and that machine signs only what git needs. Token mode is gone: a server
reachable from other hosts runs `mtls`.

> **Breaking, and a clean break: read the [v0.9.0 to v0.10.0 upgrade
> guide](https://charliek.github.io/shed/upgrades/v0.9.0-to-v0.10.0/) before you upgrade
> anything.** Old installs are not carried forward. In short:
>
> - Move token-mode servers to `mtls` while they run 0.9.x.
> - Hold the CLI and desktop app packages on machines that run no server. Then upgrade the
>   servers first: a 0.10.0 CLI or app cannot use a 0.9.x server.
> - Right after, on every machine: uninstall `shed-host-agent`, upgrade the CLI and enrol every
>   entry again (`shed server update NAME --refetch`), then upgrade the desktop app. The app
>   starts as a new machine.
> - On macOS, upgrading a server from 0.9.0 stops every running VZ shed once (stop them
>   first, or start them afterwards).

### Upgrade notes

- **`auth.mode: token`, `secure` and `allow_insecure_exposure` fail config load** with a
  message naming `mtls`; nothing falls back to open, and an `open` server binds loopback only.
  Switch such a server to `mtls` while it still runs 0.9.x: clients since v0.8.1 re-enroll with
  a certificate on their next request. A config left unmigrated makes the apt package skip
  the restart and leave the old process running, and leaves a Homebrew service down after
  its restart.
- **An unknown or differently cased key under `auth:` fails config load** (`auth: {Mode:
  mtls}` used to be ignored, starting the server open), and so does a top-level key that
  matches a known one only when case is ignored (`Auth:`, `Bind_Address:`).
- **Upgrade servers first, then every machine right after.** A 0.10.0 CLI or desktop app
  refuses a certificate that names no user, which only a server older than 0.10.0 issues, so
  it cannot use a 0.9.x server. A desktop app older than 0.10.0 gets `403
  SOURCE_MACHINE_ID_REQUIRED` from a 0.10.0 server and brokers nothing until upgraded. On
  machines that run no server, hold the CLI and app packages (`brew pin shed`; `apt-mark
  hold shed-server shed-desktop`) until the servers they use run 0.10.0.
- **The first machine to connect for each user becomes its credential source** (on a server
  with no user list, the one source for every shed). Start the intended machine first, or move
  it with `shed source use`. Nothing fails over by itself.
- **`ssh`, `scp` or `rsync` from a shed as a username other than `git` is refused** by the
  machine once it is upgraded. Allow a name with `ssh.allow_users`, which then needs
  `ssh.offer_keys`.
- **`git` is reserved as a shed name.** Delete or recreate a shed named `git` before upgrading.
- **A user list is decided once.** On a server with existing sheds, start the first time with
  only yourself listed (as an admin), then add the others: with several users nothing is
  given away, and most existing Firecracker and VZ sheds cannot be assigned.
- **`api.github.com` is a new outbound dependency** for every server that follows a GitHub
  login.
- **Development:** the Firecracker dev entry from when that server ran open is plain HTTP and
  does not heal: remove it and add it again with `shed server add <host> --ssh-port 12222
  --name <host>-dev`.
- **Switching a server to `auth.directory` is a fresh start**: there is no migration, and
  names decide ownership (a list person named like an earlier user receives that user's
  sheds and credential-source records). Whoever controls the account service controls the
  host of every server enrolled with it (a list admin is an admin there), and the trust time
  needs an accurate host clock. See the [upgrade
  guide](https://charliek.github.io/shed/upgrades/v0.9.0-to-v0.10.0/#users-from-an-account-service).
- **Moving an installed server to the account service** is written down in the [User
  Directory guide](https://charliek.github.io/shed/guides/user-directory/): the Homebrew
  commands (run `shed-server` as yourself with `--config "$(brew --prefix)/etc/shed/server.yaml"`,
  never with `sudo`, which enrols into `/etc/shed`, where the service never looks); a first
  enrolment on a running server; keeping your sheds, in two starts (once with only yourself
  in `auth.users`, so the one-time upgrade step gives them to your list name, then the
  switch, with the local admin under another name); and the local admin on a backup key with
  one host name and `--identity-file` on each entry.
- **CLI: upgrade every server first, then enrol every mtls entry again with `shed server
  update NAME --refetch`** (`NAME` the entry's name), once per entry, on every machine. The CLI refuses, before it
  sends any request or runs `ssh`, an entry whose stored certificate names no user (a server
  older than 0.10.0 issued it) or names a user the entry does not record (an older CLI saved
  the entry, it was edited by hand, or an enrolment was interrupted); the refetch records the
  user and prints it. A newly
  issued certificate that names no user is refused too, with nothing saved. A CLI older than
  0.10.0 drops `user` when it saves `config.yaml`: use 0.10.0 on every machine that shares
  one. A running tunnel daemon keeps the entry it started with: restart it after a refetch.
- **Scripts that match the refusal of a key must match its new text.** `your SSH key is not
  in this server's allowlist (auth.ssh.github_users / authorized_keys)` and the bootstrap
  error's `ssh could not authenticate with any available identity (… or the key may not be
  on the server allowlist)` are gone; match `the server refused every SSH key ssh offered`
  (the CLI) or `sdk/bootstrap: the server refused every key ssh offered` (the bootstrap
  error) instead (see "Changed").
- **Readers of `audit.jsonl`: the identity kind `admin` is gone, with no alias.** A person is
  now `kind: user` (with `user`, or `implicit: true`, and `admin` and `script`), and a `reap`
  line carries `kind: system` (see "Audit log: callers by kind" below). Update any filter that
  matches `kind == "admin"`. A new `ssh` line records each time a person enters a service
  client's shed over SSH, and a new `connect` line each tunnel a person opens into one through
  the HTTPS Connect API (see "Audit log: a person's entry" below).
- **Deb: an edited `/etc/systemd/system/shed-server.service` makes the upgrade prompt.** The
  unit is a dpkg conffile and changes in this release (it now waits for the network, see
  "Changed"). An unedited unit is replaced with no prompt. An edited one makes dpkg ask, and
  an unattended `apt-get -y` upgrade stops at that prompt (`end of file on stdin at conffile
  prompt`), the package left unpacked and the edit untouched. To avoid the stop, add
  `-o Dpkg::Options::=--force-confold` to the upgrade: it keeps your unit and leaves the
  package's as `shed-server.service.dpkg-dist`; add `network-online.target` to your `After=`
  and `Wants=` lines. To recover from an upgrade that already stopped, finish the
  configuration yourself: run `sudo dpkg --configure shed-server` in a terminal and answer
  the prompt about the unit. If you take the package's version (until then it waits beside
  yours as `shed-server.service.dpkg-new`), apply your edits to it again; if you keep yours,
  add `network-online.target` as above. Then `sudo systemctl daemon-reload` and restart the
  service.
- **Upgrading the binary does not rewrite a unit `shed-server install` wrote.** Run `sudo
  shed-server install` again, or add `network-online.target` to its `After=` and `Wants=`
  lines and `sudo systemctl daemon-reload`, to get the new ordering. Recommended for a server
  that takes its users from an account service; not required. On a deb install the same path
  is the package's conffile, so dpkg can replace the unit if you choose the package's
  version at the prompt.
- **Uninstall `shed-host-agent` on every machine**, right after the servers it answered for
  run 0.10.0 and before you upgrade the desktop app (`brew services stop shed-host-agent`,
  then `brew uninstall shed-host-agent`). Its formula is removed from the tap with this
  release, and a 0.10.0 server refuses it. The desktop app never reads its Homebrew config
  (`$(brew --prefix)/etc/shed/extensions.yaml`): copy it to `~/.config/shed/extensions.yaml`
  only if you edited it, then delete its `server:` line and any `desktop:` block (which the
  app refuses). See [Remove the old credential
  daemon](https://charliek.github.io/shed/upgrades/v0.9.0-to-v0.10.0/#remove-the-old-credential-daemon).
- **The desktop app starts as a new machine.** Its broker keeps its state in `<state>/broker/`
  and nothing is moved from the old directory, so it enrols with each server again over SSH
  and creates a new machine id. A server where another machine id is your credential source
  refuses it until you press **Use this machine** or run `shed source use`. Delete the old
  `<state>/host-agent/` directory once the app works (`<state>` is `~/Library/Application
  Support/shed` on macOS, `$XDG_DATA_HOME/shed` or `~/.local/share/shed` on Linux).
- **The desktop app turns on Launch at login once**, at its first 0.10.0 launch, on an
  upgraded install too. Credentials are answered only while it runs. Switch it off in
  Preferences › General; the app never turns it on again.
- **The new shed and service-client features are opt-in.** With no config change every shed
  gets every server `mounts:` entry and the `open` network, and there is no audit log and no
  reaper. They are turned on per shed (`shed create --mounts`, `--network`) or per service
  client (`auth.clients`).
- **`auth.clients` requires `auth.mode: mtls`**; a config that sets it in `open` or `token`
  mode is refused at load. Unknown keys under `auth.clients` and `network:` are refused too.
- **Isolated sheds need `nft`.** A Firecracker server that creates an `isolated` shed, or
  sets `network.default_profile: isolated`, needs the `nft` binary and the privilege to
  change nftables (the deb unit runs as root). Without them such sheds are refused with
  `503 NETWORK_ENFORCEMENT_UNAVAILABLE`; open-only servers need nothing.
- **Development: the Firecracker dev config now has its own `state_dir`**
  (`/var/lib/shed-dev/state`), so the first `make dev-server-up-fc` after this change makes a
  new host key and TLS pin. Remove only the stale `mini3-dev` entry from
  `~/.shed/config.yaml` and re-add it with `shed server add`.
- **Development: `make dev-server-down-fc` now runs `shed-server network teardown`** after
  stopping the dev server, deleting only the dev server's own nftables tables.

### Added

- **Server: service clients (mtls mode).** Orchestrators such as CI systems or agent
  runners can drive sheds on a server they do not administer. Declare one under
  `auth.clients` with a policy (`name_prefix`, `max_sheds`, `max_age`, `network`,
  `server_mounts`, `images`, `caps`), and sign its certificate on the shed host with
  `shed-server client issue <name> [--ttl] [--out]`, which prints a JSON bundle
  (`shed-server client list` shows the configured clients). A client can list, create, get,
  start, stop, delete and exec in only the sheds it owns; every other route is
  `403 FORBIDDEN`, another shed is `404 SHED_NOT_FOUND`, and a create outside its policy is
  `403 POLICY_VIOLATION`. Owned sheds get no server mounts unless the policy names some, the
  `isolated` network by default, never the credential bus, and never the server's `env_file`
  variables. A service certificate is never checked against the SSH allowlist and carries no
  SSH access. Remove a client and restart `serve` to revoke it. See the new [Orchestrated
  sheds guide](https://charliek.github.io/shed/guides/orchestrated-sheds/).
- **Server: `POST /api/sheds/{name}/exec`, a command over HTTPS.** For admins and for a
  service client on its own sheds. `argv` runs as given (no shell wrap) with optional `cwd`,
  `env`, base64 `stdin`, `timeout_seconds` and `max_output_bytes`; the response streams
  NDJSON `stdout`/`stderr` frames and a final `exit` frame (`124` with `timed_out` on a
  timeout; no `exit` frame means the result was lost). A stopped shed is
  `409 SHED_NOT_RUNNING` (exec never starts one). New `exec:` config block:
  `max_stdin_bytes` (1 MiB; at most 1 GiB), `max_timeout` (1h; at most `168h`) and
  `max_concurrent_per_shed` (8; at most 4096); a value above its bound fails config load,
  naming the key, the value and the bound. See [Configuration › HTTPS
  exec](https://charliek.github.io/shed/reference/configuration/#https-exec).
- **Server (Firecracker): the `isolated` network profile.** `shed create --network isolated`
  (or the API's `network` field) gives a shed the internet and nothing else: not the host,
  other sheds, RFC 1918, CGNAT/tailnet, link-local and metadata, multicast, and no IPv6, with
  anti-spoofing. shed-server enforces it with its own nftables tables (`bridge` and `inet
  shed_<name>`), which only add drops and leave the bridge and NAT rules alone; it rebuilds
  them at start and checks them every 30 s. New `network:` config block
  (`default_profile`, `allow_cidrs`) and `shed-server network teardown`. VZ answers
  `422 NETWORK_PROFILE_UNSUPPORTED` for anything but `open`. See [Security › Network
  profiles](https://charliek.github.io/shed/reference/security/#network-profiles).
- **Server and CLI: per-shed server mounts.** `shed create --mounts none|all|a,b` (the API's
  `mounts` field) picks which of the server's `mounts:` a shed gets; the choice is stored and
  honoured on every start, including an SSH auto-start.
- **Server: a `max_age` reaper and an audit log.** A service client's sheds are stopped and
  deleted once older than its `max_age`. `audit.jsonl` (next to `egress-audit.jsonl`, `0600`,
  rotated at 50 MiB) records every service-client request, every HTTPS exec (`argv[0]` and the
  argument count unless `audit.exec_argv: full`) and every reap. It is on whenever
  `auth.clients` is set, or with `audit.enabled: true`.
- **Server: `/api/info` `features`** now lists `http_exec`, `mount_selection`,
  `service_clients` (mtls with clients configured) and `network_profiles` (Firecracker). The
  CLI refuses `--mounts none|<names>` and `--network isolated` against a server that does not
  advertise them, before creating anything. New error codes: `SHED_NOT_RUNNING`,
  `EXEC_LIMIT`, `REQUEST_TOO_LARGE`, `POLICY_VIOLATION`, `INVALID_NETWORK_PROFILE`,
  `NETWORK_PROFILE_UNSUPPORTED`, `NETWORK_ENFORCEMENT_UNAVAILABLE`.
- **CLI: `shed list -v` gains `OWNER`, `MOUNTS` and `NETWORK` columns**; `-vv` gains
  `Owner:`, `Server Mounts:` and `Network:`, and `--json list` gains `owner`, `mounts` and
  `network_profile`.
- **Server: `state_dir`.** One directory for the server's SSH host key, TLS cert, mtls client
  CA and GitHub key cache (default unchanged: `/etc/shed` as root, `~/.shed` otherwise), so
  two servers can run on one host.
- **Development: `make test-netns-remote`** runs the `isolated` profile's nftables rules for
  real, as root inside throwaway network namespaces on the FC remote, and `PYTEST_ARGS`
  passes arguments to pytest in every `test-integration*` target.

- **Desktop: a log file.** The desktop app now writes its own lines, its embedded credential
  broker's and its `shed_*` diagnostics to `~/Library/Logs/ShedDesktop/shed-desktop.log`
  (macOS) or `~/.local/state/ai.stridelabs.shed-desktop/shed-desktop.log` (Linux,
  `$XDG_STATE_HOME` honoured), rotated at 5 MiB with three kept. `SHED_TAURI_LOG_FILE` moves
  it, `SHED_TAURI_LOG=debug` adds debug detail, and `identify` reports the path. The
  broker's connect, drop and rejection lines now name their server. (#414)
- **Desktop (craze): `/effort` in the `/` menu.** On a session whose model has an effort
  setting, a bare `/effort` opens the settings sheet and `/effort <level>` sets the effort
  directly (`/effort default` picks the model's default where craze says what it is). The row
  hides on a model without one. The phone gets it in its next release.
- **Desktop (craze): the settings sheet shows where a model switch lands.** On a native
  session, each other model in the list shows a dim `effort → <level>`: the effort a switch to
  it lands on. craze 0.2.0 now switches to the effort last used on that model.
- **Desktop (craze): resume a saved session.** The New craze session sheet gains a Resume
  half that lists the host's saved, not-running sessions, newest first. Resume reopens one
  and opens its transcript. It needs craze 0.2.0 or later on the host. A reopen can take a
  few minutes; a session craze can no longer reopen leaves the list with craze's reason.
- **Server: the `remote` backend (cloud VMs), experimental.** `default_backend: remote` runs
  each shed as its own Google Compute Engine VM, reached over SSH as a dedicated login user;
  clients keep the same API, CLI and SSH entry point. The lifecycle is asynchronous: a JSON
  create answers `201` with `status: "starting"`, sheds pass through `starting` and
  `stopping`, a shed carries a permanent `id` and a `status_reason`, and `/api/info` reports
  `backend: "remote"`, the `async_lifecycle` feature and `isolation: "topology"` (the
  `isolated` profile holds because the network gives a shed no route to another shed or the
  server). The CLI waits for start and stop to settle, and SSH to a stopped shed starts it.
  Limits (`max_running`, `max_sheds`) answer `503 SERVER_LIMIT_REACHED`; host directories,
  mounts, snapshots, reset, the image store and egress profiles answer `422` or `501
  FEATURE_UNSUPPORTED`. The config file names no project, zone or key: every value comes from
  an environment variable. Images are baked with `make gce-image`; the one-time cloud setup is
  printed by `scripts/remote/gce-setup.sh --print`. Not built yet: copying an agent into a VM
  (`agent_install` behaves as `never`). See the [Remote
  Backend reference](https://charliek.github.io/shed/reference/remote-backend/).
- **Deb: the unit reads an optional `/etc/shed/server.env`.** `EnvironmentFile=-/etc/shed/server.env`
  gives an installed remote-backend server the cloud settings its config names (#483). The
  package ships no such file and a server without one starts as before; keep it root-owned,
  mode 0600. See [Remote Backend › The variables on an installed server
  (deb)](https://charliek.github.io/shed/reference/remote-backend/#the-variables-on-an-installed-server-deb).
- **Remote backend: the server checks its cloud firewall.** It reads the environment's rule
  (`shed-<env>-ssh`) and the network's other ingress rules at start-up, once a minute, and
  before a create or start. While the rule is missing, altered, admits the wrong sources, or
  another rule reaches the sheds, `shed create` and `shed start` answer the new
  `503 FIREWALL_CHECK_FAILED` with what was expected and what was found; stop, delete, list and
  exec are unaffected and nothing is stopped or deleted. `remote.firewall.mode: static` now
  needs its expected sources: `source_ranges`, or `source_ranges_env` naming a variable
  (default `SHED_REMOTE_SOURCE_RANGES`) so the config file holds no address. **A remote server
  upgraded to this version does not start until one of them is set.** `mode: auto` is built:
  the server learns its public address from two agreeing `echo_urls` services and patches the
  rule's sources to that `/32`, under two extra roles that
  `gce-setup.sh --print --firewall-auto` prints. Each `echo_urls` entry must be on a different
  host. A static source range in private space needs `acknowledge_any: true`, a network or
  subnet in another project (a Shared VPC) is refused, and a create or start that reaches the
  cloud while the check fails is not sent: the shed is left in `error` or `stopped` with the new
  reason `firewall`.
- **Remote backend: stricter config, and an abandoned create is destroyed.** An unknown key
  anywhere under `remote:` now stops the load (a misspelt limit or firewall setting used to
  fall back to its default). A static source range in `198.18.0.0/15` or `192.0.0.0/24` needs
  `acknowledge_any: true`, auto mode never believes an address in those ranges or in
  `240.0.0.0/4`, and an `echo_urls` host name outside ASCII must be written in its punycode
  form. A VM still labelled `creating` 15 minutes after the cloud made it, with no record on
  the server (a lost `state_dir`, or a server that died mid-create), is destroyed by the
  start-up and periodic passes; before, it ran to its run limit and its disk stayed. Every
  shed VM is made with `enable-oslogin=FALSE`. A streamed create refused by the firewall check
  inside its job ends with `503 FIREWALL_CHECK_FAILED`, not a 500, and a service client's
  `FIREWALL_CHECK_FAILED` message no longer names the rule, its source ranges or the server's
  address.
- **Logs: URL credentials with shell punctuation are redacted.** A password holding a
  backslash, quote, backtick, brace, pipe, caret or angle bracket (`pa\$word` in a raw SSH
  command) ended the scan early and reached the server, agent and audit logs whole; so did a
  URL whose scheme the shell glues on (`"https"://`). Both are redacted now. In text with no
  white space, an `@` after a path-less URL's closing quote is hidden with it. A create whose
  `repo` URL does not parse gets a `400 INVALID_REPO_URL` that repeats none of the URL (the
  parser's error used to quote it, password included).
- **Remote backend: a failed read of the cloud never destroys or stops a VM.** A create or start
  resumed after a server restart reads its VM first. When that read failed, the create was
  failed and its VM queued for destruction (a finished shed included, if the restart came
  between the create's last two writes), and a start was failed and its running VM stopped. Such
  a shed now stays `starting` with the new reason `cloud_unreadable`, nothing is changed, and
  the periodic pass looks again; a delete ends it at any time. A resumed create also leaves a VM
  whose labels are another shed version's untouched, where it used to connect, clone and
  provision before it noticed, and a start that finds such labels is kept the same way, where it
  used to record the shed `stopped` while its VM might be running. A delete whose marker was
  written but could not be flushed to disk is acknowledged and carried out; it used to answer
  500 and destroy the VM two minutes later all the same. A streamed delete whose destroy failed
  is no longer reported as done when the server cannot read its delete markers; it ends in an
  error. A create or start that needs a new firewall check waits 10 s at most, the wait for a
  check already in progress included, and gives up at once when its client has gone.
- **Logs: three more ways a URL's credentials could reach a log are closed.** The second of
  two URLs with no white space between them (`["https://u:p@one","https://v:q@two"]`, as a
  JSON-encoded argv is written) kept its user and password in the exec log line and the audit
  record. Clone or hook output that stopped inside a URL, before its `@`, was logged as it
  stood; the server log now shows `scheme://REDACTED` for a URL still open where a stream
  ends, host included. And one 16 MiB write with no space or line break was copied whole
  before it was dropped; the redacting writer now holds 128 KiB at most.
- **Development: a remote-backend dev server and suite parameter.**
  `make dev-server-up-remote` (and `-down-`, `-restart-`, `-status-`, `-logs-remote`) runs the
  dev build with `default_backend: remote` beside an installed server, reading the cloud
  settings from a private env file. The env file also picks the firewall mode
  (`SHED_REMOTE_FIREWALL_MODE=auto` with `SHED_REMOTE_ECHO_URLS`; static otherwise). The
  integration suite gains an opt-in `remote` parameter
  (`SHED_REMOTE_SERVER`; `make test-integration-remote`, manual only, since every shed is a
  billed VM). See [Remote Backend
  Development](https://charliek.github.io/shed/development/remote-backend/).
- **Server: named users.** `auth.users.<name>` with `github` (keys pinned to the account id),
  optional `github_id`, `admin`, and hand-listed `keys` with a `label`, an optional `expires`
  and `script: true` for automation. Requires `mtls` and replaces `auth.ssh`'s key sources.
  Each user reaches only their own sheds and snapshots; an admin may also list, stop and delete
  anyone's but not enter them. Host directories, server mounts, `env_file`, images other than
  the default or an alias, the image store and prune are admin-only. Shed and snapshot records
  carry `user` (`shed list` gains a `USER` column, `--json` a `user` field). A server with no
  user list behaves as before. See the [Multi-user Server
  guide](https://charliek.github.io/shed/guides/multi-user-server/).
- **Server and CLI: `shed assign <shed> <user>`** (`POST /api/sheds/{name}/assign`, admin)
  gives a shed with no user to a user, and a one-time start-up step, recorded in
  `{state_dir}/users-upgrade.json`, gives every such shed to the only user when exactly one is
  listed. `409 SHED_ALREADY_ASSIGNED` and `409 SHED_HOST_RESOURCES` refuse the rest.
- **Server and CLI: `shed users refresh`** (`POST /api/users/refresh`, admin) fetches every
  GitHub login's keys now.
- **Server: users from an account service (`auth.directory`, `mtls` only, optional).** The
  server takes its users from a service that holds people and their SSH login keys, beside
  **local admins** in `auth.users` (at least one; admins with keys only, no GitHub login or
  script key), who log in whatever state the service is in. It enrols once, signs in with
  OAuth 2.0 client credentials and a JWT client assertion (an Ed25519 key made at
  enrolment), pulls the list every `refresh` (default `24h`; 15 minutes after a failure, or
  the service's `Retry-After` in seconds up to one hour), writes a kept copy
  (`{state_dir}/directory/users.json`) before using each list, and honours it for `trust`
  (default `72h`) while it cannot reach the service; when that ends only the local admins can
  log in and the kept copy is removed. Each entry is decoded alone: an entry with a bad
  name, a name or key listed twice, no usable key (a key's identity is its blob; `expires`
  is an RFC 3339 instant only), a local admin's name or key, or an `auth.clients` name is
  skipped and logged. A person added on the service logs in with no restart (their first SSH
  login, as `_bootstrap`, pulls the list: at most once a minute while pulls succeed, once per
  15 minutes while they fail, the login waiting at most 8 s; see the unknown-key rule below);
  a person removed loses their SSH connections at the next pull. Certificates issued before certificates named a user are refused, on such a
  server as on every other (see "Security"). See the [User Directory
  guide](https://charliek.github.io/shed/guides/user-directory/).
- **Server: `shed-server directory enroll [--name <name>]`** enrols the server with the
  service at `auth.directory.url`, once, writing `{state_dir}/directory/enrolment.json` (mode
  `0600`). It reads the one-time code from standard input only (a prompt that does not echo
  at a terminal), never waits for another run's lock, refuses a server already enrolled, and
  on a lost answer writes nothing and says how to recover. Its last line says what a server
  already running does: it reads the enrolment at its next attempt, at most 15 minutes later
  (until then only the local admins can log in, and a new person's first login starts no
  pull); a restart or `shed users refresh` reads it at once.
- **Server and CLI: `shed users status`** (`GET /api/users/status`, admin; refused to a script
  key) shows where a server's users come from (`config`, `directory` or `none`) and who they
  are, never their keys; on a directory server also the list's state, last good pull,
  version, trust time left, last error, next attempt, kept copy and skipped entries. On a
  directory server `shed users refresh` pulls the list now, prints the pull's row (the
  answer's new `directory` member), and exits 1 when the pull failed.
- **The directory contract, in this repository** (`tests/directory-contract/`), as the source
  of truth for both sides: an implementation copies `v1/` whole from a shed commit and checks
  it with `sha256sum -c MANIFEST.sha256`. Compared with the draft the first service was built
  to, version 1 has no `github` member (a reader ignores members it does not know), reads
  `Retry-After` as delta-seconds only, and writes down what the draft left open: the JSON
  checks every answer passes, how error codes are found, reading one byte past a size limit,
  `contract` as the integer 1, the `expires` grammar, and label uniqueness counting every key.
  Go tests hold shed's client to its fixtures, and an in-tree reference server
  (`make directory-ref`, loopback and plain HTTP only, for tests) to every recorded exchange.
  See [Directory Contract](https://charliek.github.io/shed/reference/directory-contract/).
- **Server, CLI and desktop: the credential source.** One machine answers each user's
  credential requests on a server: the first to connect, until moved. Each broker has a machine
  identity (`machine.json`, shown in the app's Preferences) and sends it as
  `X-Shed-Machine-Id` and `X-Shed-Machine-Name`. `shed source ls|status|use` and `GET
  /api/sources` / `POST /api/sources/use` show and move it; the desktop's Preferences show
  the source per server with a **Use this machine** button. Another machine shows `not-source`
  and names the source; a second process with the same id shows `duplicate`; both keep
  retrying. `GET /api/info` lists `source_binding`. See [Credential
  Source](https://charliek.github.io/shed/extensions/source-binding/).
- **Desktop: the signing check, `ssh.allow_users` and `ssh.offer_keys`.** A
  machine signs an SSH login only for a username in `ssh.allow_users` (default `git`) with an
  offered key, and an SSH signature only in the namespace `git`, before any approval prompt.
  `ssh.offer_keys` (fingerprints or key lines) limits the keys sheds can list and use. Every
  refusal is audited (`SIGN_REFUSED` with its class), and status gains an `ssh` block. See [SSH
  Agent › What the machine
  signs](https://charliek.github.io/shed/extensions/ssh-agent/#what-the-machine-signs).
- **Remote backend: an additive `shed_user` instance label** (no label schema change), from
  which a VM adopted at start-up takes its user.
- **SSH: limits on connections that have not authenticated, in every auth mode.** A
  connection that has not authenticated 120 seconds after it was accepted is closed. At most
  100 connections may be unauthenticated at once, and at most 10 of them from one address
  (an IPv4 address, or an IPv6 /64); loopback counts like any other address, so a proxy on the
  same host gets no exemption. A connection beyond either is closed at once. New log lines:
  `SSH: closed a connection from <host:port> that did not authenticate within 120 seconds`,
  `SSH: refusing connections from <address>: ...` and `SSH: refusing new connections: ...`
  (each at most once a minute), and `SSH auth failed: remote=<host:port> user=<name>
  keys=<n>`, once for each connection that offered a key and closed without proving one
  (`keys=` counts the public-key offers the server examined on it). Point fail2ban at the
  failed, grace and per-address refusal lines, never at `SSH auth DENIED`, which a person
  whose agent offers several keys draws before one logs in. The values are fixed. See [Security › Facing
  the internet](https://charliek.github.io/shed/reference/security/#facing-the-internet).
- **Directory server: what an unknown SSH key can start.** A key the server's list does not
  hold makes it pull the list early only under two login names. As `_bootstrap` (`shed server
  add`): at most once a minute (15 minutes while pulls fail, none inside a `Retry-After`), as
  before; the login that takes that slot is let in as soon as its key is known (from its own
  pull or any other), and if its key is still unknown it is now refused when its 8-second wait
  ends, never earlier, so a refused `shed server add` whose login took the slot takes 8 seconds
  to fail (one that did not is refused at once). As the name of a shed that exists on the
  server: the login is refused at once, without waiting for the server's check of the name,
  which runs off the login path; the server then pulls in the background on a slot of its own,
  at most once every 5 minutes (15 while pulls fail), and a retry seconds later gets in. Under
  any other name an unknown key starts nothing: a name no shed on the server has (such as
  `root` or `ubuntu`, unless a shed has that name) or one that cannot be a shed name; before,
  any valid shed name could pull once a minute. For a key that stays unknown, how long the
  answer takes does not show whether a guessed name is a shed, except while pulls fail, while
  a `Retry-After` is pending, or when that shed name's own pull fails (see the security
  reference). If the account service
  is slow, a new key's logins are refused until a pull has brought it, and a later attempt then
  succeeds. New log lines: `directory: shed-name key <fp> for an existing shed: pulling the list
  in the background (at most once every 5 minutes while pulls succeed, once every 15 minutes
  while they fail)`, and at most once an hour `directory: in the last hour <n> unknown keys
  were offered as a name that is no shed here and <m> as an existing shed's name (<p> asked for
  a pull, ...)`. The first-login line states its rates the same way: `directory: unknown key
  <fp>: pulling the list (at most once a minute while pulls succeed, once every 15 minutes
  while they fail)` (it said `once every 15m0s`). A
  server with GitHub logins (`auth.users`) keeps its rule. See [Security › A new
  person](https://charliek.github.io/shed/reference/security/#a-new-person).
- **The directory contract, version 1, text change** (no wire, fixture or key change): an
  unknown key's login waits at most 8 seconds (it said 20); the two pull rates above, each a
  bound across the whole client; and who is listed, and whether as an admin, may differ from
  one requesting server to another, with a user whose access on a server depends on a
  restriction that server has not declared left out. An account service built from the
  contract copies `tests/directory-contract/v1/` again (its manifest line for `CONTRACT.md`
  changed).
- **Directory server: the sign-in names its scope.** The token request now carries
  `scope=directory:read`, once, so the server no longer asks for every scope the account
  service has, and a scope the service adds later is never requested. The contract already
  allows the parameter, and two new exchanges hold a service to it (below). An account
  service must accept it: one that answers `400 invalid_scope` fails every refresh (logged as
  `directory: pull failed: token: refused (HTTP 400) "invalid_scope"`, the list held staying
  in force until its trust time ends), and the server does not retry without the scope. A token answer whose `scope` lists
  more than `directory:read` is still accepted, as the contract says.
- **The directory contract, version 1, two new exchanges** (no wire change; no existing
  fixture changes): `token-scope-directory-read`, a token request that names
  `scope=directory:read`, the request every server now sends, answered as `token-ok` is; and
  `token-scope-unknown`, a request naming a scope the server lacks, answered `400
  invalid_scope`, after which the same assertion is accepted, as it was not spent. Before
  them, no exchange sent a scope or held a service to `invalid_scope`, so a service could
  pass every exchange and still refuse every 0.10.0 server. `CONTRACT.md`'s list of exchanges
  names them. An account service built from the contract copies
  `tests/directory-contract/v1/` again (the manifest gains the two files, and its line for
  `CONTRACT.md` changed) and runs the two new exchanges.
- **CLI: a server entry is held to its user.** An mtls entry records the user its
  certificates name (`user` in `config.yaml`), set at `shed server add`, at `shed server update
  --refetch`, or by a re-enrolment when it has none; a certificate for the implicit user of a
  server with no user list neither sets nor clears it. When a re-enrolment is issued a
  certificate for another user (`ssh` offered a key that belongs to someone else), the command
  fails, naming both users, and nothing is written or used; `shed server update NAME
  --refetch --allow-user-change` makes the change. `shed server list` shows STATUS `refused`
  for an entry the CLI refuses and prints why once to stderr. The roost provider presents a
  stored certificate under the same rule. The rule is about what a process takes up: a process
  never takes up a certificate for a user the entry does not record when it checks, but a
  certificate it already holds stays in use until its next re-enrolment or until the
  certificate ends, whichever is first, even after another process changed the entry with
  `--allow-user-change`; at that re-enrolment it stops. After changing an entry's user,
  restart long-running `shed` commands and tunnel daemons; until then they continue as the
  previous user for at most the certificate's life. A tunnel daemon reads the entry at every
  re-enrolment and never takes up a user the entry does not record.
- **CLI: who a server entry is.** `shed server add` against an mtls server prints the user
  the entry is held to after the enrol line (`  User: pat`, or `  User: (implicit)` for a
  server with no user list). `shed server list` gains a `USER` column, worked out from local
  files with no request and writing nothing: the user the entry records; for one that records
  none, `(implicit)` when its stored certificate is the implicit user's, else `-` (also for a
  plain-HTTP entry, a control-token entry that records no user, and a hand-edited `user`
  that is not a valid user name, which is never printed). An entry whose server goes back to
  issuing control tokens keeps, and shows, the user it recorded. A certificate's own name is never shown for an entry that
  does not record it: such an entry shows `-` and STATUS `refused`. In JSON, both commands
  gain `user` (the recorded user name, omitted when there is none) and `user_implicit`
  (`true` when the stored certificate is the implicit user's); the text's `(implicit)` and
  `-` never appear there. Scripts that split the text table by column position see the new
  column before `STATUS`; the JSON is unchanged apart from the new members.
- **CLI: an entry's own SSH key, `identity_file`.** `shed server add --identity-file <path>`
  and `shed server update <name> --identity-file <path>` (on its own, or with `--refetch`,
  which then enrols with the new key; `""` clears it) set the key an entry uses, so a second
  entry for the same server, held to another user (a local admin on a backup key), needs no
  second host name. With it set, three things hold, each checked at defined points (when a
  stored certificate is loaded, when an enrolment is checked, and when it is adopted), not
  continuously. (1) The entry's API identity is that key and no other: every enrolment (the
  add, `--refetch`, each renewal, a tunnel daemon's) compares the SSH key the server wrote
  into the issued certificate with the identity file's public key, and when they differ
  nothing is stored or used and the command fails, saying ssh authenticated with a different
  key and why; a renewal is adopted only while the entry still names the same file and the
  same key is in it (another command's `--identity-file`, or a key replaced at the same path,
  while ssh ran: nothing is written or recorded, and what the process held is no longer
  used); a control token names no key, so one a server older than 0.10.0 issues is refused,
  and an entry that still holds one is refused before any request (`--refetch` fixes it). A
  stored certificate is held to the same rule wherever it is loaded for use: one made for
  another key (stored before the field was set or changed) is never presented, and the entry
  enrols again with its key on the next command, so `--identity-file` without `--refetch`
  takes effect then. An identity file that cannot be used refuses the entry everywhere
  (before any request, with or without a stored certificate; a tunnel that meets it at a
  renewal stops using what it held; `shed ssh-config` and the roost provider report it as a
  refusal). (2) The CLI's own ssh for the entry never rides a connection another key opened:
  every ssh it runs for the entry (the enrolment, `console`, `exec`, `attach`, `sync`) carries
  `-o ControlMaster=no -o ControlPath=none`, and the roost transport keeps its own shared
  connection, keyed by the file and the key in it. (3) ssh offers that key first and no
  agent-only key: `-i <path> -o IdentitiesOnly=yes`. The limits: ssh still offers, after it,
  the `IdentityFile` lines your own ssh config names for that host (OpenSSH cannot be told to
  ignore them); (1) refuses a certificate made for one of them, and for shell access the docs
  say to keep no other `IdentityFile` for that host. The stanzas `shed ssh-config` and `shed
  attach` write carry the same four options; in an ssh config the first value wins, so an
  earlier stanza of your own for the host decides for another program that connects through
  the alias ((2) is a promise about the ssh the CLI runs). An alias defined in a file your ssh
  config pulls in with `Include` is not seen by the check below. `shed attach` rewrites a
  roost alias it wrote whose stanza differs, and stops, changing nothing, when an alias of
  that name is one you wrote by hand anywhere outside shed's managed block (even with a
  managed copy too), or a stanza in the block that is not entirely shed's (a line shed does
  not write, such as a comment, an `Include` or a `ProxyJump`; a `Host` line naming other
  hosts; a `Match` or indented `Host` line after it; a second stanza for the alias). `shed
  ssh-config --install` has one more reason to write the managed block again: for such an
  entry, a stanza (the qualified roost alias included) whose identity lines differ, or an
  alias the block holds twice (`changed` in `--json`). As for an addition or a removal, the
  block is then regenerated whole, so lines edited by hand inside it are not kept; an entry
  without the field is compared by name only, as before. Both commands find the block by its
  marker lines only (a line that is exactly the marker), so marker text inside a comment or a
  quoted value earlier in the file is no longer taken for the block's start (it could
  corrupt the file before), and both refuse, changing nothing, a file whose marker lines do
  not frame exactly one block. The path is
  stored absolute (`~` expanded); one rule holds for the flag and a hand-edited `config.yaml`:
  not absolute, not valid UTF-8, whitespace at either end, or any of NUL, CR, LF, `"`, `\`,
  `#`, `%`, `$` is refused. The file is checked at each use (opened without blocking, a
  regular file only), and its public key must be learnable without a passphrase (an
  OpenSSH-format key, or a `.pub` beside it), so a key that cannot be used fails the command
  before ssh runs; it is read while the CLI holds its config lock, so a key on a stalled
  network filesystem stalls the command. A tunnel whose key file is absent when it renews (a
  key on removable media) stops accepting new connections and must be started again once the
  key is back. A refetch that races another process's `--identity-file` is refused with
  nothing saved, and an add or a refetch whose key file is replaced while it runs saves
  nothing. JSON results gain `identity_file` (`shed --json server list` included). The
  stanzas `shed ssh-config --install` and `shed attach` wrote are not rewritten when the key
  is changed or cleared: after a change run `shed ssh-config --install` again (and `shed
  attach` rewrites its alias at its next run); after clearing it, run `shed ssh-config
  --uninstall`, then `shed ssh-config --install`, and attach again. Without the field every
  argv and stanza is as before.
- **Desktop: an entry's own SSH key, `identity_file`.** The app and its credential broker
  read the field the CLI writes,
  with the CLI's value rule. Every `ssh` they run for the entry passes the key (`-i <path> -o
  IdentitiesOnly=yes -o ControlMaster=no -o ControlPath=none`, byte for byte the CLI's argv,
  or the same four lines in the stanza a roost connection reads); the file is checked each
  time they build an `ssh` command for the entry or open a tunnel or command runner for it,
  and one that is missing, or a value the rule refuses, is a typed refusal naming the entry
  and that `ssh` does not run (a connection an open tunnel makes later, a local command that
  only closes a shared connection, and a terminal running a command built earlier are not
  checked again); a stored `control_token` or `credentials_token` is never sent for such an
  entry. An entry the app or the broker cannot read exactly is refused, never read as "no
  key" (see the `config.yaml` item under Changed). Unlike the CLI, the app does not
  check that a certificate was made for the entry's key: what bounds who it acts as is the
  entry's `user`. Restart the app after changing an entry's `identity_file`. See [Desktop
  configuration](https://charliek.github.io/shed/desktop/configuration/#the-ssh-key-an-entry-uses).
- **Development:** `SHED_DEV_USERS=itest` starts the dev servers with the suite's user list;
  the suite gains `test_users.py`, `test_users_upgrade.py` and `test_source_pin.py`, with
  `SHED_ITEST_USERS` and `SHED_ITEST_USERS_DIR`.
- **Development: `make test-integration-directory`** (Linux only) builds `bin/` and the
  reference server, then runs the suite's one self-managed module, which starts its own
  reference server and a private `shed-server` on loopback for each case and never touches an
  installed or dev server. The module skips under every other target with a message naming
  this one. Not in CI; its fixture unit tests run in `make test-integration-units`.
- **Audit log: a person's entry into a service client's shed.** Each time a person (an
  admin, or the one user of a server with no user list) enters a client's shed over SSH, a new
  `ssh` line records it: a shell, a command (`shed exec`, `shed attach`), sftp or scp, and
  each connection forwarded with `ssh -L`. It names the person (`kind: user`, with the key's
  fingerprint as `subject`), the peer's `remote` address, the `shed`, its `owner` and the
  `channel` (`shell`, `exec`, `sftp` or `tunnel`, with `port` for a tunnel), never the
  command. Each tunnel a person opens into a client's shed through the HTTPS Connect API (what
  `shed tunnels` uses) writes a new `connect` line: the person as for an HTTPS exec (with the
  certificate's `subject` and `serial`), `remote`, `shed`, `owner` and `port`; neither line
  carries a request id or anything else the caller sent. Each is written once the entry has
  happened (the command was handed to the shed's agent, where it may still fail to start, or
  the connection or tunnel is open), so a refused attempt, or one that failed before it reached
  the agent, writes none; nor does a person's own shed, or `_bootstrap`. A shed whose owner or
  user changes between the check of an entry and the entry itself (during a wake included) is
  refused as not found. When the server stops, it refuses new `ssh` and `connect` entries into
  a client's sheds first (logging `Closing entry gates...` before every server's shutdown
  line), then waits for the entries it has admitted to write their lines before it closes the
  log. A person's HTTPS exec is not covered by that: its `exec.end` line is written when the
  exec ends, so one still running at the 30-second shutdown bound leaves none. Starting,
  stopping, deleting or resetting a client's shed, a snapshot of it, its egress rules, reading
  its egress decisions, its sessions or its record are not recorded yet. Before, such an entry
  left only server-log lines. See [Configuration › Audit
  log](https://charliek.github.io/shed/reference/configuration/#audit-log).
- **API: `/api/info` reports the exec limits.** A new `exec` member, with the new feature
  token `exec_limits` (always advertised, beside `http_exec`), gives the limits an HTTPS exec
  request is refused above (`max_stdin_bytes`, `max_timeout_seconds`, `max_output_bytes`,
  `max_concurrent_per_shed`, `max_argv_elements`, `max_env_keys`, `max_argv_env_bytes`) and
  the defaults a request that sets none gets (`default_timeout_seconds`,
  `default_output_bytes`). They are read from the same values the exec route enforces, the
  configured `exec:` settings included, and are the same for every caller, service clients
  included, so an orchestrator can size its requests instead of learning a limit from a
  refusal. A client that ignores unknown members is unaffected. See [API › GET
  /api/info](https://charliek.github.io/shed/reference/api/#get-apiinfo).
- **API: one shed record on every backend.** Every shed record, on every route that returns
  one (list, get, create and its stream's `complete` event, start, stop, assign, reset, the
  egress set and off routes, and `GET /api/overview`), now carries `isolation`: `none`,
  `firewall` (an `isolated` shed held by the server host's firewall, Firecracker) or
  `topology` (an `isolated` shed held by the network, remote). It fails closed: an
  `isolated` shed on a backend that cannot hold isolation reports `none`, never the
  profile's name. `network_profile` is unchanged beside it. Records also carry `arch`
  (`amd64` or `arm64`): the host's on Firecracker and VZ, the size's on remote (stored at
  create, or, when a lost record is rebuilt, the architecture the cloud reports for the VM's
  boot disk; when the cloud reports none, the one the configured sizes give its machine type,
  only if they all agree, else none; a remote shed created before this reports none). A remote record now always carries `"mounts": {"mode": "selected"}`,
  so `shed list` shows `none` for its mounts where it showed `-`. `GET /api/info` gains
  `guest_arch` (the host's on Firecracker and VZ; on remote the one `arch` every size shares,
  omitted when they mix) and the always-advertised feature token `uniform_shed_record`.
  `isolation` and a local `arch` are computed when the record is reported; nothing stored
  changes. `shed --json list` carries `isolation` and `arch` as `shed --json create` does.
  A client that ignores unknown members is unaffected. See [API › GET
  /api/sheds](https://charliek.github.io/shed/reference/api/#get-apisheds).

### Changed

- **Images: the `extensions` and `full` images bake craze 0.2.0** (0.9.0 baked 0.1.0), and
  shed's CI tests against it. See
  [craze's changelog](https://github.com/charliek/craze/blob/main/CHANGELOG.md) for what changed
  in craze itself, including that a model switch on a native session now lands on the effort
  last used on that model. A machine with its own craze needs it upgraded and its running hub
  ended; see the [upgrade guide's craze
  section](https://charliek.github.io/shed/upgrades/v0.9.0-to-v0.10.0/#craze).
- **Desktop (craze): a remote host's hub is reached with `craze bridge --hub --no-start`.**
  The connections the desktop makes on its own attach only to a hub that is already running,
  so they can never start a hub on a remote shed, and the race this leaves behind is gone.
  A host with craze older than 0.2.0 falls back to the earlier probe-then-bridge path, race
  included, until craze is updated there.
- **Build: Go 1.27 and dependency updates.** chi v5.5.0, `golang.org/x/{crypto,net,sys,sync,term}`,
  `mdlayher/vsock` v1.4.0, `creack/pty` v1.1.24, logrus v1.10.2, go-containerregistry v0.22.1,
  and cel-go v0.33.2 under its new module path `cel.dev/cel-go`; golangci-lint 2.15.0.
  `hugelgupf/p9` stays on v0.3.0 (v0.5.1 gives a file a new QID on every lookup).
  go-containerregistry v0.22 dropped Go's bound on registry redirects; shed restores it
  (at most 10) on pulls and pushes.
- **Server: a cancelled exec closes the guest connection at once**, on every exec path (SSH
  sessions included), so a guest that stops reading cannot hold a timed-out or abandoned
  command's request open.
- **Development: `make test-integration-dev-fc` is FC-only.** It sets `SHED_VZ_SERVER` and
  `SHED_VZ_DEV_SERVER` empty, so its `[vz]` cases skip instead of reaching the `my-server`
  entry (which can name a production server), and an empty server name never falls back to
  the client's default server. The FC dev config gains an `itest` image alias
  (`shed-fc-base:v0.9.0`) for the exec and service-client tests.
- **Server: a changed user list no longer abandons an unfinished one-time upgrade step; the
  server does not start.** While the step that gives sheds and snapshots with no user to the
  only configured user has begun and not finished (`{state_dir}/users-upgrade.json` names
  that user as pending), a start whose `auth.users` no longer holds that user alone (beside
  `auth.directory`, the local admins; the account service's list never counts, in force or
  not) stops before it opens a backend, a store or a listener, and before it gives anything
  away or records anything. Its error names the user and the two ways forward: put that user
  back as the only one and start again until the log says the step is `done and recorded`,
  or start once with the new `shed-server serve --abandon-user-upgrade`, which abandons the
  step as every start did before (nothing more given away, the step recorded as done, the
  same log line). The flag is refused at a start with no such step, so it cannot stay on a
  service's command line. A start with no user list still removes the marker. The start-up
  log says, while the step is unfinished, that the server does not start with other users.
- **CLI, SDK and desktop: a refused SSH key names each cause, not an allowlist.** `shed server
  add` and `shed server update --refetch` now fail with `the server refused every SSH key ssh
  offered for _bootstrap@<host>: none of them is a user's key there, or the right key has a
  passphrase and is not in your agent (shed runs ssh with BatchMode=yes: ssh-add it), or the
  server's user list is not in force and only its local admins can log in`, and say that a
  key listed moments ago can be refused once (try again in a minute); an entry with
  `identity_file` is refused naming that key. The bootstrap error the CLI's renewals and the
  desktop's broker report (Go `sdk/bootstrap.ErrNoSSHIdentities`, the Rust
  `BootstrapError::NoSshIdentities`, the same text in both) now reads `sdk/bootstrap: the
  server refused every key ssh offered (no key ssh can reach, …; not a user's key; a
  passphrase key not in the agent; or the server's user list not in force. …)`. Neither names
  `auth.ssh` settings any more, which a server that takes its users from an account service
  does not have. `shed server add --help` and the CLI reference say that a `~/.ssh/config`
  alias whose `HostName` points elsewhere enrols over SSH and then fails at the API: use the
  real name with `--identity-file`.
- **CLI: an entry name that cannot be pasted is never put in a suggested command.** The
  refusals that suggest `shed server update <name> …` (a stored certificate that names no
  user or another user, a certificate for another user, a restore that failed, a tunnel that
  cannot record its user, a stored token on an entry with its own key) quote the name for the
  shell when it holds a shell metacharacter, and give the advice in words, with the name
  escaped and no command line, when it holds a control character or any non-ASCII
  character, or starts with `-`; the desktop follows the same rule. Nothing else read from
  `config.yaml`, a certificate or a server goes into a suggested command: the refusal of a
  certificate for another user now suggests `--identity-file /path/to/key` and names the
  user whose key it means in the sentence. `shed tunnels start` names a shed in its `-t`
  advice the same way. `shed ssh-config --install` and `--uninstall` list entry and alias
  names escaped, and print `ssh <alias>` only for an alias of the shape shed generates
  (letters, digits, `.`, `_`, `-`). The ssh words a refused key's error ends with are shown
  escaped (a line break as `\n`), in the CLI and the desktop alike.
- **`serve` stops its other servers when one fails.** When a listener fails (a port another
  process holds, for example), `serve` now logs `Server error: …` as before and then stops
  the max_age reaper and shuts its other servers down as on a signal, before it exits with the
  error; before, it exited at once. On both paths every listener is now shut down together
  (before, one after another, so a request that never ends, such as the egress stream, kept
  the SSH listener open for the whole 30-second bound), and the audit log is closed last.
- **The credential bus is routed by user.** A machine receives only its user's sheds'
  requests, and only that user's source may answer them. The server mints its own id for
  each request, an answer that matches no pending request is refused in every mode (open
  mode delivered it by shed name), and a request held for a machine is never handed to another.
  Respond can answer `413 REQUEST_TOO_LARGE`, `429 TOO_MANY_RESPONSES` and `503
  RESPONSE_NOT_DELIVERED` (with `Retry-After`). A second subscriber now gets `403
  SOURCE_NOT_BOUND`, or `409 SOURCE_DUPLICATE_STREAM` from the same machine; `409
  NAMESPACE_ALREADY_REGISTERED` is gone. A subscription stream that cannot be written for 15 s
  is closed.
- **GitHub keys are read by account id** from `api.github.com/user/<id>/keys`, after the login
  is pinned to its numeric id in `{state_dir}/github_pins.json`. When GitHub is unreachable
  the last known keys stay and no new key is accepted.
- **SSH: `SSH auth allowed` is logged when a key is proven, not when it is offered**, once per
  login and in every mode: a key a client only asks about, and never signs with, is no longer
  logged as allowed. Every `SSH auth` line now carries the peer's address, `remote=<host:port>`
  (after `fingerprint=`, or after `user=` on the attempt-cap line, which names no key). Log
  scrapers and fail2ban filters that match these lines need updating. See [Security › The SSH
  auth log](https://charliek.github.io/shed/reference/security/#the-ssh-auth-log).
- **SSH picks the shed by the username that authenticated**, in every channel type: a client
  that changed username between authentication requests could have its port forwards routed by
  the first one. An empty username gets the unknown-shed answer.
- **API: a path whose `{name}` is not a valid shed name answers `404 SHED_NOT_FOUND`** before
  any other check, on every `/api/sheds/{name}` and `/api/egress/{name}` route.
- **Egress history and the live stream are filtered by user and by shed incarnation**: a shed
  recreated under an earlier name no longer shows the earlier shed's records.
- **Desktop: the credential broker's bus and egress stream follow a redirect only to the
  server's own origin**, and an answer the server refused is audited as `undelivered`. The
  egress stream used to follow a redirect to any `https` URL, with its credential, to any
  host that held the pinned certificate.
- **Audit log: callers by kind.** A person's line no longer reads `{"kind":"admin",
  "subject":…}` for everyone who is not a service client: it is `{"kind":"user","user":"pat",
  "admin":true,"script":false,"subject":…,"serial":…}`, with the user's name, whether they are
  an admin, whether they used a script key, the key's fingerprint as `subject` and the client
  certificate's serial. The one user of a server with no user list is `implicit: true` with
  no `user`; in `open` mode an HTTPS line (`exec.end`, `connect`) has no `subject` or
  `serial`, while an `ssh` line still carries the key's fingerprint as `subject`. A `reap` line gains
  `"identity":{"kind":"system"}`. A service client's identity is unchanged. There is no alias
  for the old kind: a filter on `kind == "admin"` matches nothing written after the upgrade,
  and rotated files keep the old shape. See [Configuration › Audit
  log](https://charliek.github.io/shed/reference/configuration/#audit-log).
- **Desktop: a server entry is held to one user.** The app's control
  credential and the broker's own certificate are used only when they name the entry's
  `user` (recorded by the CLI) or the implicit user; with no `user`, the first named user is
  held (by the broker only once it has stored that certificate). A `user` that is not a plain
  user name is never read as no user. A certificate for another named user, or one that names no user (a shed-server older
  than 0.10.0), is refused: nothing is stored, the held credential stays, and the message
  (the host error, and the broker's last error in `broker.status`) names both users and the
  fix. While a refusal lasts, the app's control requests and the credential broker each ask
  the server for a certificate again only after a wait (1 s, doubling to 30 s, measured on a
  monotonic clock), however many requests arrive meanwhile: before, the broker enrolled again
  for every credential request it answered while its held certificate was near expiry or had
  been rejected, and the server issued the other user's certificate each time. A request with
  nothing the server would accept is not sent, by the control path or by the credential
  broker (its subscription, its answers and its egress stream): it fails at once with the
  refusal alone. A still-valid certificate for the entry's user keeps being used; one that
  has expired meanwhile is not presented, and the entry stays held to its user. The broker
  logs that it presents a certificate at WARN once per refusal, then at DEBUG. Once the server
  issues a certificate for the entry's user again, each path uses it at its first attempt
  after its wait, with no restart (the control path's when the dashboard next polls, so about
  35 seconds at most). A change to `config.yaml` resets the broker's wait for a server whose
  entry changed, not the control path's, so restart the app after fixing the entry. The
  refusal suggests `--identity-file /path/to/key`, as the CLI
  does. A stored broker certificate that fails the same check is not presented and the broker
  enrols again. Restart the app after an entry's user changes; run `shed server update <name>
  --refetch` once so `config.yaml` records the user. See [Desktop
  configuration](https://charliek.github.io/shed/desktop/configuration/#the-user-an-entry-is-held-to).
- **Desktop: the app reads `config.yaml` as the shed CLI writes it, and refuses the rest by
  name.** Every entry the CLI's save path writes with ordinary values is read with the host,
  ports, user and `identity_file` the CLI reads (a fixture written by the CLI's own save
  function holds this). Values are read as YAML reads them, so two shapes change meaning: a
  value with a `#` and no space before it (`host: mini#2`, `identity_file:
  /home/pat/.ssh/id#work`) is now the whole value, where the app used to cut it at the `#`; and
  a value that is literally `null` or `~` (`user: null`) is now no value, where the app used to
  read the text. Double-quoted escapes such as `\t` are decoded, `''` in a single-quoted value
  is one `'`, a `#` inside quotes is text, and a quoted key is decoded the same way. An entry
  named with a colon (`prod:blue`, `10.0.0.5:8443`) is read under its name, a byte-order mark
  is skipped, and only the first YAML document is read. The app reads a server entry only when
  every line in it is a plain `key: value`: an entry with any other line (an explicit `? key`,
  a `{…}` mapping, a tag, an anchor, a merge key, a block scalar, a continued value, a repeated
  key, a list, a line indented with a tab) or a null `host` is listed and refused with a
  reason, never read with defaults, so an entry the app used to read in part (a `user:` list, a
  `host:` value continued on the next line) is now refused whole, and a null `host` no longer
  falls back to the entry's name. The app reads no part of a file that holds a raw CR outside a
  CRLF line ending, NEL, U+2028 or U+2029 (the broker refuses such a file too), that has
  `servers:` twice, or whose `servers:` is in flow form or has a tag or an anchor; the log says
  why. Not read, by design: a name the CLI writes as an explicit `? key` (over 128 bytes), and
  a value written as a multi-line block or with a `!!binary` tag; each refuses its entry. A
  hand-edited file in YAML forms the CLI never writes may be refused by the app while the CLI
  accepts it. These refusals are the app's own: for an entry it refuses, the dashboard and its
  control requests send nothing. The credential broker reads the file with a full YAML parser:
  it serves an entry in a shape that parser reads as the CLI does (a `{…}` mapping, an explicit
  `? key`), and refuses the key and the user of one it cannot read so (a merge key, a tagged
  key, a tagged, anchored or multi-line `user` or `identity_file`), never reading it as "no
  key" or "no user". **Add machine** writes every value double-quoted unless it is a plain
  token (so `&a other.example` is written as `"&a other.example"` and read back as that text by
  any YAML reader), and refuses a host or user holding a control character, a line break or a
  character YAML does not allow in a file (U+FFFE, U+FFFF). See [How the app reads the
  file](https://charliek.github.io/shed/desktop/configuration/#how-the-app-reads-the-file).
- **Development: both parallel dev servers and the integration suite run `mtls`.**
- **CLI: every client-certificate write for an entry is one transaction** (a re-enrolment, an
  add, a refetch) under that server's credential lock, deciding against the entry as
  `config.yaml` holds it at that moment: two processes that enrol one entry for different
  users cannot both win, and a refetch does not overwrite another process's
  `--allow-user-change`. The loser writes nothing and fails. A command killed between writing
  the certificate and saving `config.yaml` leaves an entry the CLI refuses (nothing is sent)
  until `shed server update NAME --refetch`; a save whose old certificate cannot be put back
  fails the command, naming that refetch. A re-enrolment that would record an entry's first
  user is used only once `config.yaml` records it: if the save fails, the command fails and
  says why. A re-enrolment that cannot read the entry under its lock fails closed, and an
  expired certificate the CLI kept after a refused re-enrolment is never sent.
- **Server (Linux): `shed-server` is ordered after the host's network-online check.** The
  deb's unit and the one `shed-server install` writes now order after, and want,
  `network-online.target` (they ordered after `network.target`). A host with no such check
  enabled, or whose check times out, still starts the server. A server that takes its users from an account service
  pulls the list at start-up, and a remote-backend server calls its cloud provider; started
  before the network was online, a directory server with no kept copy failed its first pull
  and ran with only its local admins until the next attempt, 15 minutes later. See the
  upgrade notes above for an edited deb unit and a unit `shed-server install` wrote.
- **Desktop: the broker's state directory is `<state>/broker/`**, and its override is
  `SHED_BROKER_STATE_DIR`. Nothing is migrated: the 0.10.0 app is a new machine to every
  server (see Upgrade notes).
- **Desktop: launch at login is on by default.** The first launch of the 0.10.0 app turns it
  on once, saving that it did so in `prefs.json` first (`login_item_defaulted`); a launch
  that cannot save it turns nothing on. Switched off in Preferences › General, it stays off.
  A debug build outside the UI test harness never turns it on. Preferences › Credential
  broker says that credentials are answered only while the app runs, beside the switch.
- **Desktop and server: the broker's client kind is `broker`.** The app's broker enrols with
  the bootstrap client kind `broker`, with no alias, and the app's own audit entries carry
  `"source":"broker"`. The kind is bookkeeping: a server older than 0.10.0 records a kind it
  does not know as empty and still issues the certificate.
- **Server, CLI and images: messages name the desktop app.** The credential bus's `403
  SOURCE_MACHINE_ID_REQUIRED` now says to install the current shed desktop app and names the
  two machine headers, with no version, and so does its log line. `shed source` and the
  in-shed credential helpers (the SSH agent, the AWS proxy, the Docker credential helper)
  name the desktop app as the credential broker; the helpers' text reaches a shed with the
  next image.

### Removed

- **Desktop: the Swift macOS app's sources.** The Tauri app has been the shipped macOS client
  since 0.9.0; the retired Swift app (`desktop/Sources`, its tests, `Package.swift`), the
  `shed-core-ffi` UniFFI crate that bridged the Rust core to it, its build/smoke scripts and
  its CI job are gone ([#364](https://github.com/charliek/shed/issues/364)). Nothing a user
  installs changes: the Tauri mac app keeps the bundle id, Sparkle feed and EdDSA key, so
  pre-0.9.0 installs still update in place. The Swift app's iTerm2 and Warp terminal presets
  have no Tauri equivalent yet ([#449](https://github.com/charliek/shed/issues/449),
  [#450](https://github.com/charliek/shed/issues/450)).
- **Development: `make -C desktop` targets for the Swift app** (`core`, `bundle`, `dmg`,
  `e2e-ci`, `e2e-swift`, `m0-gates`, `smoke*`, swift-format). `build`, `test`, `lint`, `fmt`,
  `e2e` and `run` now alias the Tauri and Rust-core targets, and the shedtest harness no
  longer takes `--target`. CI's `swift` job is replaced by `core-mac` (the Rust core's tests
  and clippy on macOS).
- **Docs: the upgrade guides before v0.8.2 → v0.9.0.** Links to them, including the server's
  config-error messages, now point at their copies in the
  [v0.9.0 tag](https://github.com/charliek/shed/tree/v0.9.0/docs/upgrades).
- **Server: `auth.mode: token`, its spelling `secure`, and `allow_insecure_exposure`.** The
  server's bearer-token code is gone: it never issues or reads a bearer token. The CLI and
  the desktop app keep their client-side token code.
- **Docs: the "Upgrading to mTLS" page.** Its copy at the
  [v0.9.0 tag](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/token-to-mtls.md)
  stays; what is still true moved to [Security › Enrollment over
  SSH](https://charliek.github.io/shed/reference/security/#enrollment-over-ssh). The status
  CLI page is gone too: the `shed-ext status` command it described does not exist.
- **Development: `SHED_DEV_AUTH_MODE`** and `render-dev-config.sh`'s `--mtls` flag.
- **Server: the `credentials:` key, the old name of `mounts:`.** A `server.yaml` that still
  has it fails to load (`config key "credentials" was renamed to "mounts"; rename it`), at
  start and in `config-validate`; it used to be read when `mounts:` was absent. Rename the
  key: the entries keep their shape.
- **CLI: the HTTPS re-pin of an entry with no SSH port.** `shed server update NAME
  --refetch` on such an entry (written before mtls, or edited by hand) used to re-read the
  TLS certificate over HTTPS; it now dials nothing and says to add the server again: `shed
  server remove NAME`, then `shed server add HOST --name NAME`.
- **Desktop: the IPC op `rc.launch`**, the alias for `roost.launch` kept for 0.9.x scripts. It
  now answers `unknown_op`. Launch in a shed with `roost.launch` and `target:
  roost:HOST/SHED`. The app's own launch dialog is unchanged.
- **Desktop: the `desktop:` block of `extensions.yaml`** (`enabled`, `socket_path`,
  `timeout_ms`), which was ignored with a log warning nobody saw. A config that has one
  now fails to load: the broker does not start and Preferences › Credential broker shows
  ``the `desktop:` block was removed; delete it (a `desktop.timeout_ms` becomes
  `approval_timeout` with a unit: 30000 ms is `approval_timeout: 30s`)``. Delete the block.
- **Desktop: the broker modes.** The app always runs its own broker: the Preferences mode
  setting, the IPC operations `broker.mode` and `broker.set_mode`, the `identify` reply's
  `broker_mode` and the mode fields of `broker.status` are gone. A stored mode choice in
  `prefs.json` is ignored. The "agent upgrade required" error (the IPC failure kind
  `agent_upgrade_required`) is gone with the daemon it named.

### Retired

- **`shed-host-agent`.** The desktop app (macOS and Linux) is the only credential broker and
  runs it in its own process. The `shed-host-agent` formula is removed from the Homebrew tap
  with this release, and its Linux tarballs end at v0.9.0; their release assets stay where they are but are
  unsupported. A 0.10.0 server refuses every released `shed-host-agent`. Uninstall it: see
  the [upgrade
  guide](https://charliek.github.io/shed/upgrades/v0.9.0-to-v0.10.0/#remove-the-old-credential-daemon).
  A machine with no desktop app running has no broker. The Automatic mode's missing fallback
  ([#411](https://github.com/charliek/shed/issues/411)) ends with the daemon.

### Fixed

- **CLI: `shed server update <name> --refetch` keeps the HTTPS port you chose.** An entry
  added with `--https-port` (a server reached through a port mapping) had its `api_url`
  rebuilt from the port the server reports, so after a refetch it pointed at another port.
  The refetch now verifies the entry's own endpoint first and keeps it when it answers. Only
  when it cannot be reached (a refused connection, a timeout, a TLS handshake the pin does
  not pass), the reported port is tried; the entry moves to it only if that one answers, and
  the refetch says so (`  HTTPS port changed from … to …`; `previous_api_url` in `--json`).
  An answer from the entry's own endpoint (a 401, a 403, a redirect, a 5xx, a body that does
  not decode) is no sign of a moved port: the refetch fails there, naming the endpoint and
  the status, and saves nothing. If neither endpoint answers, the refetch names both and
  saves nothing. Limits: a stored `api_url` with a path that fails is not retried without
  the path, and an `/api/info` answer that decodes but is empty still verifies.
- **CLI: no request to a server's API follows a redirect (security).** Every command's API
  client, the tunnel's probe and the roost provider's inventory now treat a 3xx as the
  answer and report it as an error naming the status, so a credential is never sent on to
  the URL a redirect names; before, an endpoint holding the pinned certificate could pass a
  bearer token on to a plain-`http` URL. shed-server's API answers no request with a
  redirect, so nothing that works today changes. The desktop app's own client (the dashboard
  and its control requests) follows none either: it used to follow a redirect to any `https`
  URL, and with a pinned server it presented its client certificate to any host holding the
  pinned certificate. The credential broker's bus and egress stream follow a redirect only
  within the server's own origin.
- **CLI: a shed name from a server never reaches `~/.ssh/config` unchecked (security).**
  `shed ssh-config` (printed, `--install`) and `shed attach` wrote each shed's name from the
  server's list into a `Host` and a `User` line as it came, so a hostile server could add
  lines (a `ProxyCommand`) to the managed block. A shed whose name is not a shed name is now
  skipped, with one warning line naming it escaped, and the other sheds are written; the ssh
  config writer itself refuses any stanza whose alias, user, host name, port or paths could
  change what it says, and writes nothing then; the host name must be a literal host name
  or address (no `%` token, shell syntax, `=` or leading `-`), and the `UserKnownHostsFile`
  path is written quoted (a home directory with a space was read as two files) and held to
  the rule the `IdentityFile` path has. An error answer from a
  server (a JSON request's or an event stream's), a create's progress lines and warnings, a
  shed's status and status reason, and a server's name are shown with their control
  characters escaped, as other server text is.
- **Server: a graceful stop logs each step once.** `Shutting down SSH server...` was written
  twice.
- **Desktop: a cloud shed that is stopping shows `stopping`, and a shed's reason shows beside
  its status.** The shared core now decodes the remote backend's `stopping` status (it read
  `unknown`) and a shed's `status_reason`. The Sheds pane shows the reason the way `shed list`
  does (`stopped (capacity)`, `starting (no_pin)`), and a starting or stopping shed shows the
  busy spinner with no Start or Delete button until it settles. A status the app does not know
  still reads `unknown`.
- **Desktop (craze): stopping a session no longer freezes its transcript panel.** craze 0.2.0
  removes a stopping session from its list before the session's last events arrive. The
  desktop used to close the lane at once, leaving a panel with no "ended" banner, a live
  composer, and a `no_lane` error on the next action. A lane now keeps its own connection for
  up to 10 s after its row leaves. Its last events land, and then it ends with its reason
  (`session_closed`, or `session_gone` / `hub_gone` when nothing final arrived). The ended
  panel stays readable, and its composer is disabled. Closing a craze session's tab no longer
  ends its transcript: the session runs on in its host.
- **Desktop: while the agent is working, the `/` menu opens on the first command you can run
  now**, not on one that has to wait for the turn, so Enter right after `/` no longer refuses.
  The phone gets the same rule from the shared core in its next release.
- **Desktop: opening, closing or reading a tab on a machine no longer tears down that machine's
  shared SSH connection when roost refuses the request** (for example, a tab that was already
  closed), and when the connection itself failed because no roost session is running there,
  the error now says so and how to start one, instead of "the roost connection closed before
  the reply". (#407, #351)
- **Desktop: the roost-session consent card names the agents roost wires hooks into from the
  same list the app sends**, in the right order. (#362)
- **Desktop (craze): a session's model and mode settings come back when its settings support
  drops out and returns**, instead of the settings sheet staying empty until a reconnect.
- **macOS (VZ): VZ sheds no longer stop on `brew services restart shed`.** vfkit now runs in
  its own process group, so launchd no longer kills it with the server. The restart that
  applies this release still stops running sheds once. The brew service now waits up to 35 s for a
  graceful server exit (`stop_timeout`), which requires Homebrew 6.0.13 or later. (#409)
- **Images: the base stage of both images now pre-creates `~/.local` (`bin`, `share`,
  `state`), `~/.config` and `~/.cache` owned by `shed`.** Defense in depth for #410, so a mount
  or tool under those paths never leaves a root-owned parent. Applies to newly built images,
  from the next image release.
- **CLI: the first command after a token-mode server restart no longer fails.** `shed start`,
  `shed create`, `shed image pull`, `shed image push`, `shed snapshot create` and the prune
  commands now re-mint and retry once on an expired or invalid credential, as the other
  commands already did, instead of surfacing the 401. (#412)
- **Server (Firecracker): stopping or deleting a running shed with writable host mounts is no
  longer held up by its 9P mounts.** A stop took 25–30 s (and raced the CLI's 30 s timeout); it
  now takes about `stop_timeout` (10 s). A delete took about 25 s; it now takes well under a
  second. Each 9P mount server now closes only after the VM
  is gone, force-closes its connections instead of waiting 5 s for the guest to hang up, and
  closes in parallel with the shed's other mounts. The shutdown hook and the pre-stop sync run
  before any mount closes, a failed start or a VM that exited unexpectedly no longer leaks 9P
  listeners, and a `shed-server` restart no longer waits 5 s per mount. On both backends, a
  client disconnect during `shed stop` no longer turns the graceful stop into a force-kill.
  `shed delete` now refuses, and keeps the shed's resources, if its VM survives SIGKILL; retry
  the delete once the VM is gone. A graceful Firecracker stop still ends in a force-kill at
  `stop_timeout`: the guest kernel cannot receive the Ctrl-Alt-Del it is sent, which is tracked
  separately. (#284)
- **Server (VZ and Firecracker): directories a mount needs under the shed user's home are now
  created as `shed`, not root.** A server mount nested below the home directory (e.g.
  `~/.local/share/opencode`, `~/.config/gh`) used to leave `~/.local`, `~/.local/share` or
  `~/.config` owned by root, so `roost-session` could not start — breaking `shed attach` and
  Connect Host — and anything writing under `~/.local` or `~/.config` failed on `base` and
  `extensions` sheds. Existing sheds are repaired on their next `shed start`. (#410)
- **CLI: `shed delete`, `reset`, `snapshot delete`, `image rm`, `image prune` and `system prune` no
  longer report success when nobody answered.** When stdin is not a terminal and the confirmation
  prompt gets no answer (EOF, for example under `</dev/null`), the command now exits 1 with an
  error naming `--force` and sends no mutating request, instead of printing `Cancelled.` and
  exiting 0. A piped `y` still works. `shed tunnels start` without `--replace` now refuses
  `/dev/null` as stdin too. (#109)
- **Server: a startup stalled on the filesystem now names the path.** `shed-server` reads
  each state directory before starting the backend (`Checking state directories: …`), and a
  startup step that waits on the filesystem logs a line naming the path after 10 s, then every
  minute. On macOS the line points at the permission prompt for an external drive and at Full
  Disk Access, and a directory macOS has denied gets its own warning. A store that hangs on a
  read now holds startup at that line, instead of the server reaching `ready` while the resume
  of running sheds hangs silently. (#304)
- **Server (deb): `/etc/shed/server.yaml` is no longer a dpkg conffile, so an upgrade never
  prompts about it.** An edited config made dpkg prompt whenever a release changed the
  packaged template, and an unattended `apt-get -y` upgrade then failed with `end of file on
  stdin at conffile prompt`, leaving the package unconfigured. The template now ships at
  `/usr/share/shed/server.yaml.default`: a fresh install copies it to `/etc/shed/server.yaml`,
  upgrades never touch the file, and purge deletes it. A host stuck by that failure recovers
  by installing this release. Rolling back to 0.9.0 or earlier needs
  `-o Dpkg::Options::=--force-confold` to keep an edited config without a prompt. (#109)
- **macOS (brew): an external-drive permission now survives upgrades.** The formula installs
  `shed-server` inside a Developer ID signed `ShedServer.app` under
  `$(brew --prefix)/opt/shed/libexec`, and `bin/shed-server`
  is a symlink into it. macOS keys the grant on the bundle ID and signature, not on the Cellar
  path that changes every version. The brew service command is unchanged. macOS asks one more
  time on the first start after this upgrade, because the identity changed; after that,
  upgrades don't ask again. (#304)
- **Firecracker and VZ: reading a shed whose VM had died could save that stale record over a
  shed deleted and recreated under the same name in the meantime.** The save is now made under
  the shed's lock, and only for the same shed.
- **VZ: on a case-insensitive volume, a differently cased name in an API path reached the shed
  stored under the lowercase name** (access checks still applied).
- **Docs: the Connect API's status for a stopped shed** is `503 SHED_NOT_RUNNING` on
  Firecracker and VZ and `409` on the remote backend, and `default_backend` lists `remote`.
- **Docs: the remote backend's JSON create has no single time bound.** The reference said
  the reply always comes within 25 s; the firewall check (up to 10 s, when its last result is
  stale), the image lookup (10 s) and the wait for the cloud (15 s) each have a bound, and the
  reply can take longer than their sum. Give it a minute or more. The statuses table now
  lists `unreachable` and `host_key` among the reasons a failed start leaves a shed
  `stopped` with. See [Remote backend › Calls and
  statuses](https://charliek.github.io/shed/reference/remote-backend/#calls-and-statuses).

### Security

- **The machine no longer signs whatever a shed hands it.** Code in a shed could obtain a
  signature that logged in to any SSH server as any username with the user's key, the shed
  server's own `_bootstrap` channel included. A username beginning with `_` is now always
  refused.
- **A shed's credential requests no longer reach every subscriber.** Any allowed key could
  subscribe to the bus and receive every shed's requests, and two machines raced to answer.
- **A GitHub login renamed away, or deleted and registered again, no longer contributes the
  newcomer's keys.**
- **`auth: {Mode: mtls}` and other re-cased keys no longer leave a server open.**
- **A shed named `git` can no longer be opened by the signature machines give out for git.**
- **Script keys** cannot take a `credentials` certificate or use the bus, and **expired keys**
  are refused at the SSH and TLS handshakes and on every request.
- **A client certificate that names no user is refused on every server.** Only a server
  older than 0.10.0 issues one. It used to be accepted by its key alone until it expired
  (`auth.token_ttl`, 24 hours by default), except on a server with `auth.directory`. Now
  it is refused at the TLS handshake, or with `401` on a connection already open; a 0.9.x
  CLI or app enrols again by itself, and so does the mobile app, which builds on the same
  core as the desktop app; `shed server update NAME --refetch` does it by hand. A service client's certificate (`auth.clients`) is told apart by its shape
  and is not affected.
- **A GitHub login's key cache from before logins were pinned is no longer read.** Until a
  login's first good fetch from `api.github.com` pins it, the login has no keys, even when
  GitHub is unreachable. A server whose only keys are GitHub logins does not start at its
  first 0.10.0 start while GitHub cannot be reached: the refusal names the two ways out (let
  it reach `api.github.com` and start it again, or give it a key that does not come from
  GitHub: with `auth.users` a key under that user's `keys`, without one
  `auth.ssh.authorized_keys`). Allow `api.github.com` before upgrading, or add such a key.

## v0.10.0 — 2026-11-20

Tagged, not released. The release job lints with its own pinned golangci-lint, which was
older than CI's and could not read the module's Go version, so the job stopped before it
built anything. Only the tag's images were published (`shed-build-tools:v0.10.0` and the VZ
and Firecracker rootfs images); there is no GitHub release, formula, deb or desktop app for
it. v0.10.1 is the same code with the release job's pin corrected: install that.

- The release job's golangci-lint pin now equals CI's, and `make check-tool-pins` (run by
  `make check` and CI's pins job) keeps the linter and goreleaser pins equal in `.mise.toml`,
  `ci.yml` and `publish-images.yaml`.

## v0.9.0 — 2026-10-10

**Ships:** server, host-agent, desktop

v0.9.0 makes the Tauri app the macOS desktop client, adds craze as the desktop's agent lane
beside opencode, moves `shed attach` and `shed sessions` onto roost, and retires the
remote-control (RC) hub. The server no longer drops running sheds' credential channels on a
restart, and the `extensions` image now carries `roost-session` and `craze`.

> **Firecracker hosts: upgrading from 0.8.x stops every running shed once.** The 0.8.x
> `shed-server` that the apt upgrade restarts is the old binary, and it takes its Firecracker
> VMs down with it. This includes unattended upgrades. Stop your sheds first (`shed stop`), or
> `shed start` them afterwards. From 0.9.0 on, a `shed-server` restart or upgrade leaves
> running VMs alone.
>
> Read the [v0.8.2 to v0.9.0 upgrade guide](https://charliek.github.io/shed/upgrades/v0.8.2-to-v0.9.0/)
> before upgrading. It covers the macOS app swap, craze and roost on your hosts, and rollback.

### Desktop

- **Tauri is now the default macOS client, so every roost feature since 0.8.2 reaches
  everyone.** The release workflow's two mutually exclusive mac jobs (Swift on a stable tag,
  Tauri on a prerelease) collapse into one Tauri job that runs on every tag shape. A Mac
  running Swift 0.8.x should get a normal Sparkle prompt and update **in place** into the
  Tauri build (same bundle id, same EdDSA key, same appcast feed, all three verified), and
  gain everything Swift never had: the machines tab, the roost bootstrap, and agent lanes
  (opencode and craze). **This is the first release to run that path.** The two-release
  rehearsal was skipped deliberately, so if Sparkle reports a failed update, install the DMG
  by hand from the releases page and file an issue. Matching identity and key make the swap
  possible; they do not prove it.
  **Preferences do not migrate.** Swift stores them in `UserDefaults`, Tauri reads
  `prefs.json`, so terminal, approvals, policy and launch-at-login all start from Tauri's
  defaults after the update. Swift's sources stay buildable (their removal is filed as
  [#364](https://github.com/charliek/shed/issues/364)); only its release job retired. A
  prerelease tag still lands on the beta channel. Rolling back by reinstalling the Swift
  0.8.1 DMG **re-offers 0.9.0 on the next check**, because it reads the same feed with the
  same key.
- **craze is the desktop's agent lane.** craze, one per-machine hub in front of every cursor,
  grok, gx and native session, replaces the per-agent integrations; opencode and Claude stay
  roost tabs.
  - **The source:** the Tauri app runs one per host. It is eager on this machine, where it
    joins the running hub or, when none is running yet, starts one in the app's own session.
    It is attach-only on every `machines:` entry and running shed, where a find-only
    `craze providers --hub --json` probe runs every 30 s while no hub is there, and only an
    explicit create or Open in terminal starts one. (A hub that exits between the probe
    finding it and the app attaching can be restarted by that attach.) craze is found through craze's published
    binary-finding ladder (`~/.local/bin` first), with the ladder's own directories put on the
    PATH craze runs with, so the hub can find agents an SSH exec's PATH would hide.
  - **Rows:** a craze session is a row of its own (provider, model, what it is doing, and
    needs-you with the first ask's summary). A roost tab craze owns folds into it while the
    hub feed is live.
  - **Create:** a sheet per machine lists craze's providers in craze's order, with a
    not-ready one dimmed (craze's reason and fix, not selectable), recent directories or an
    absolute path, and an optional first prompt. There is no model, effort or permission mode
    in the sheet. The request id is reused only while the outcome is unknown, so a lost
    answer never makes a second session. Opening the sheet on a dormant remote machine is the
    explicit action that starts that machine's hub. **Open in terminal** runs `craze attach`
    in a roost tab.
  - **The transcript** resumes silently from its cursor after a dropped connection (a
    "reconnecting" banner, no reseed) and reseeds only when craze refuses the cursor.
    Permission, question and plan approvals come from craze's ask registry, a sub-agent's
    included. Cancel, Interject and Stop appear where the session's capabilities offer them,
    and a verb whose answer was lost is `outcome_unknown` and never resent.
  - **Settings:** a chip in the transcript header (`<model> · <effort> · fast`) opens one
    sheet for the model, its options and the mode, applied at once. An option is bound to the
    model on screen, so a model changed underneath is refused ("the model changed; try
    again"), and a change whose answer was lost shows "not confirmed" until the session
    restates its settings.
  - On a Mac, a hub first started over SSH cannot start cursor (a craze limitation); the
    sheet dims it with craze's fix.

  See [Agent lanes](https://charliek.github.io/shed/desktop/agent-lanes/).
- After a lost create answer, the desktop's craze create sheet keeps the request id across a
  re-read and a failed retry, so Try again can't start a second session while the first one
  runs.
- A running shed whose craze has no hub yet offers New craze session on its Sheds row and in
  New session, and says so when its craze is too old.
- The desktop stops its ssh forwards, bridges and connection masters when it quits, on
  SIGTERM/SIGINT/SIGHUP, and on macOS quit or logout. craze sessions keep running.
- The Hosts badge no longer flickers to 0 after a refresh.
- A launched tab takes the dialog's display name; a launch with a first prompt or permission
  mode is refused instead of silently ignored.
- **Run a command in a tab.** The desktop's launch dialog gains a **Run a command** mode
  beside **An agent**: a roost tab running the command line as typed, split on ASCII
  whitespace with no shell and no quoting. It is how an agent's own TUI starts with flags of
  your choosing (`codex --model x`). A blank command is refused, never read as a plain shell.
- **The desktop can put `roost-session` on a shed or machine that doesn't have one yet.** It
  composes roost's own install and start steps over the target's own SSH (probe, preview,
  bootstrap, launch). After a Start it performs itself, it wires the target's agent hooks, so
  a shed's agent rows carry roost-sourced activity instead of liveness only. The wiring is
  re-sent on every watcher reconnect for targets the app bootstrapped this run, and a host
  the app only watches gets none. A subscribe whose session id disagrees with the one
  `session.identify` returned now triggers an immediate resync. See
  [roost-session hosts](https://charliek.github.io/shed/extensions/roost-session-hosts/) for
  the source ladder, the exact (narrow) rollback promise, the PATH warning, and `shed reset`
  handling.
- **Sheds are roost hosts in the desktop.** A running shed's roost rows appear in the Agents
  pane, and `roost.launch` opens a tab on any roost host.
- **A stable desktop release refuses to ship an unsigned Mac build, and the release page
  carries the curated release notes.**

### Roost

- **shed speaks roost's session protocol 6** (roost v0.0.20 was the first published release to
  speak it; shed pins v0.0.21). **Protocol 5 retired the lease:** `session.connect`, the refusals that went with
  it, and the driver/observer split of an event stream are gone, `session.set_agent_hooks` is
  open to every same-UID client, and `SessionIdentify` drops `features`, so the generation
  number is the whole negotiation. **Protocol 6 turns `session.set_agent_hooks` into a pure
  raise:** shed sends its five wireable agent names (`claude, codex, cursor, grok, opencode`)
  and the host unions them into its own hook set. There is no narrowing direction left on this
  wire, and an agent name the host doesn't recognize comes back as skipped with reason
  `"unknown"`. Removing a hook is a deliberate local act on the host (`roostctl agent
  uninstall`). Go's `internal/roostprovider` mirrors the same generation, which is why this
  also ships with `server`.
  **A host speaking an older protocol is refused by name, and its running session is never
  stopped.** That covers a host the desktop bootstrapped earlier
  (protocol 4), a host on protocol 5, and a `roost-session` from any roost release before
  v0.0.20 (v0.0.19 speaks protocol 2). A running old daemon shows
  as a report with no button. To recover, stop it with `roostctl session stop` on that target
  (`roost-session` has no stop command, and a host shed bootstrapped may lack `roostctl`:
  install roost's first), then reconnect: the stopped, incompatible binary gets an Update
  button, with its consent step. Installing roost-session from roost's release assets
  now works against a fresh Linux target straight from roost's GitHub release,
  checksum-verified against its published `.sha256`.
- **`shed attach` starts a shed's stopped `roost-session` itself, and wires its agent hooks
  when it does** (#383, #387). When roost reports a reachable shed with no session running,
  `shed attach` runs `roost-session start` over the shed's own SSH connection instead of
  ending at the "has no roost-session" message. It prints `starting roost-session on
  shed-<name>…`, is bounded at 60 seconds, is attempted at most once per attach, and is gated
  by a post-start `session.identify` (a session speaking another protocol is a hard error
  naming both versions, never a retry). A shed with no `roost-session` *installed* keeps the
  old message byte for byte. After a start it performed or accepted (another client winning
  the start race) and only then, the attach raises shed's agent-hook set on that shed
  (recorded as `"shed-cli"` in the shed's `~/.config/roost/agent-hooks.json`), so a shed
  first reached from a terminal shows agent rows without the desktop ever bootstrapping it.
  It prints one line naming what was wired, skipped or failed; a failure, or no answer within
  15 seconds, is a `warning:` line and never fails the attach. An attach that finds the
  session already running raises nothing, so a hook set narrowed by hand is not re-widened on
  every attach. See [`shed attach`](https://charliek.github.io/shed/reference/cli/#shed-attach).
- **`shed attach` and `shed sessions` are roost-native, with tmux as the unchanged floor.**
  With a local roost app running, `shed attach <shed>` opens the shed as a roost tab instead
  of a tmux session. With no local roost app, `--tmux`, or `SHED_ATTACH=tmux`, both commands
  run byte-for-byte as before. `-S/--session` names the roost **tab title** on the roost
  path. `shed sessions` lists a shed's roost tabs above its tmux rows (the shed list comes
  from the server, so a shed used entirely through roost still shows up). `sessions kill`
  closes a roost tab when exactly one match exists and refuses, naming `--tab`/`--tmux`,
  when several tabs, or a tab and a tmux session, collide on one title. Known trade-offs:
  renaming a roost tab defeats reuse and opens a new one; two concurrent attaches can race a
  duplicate saved host; nothing removes the `Host shed-<name>` ssh alias or the saved roost
  host on `shed delete`. See [`shed attach`](https://charliek.github.io/shed/reference/cli/#shed-attach)
  and [`shed sessions`](https://charliek.github.io/shed/reference/cli/#shed-sessions).
- **`shed roost-provider` puts kickoff in roost's own palette.** `shed roost-provider
  list|activate` implements roost's dynamic provider contract: `list` enumerates running
  sheds and `machines:` entries with no SSH; `activate` probes the chosen host over one SSH
  round trip plus roost's own client-bridge wire and opens a tab running `claude` or
  `opencode` under `bash -lc` in an absolute working directory (every other agent starts
  through craze). Every expected non-actionable state (not installed, not running, protocol
  mismatch, unreachable, no local `ssh`, no agents found) exits zero with an explanatory menu row.
  `shed roost-provider --install [--dry-run] [--uninstall]` writes the launcher script roost
  discovers, to `<dir>/providers/shed` where `<dir>` is the parent of a non-empty
  `$ROOST_CONFIG` else `$HOME/.config/roost` (roost does not consult `$XDG_CONFIG_HOME`, so
  neither does this). See
  [`docs/extensions/roost-provider.md`](https://charliek.github.io/shed/extensions/roost-provider/).
- The desktop no longer polls roost: it subscribes to roost's event stream and pushes a
  snapshot only when a row actually changes. `SHED_ROOST_POLL_MS` is gone.

### Server and images

- **`shed-server` restarts no longer leave a running shed's credential channel broken**
  (#315). The host only ever dials the guest, so a restart, which every brew/apt upgrade
  performs, left every already-running shed silently credential-broken: `shed list` still
  said `running` and `shed exec` still worked, but SSH-agent/AWS/Docker credential requests
  failed, reading as an auth problem. Both backends now walk their running instances at
  startup (in a goroutine, so boot never waits on it) and resume each one's message channel,
  deliberately just the channel: no mounts, no provisioning, no hooks. It is gated on a
  stricter liveness check than a bare PID match (the process family and its command line must
  name *this* instance), so a recycled PID can never resurrect a dead record. Upgrading past
  this release needs no `shed stop && shed start` dance; older servers still do.
- **Stopping `shed-server` no longer kills every running Firecracker shed** (#372). The
  firecracker-go-sdk forwards INT/QUIT/TERM/HUP/ABRT to each VMM child unless
  `ForwardSignals` is an empty, non-nil slice, and the systemd unit carried no `KillMode`, so
  one `systemctl restart shed-server` took down every shed on the host, while the same command
  on VZ left vfkit untouched. The VM config now sets `ForwardSignals: []os.Signal{}` and the
  unit gains `KillMode=process`. The surviving VMMs are re-attached by the startup resume walk
  above; if the server can't come back, they stay alive and unmanaged until it does. The
  egress helper is unaffected. **The 0.8.x to 0.9.0 upgrade itself still stops Firecracker
  sheds once**, because the binary being stopped is the old one (see the warning above).
- **The `extensions` rootfs image bakes `/usr/bin/roost-session`, the standalone headless
  roost daemon (roost v0.0.21, session protocol 6), from its GitHub release asset.** No
  headless deb exists, and the GUI deb would pull about 45 X11/Wayland packages. The version
  and per-architecture sha256 digests are pinned in-tree and checked with `sha256sum -c` plus
  a build-time `identify` assert. `make check-roost-pin` keeps both Dockerfiles' pin in
  lockstep with `RELEASE_PIN`/`LATEST_KNOWN_RELEASE` in
  `crates/shed-core/src/roost/bootstrap/source.rs`. No systemd unit is enabled; the CLI, the
  desktop app and the phone app start it on first contact.
- **The `extensions` rootfs image bakes `/usr/bin/craze`, craze v0.1.0, from its GitHub
  release asset.** It is folded into the same `RUN` as the roost-session bake, so the layer
  count is unchanged: `craze_linux_{amd64,arm64}.tar.gz` is fetched, its sha256 checked
  against an in-tree digest (never fetched; a `.sha256` from the same mutable release proves
  transport, not provenance), and `craze --version` asserted to equal the pinned version at
  build time. `make check-craze-pin` keeps both Dockerfiles' `CRAZE_VERSION` and digest pairs
  in lockstep with `craze-pin.env`. No systemd unit is enabled. craze is the agent-lane CLI
  the desktop and phone drive; the desktop's create sheet starts a remote hub.
- The `extensions` and `full` images install `strix` (a TUI for staging and reviewing diffs)
  and `prox` (a process manager with an HTTP API and TUI) from the stridelabs apt repo, in
  place of the retired `shed-ext-rc` (about +32.6 MiB over a base that already carries
  `strix`'s `git` dependency).

### Retired

- **The remote-control (RC) hub is retired, end to end.** The guest binary (`shed-ext-rc` is
  no longer baked into the images), the server surface (the `rc-enrich`/`rc-events`/
  `rc-proxy` feature tokens and `rc_capabilities` off `/api/overview` and `/api/info`, and
  the RC routes), the hub half of the desktop's Agents pane, the Rust RC engine, and the
  host-agent's RC hub role are removed. `shed-host-agent rc-hub` is now a tombstone that
  names the retirement, and a host-agent config that still carries `rc_hub:` loads unchanged,
  with the key ignored. The roost half of the Agents pane remains. A shed row's `state` is
  pure **liveness** (`ready` while its roost tab exists). The claude, codex and cursor
  RC lanes went with the hub; roost now derives their status.
- **`shed create --wait` (shipped in 0.8.2, part of the RC surface) is removed** with the hub.
- **`shed plan` and the Remote-Control flag set on `shed attach` are removed, not rebased**
  (`--kind/--name/--slug/--workdir/--prompt/--prompt-file/--edit/--plan/--plan-edit/
  --permission-mode/--skip/--detach`). Handing a plan to a shed is now `shed attach` for the
  tab, then the agent inside it. [#371](https://github.com/charliek/shed/issues/371) tracks
  the one capability with no successor yet.
- **The `shed-machine-rc` component is retired.** The Go `shed-machine-rc` shipped through
  0.8.2; `cmd/shed-machine-rc`, its release config and its wiring are deleted, and
  `update-version.sh`/`release-plan.sh` reject the `machine-rc` token. The 0.8.2 brew and apt
  artifacts are not withdrawn but are unsupported, and stay frozen at 0.8.2. The surviving
  machine-side daemon is `shed-host-agent`; see the upgrade guide for the uninstall step.
- **shed's codex, cursor, gx and grok kinds are retired.** A roost tab running one of those
  agents directly is a **plain row**: its raw kind, roost's activity and directory, no typed
  input, no lane. `RcKind::Craze` names a craze-owned tab. The `shed roost-provider` palette
  and the desktop's launch dialog offer `claude` and `opencode`; every other agent starts
  through craze.
- **Retired before release, so nothing to migrate from 0.8.2:** the gx lane (craze replaces
  it), the host-agent's RC hub (it never shipped), roost's observer event stream and `session.driver_changed` (gone with
  protocol 5), the `rc.list` union of hub and roost rows, the
  `{mode: "auto"}` hook-wiring call (protocol 6 replaced it), and `sx` (never published).

### Agent lanes (developer-facing)

- **The lane contract splits into a machine-level source and a session-scoped lane.**
  `shed_core::lane::AgentLane` was server-scoped with static capabilities and a `create` no
  client called. It is now an `AgentSource` (`subscribe` to the session list as
  `SourceEvent`s, `create_options`, `create`, `open`) and the session-scoped `AgentLane` it
  opens: no verb takes an id, and `settings`/`set`/`stop` join the verbs with no default
  bodies. Capabilities ride the stream (`LaneEvent::Capabilities`, and `Settings` when they
  say so) instead of a getter. `LaneEvent::Stale` is a non-terminal transport loss that a
  silent resume clears, so a client reopens a lane only once it has ended (`Down`), and a
  source's outage is the non-terminal `SourceEvent::Offline`. `Publisher<T>` is the one
  bounded channel for both levels, and `lane::conformance` (behind `test-support`) checks
  every adapter's streams. On the desktop's socket every `lane.*` op now takes `kind`,
  `lane.open` answers `{session}`, and capabilities and settings are read from
  `lane.messages`; `lane.stop`, `lane.settings` and `lane.set` are new.
- **A live opencode transcript from a machine row** (`charliek/shed#320`).
  `shed_core::lane` is the agent-lane contract, DTOs plus an `AgentLane` trait for "a coding
  agent with sessions, a transcript and approvals", one adapter per agent.
  `crates/shed-opencode` drives the same local HTTP server opencode's own TUI is already
  running (never a sidecar), replaying and streaming its transcript over the legacy
  `GET /event` feed and answering permission/question approvals. Reconnects are bracketed by
  `Reset` … `Ready`, so a client's view never shows a half-seeded transcript. A machine row
  whose roost tab reports a `server_url` gets a Transcript panel, reached directly when the
  machine is local or through a shared `ssh -N -L` forward otherwise. Two sessions in one
  directory never see each other's rows; a child session's approvals surface (attributed to
  it) while its own transcript never renders. **Limits:** no interject (every send joins the
  session's own runner); no resume-from-cursor (every reconnect refolds history from the
  top); no credential source for a password-protected opencode server, which answers `401`
  and surfaces as an inline "unauthorized" error. See
  [Agent lanes](https://charliek.github.io/shed/desktop/agent-lanes/).
- **The contract keeps what building the gx lane taught it:** the corrections numbered in
  the `shed_core::lane` module doc, the silent resume a cursor-capable adapter is allowed,
  and the refusal to guess an ambiguous decision. A real permission can offer five options,
  two of them `allow_once`, so the panel renders every offered option under the agent's own
  label and answers with its exact id (`LaneAnswer::Choice`) for every adapter. The Tauri
  backend dispatches lanes by kind (`Arc<dyn AgentLane>`; an unrecognized kind answers
  `unsupported_lane`).
- **The client channel is bounded, and overflow becomes a reseed** (`charliek/shed#342`). A
  lane subscription's frame channel was unbounded, so a client that stopped draining (a
  phone backgrounded mid-session) let a watcher's backlog grow without limit. It is now
  bounded at 1,024 frames, with the overflow policy in `shed_core::lane::LanePublisher`: a
  full channel drops the frame and answers `Lagged`, and the generation ends at the first
  dropped frame and reseeds with a fresh `Reset { reason: "lagged" } … Ready` rather than
  resuming. The terminal `Down` is never dropped.
- **A question's free-text answer reaches the agent** (`charliek/shed#341`).
  `LaneAnswer::Question` gains a positional `custom_text` field, one entry per question,
  `null` where nothing was typed. opencode appends the text as one more entry in that
  question's `answers` array, matching what its own TUI posts. Text aimed at a question whose
  `custom` is `false` is refused before anything reaches the wire (craze's questions take no
  free text, so a lone single-choice craze question keeps the one-click answer path).
- **opencode answers the approval its own panel addressed, in that session's own scope**
  (`charliek/shed#345`). opencode has no by-id GET for a permission or question, so an
  unscoped lookup across its two directory-wide lists could let one panel answer a sibling
  session's request. `answer` now resolves the addressed approval inside the root session plus
  its transitive descendants first; an id outside that scope is `unknown_approval`, an id
  open in both lists is refused as ambiguous, and answering an approval whose session has
  since been deleted is `unknown_session`. It costs four GETs per answer on a childless
  session, where an agent with a by-id route (craze's `asks.get`) pays one.
- **The staged transcript/approvals view moves into `shed_app::lane_view`.** `LaneView`,
  `apply` and the 500-row cap move out of the Tauri client into the ungated `shed-app` crate,
  so the phone folds the same subscription into the same view. `LaneView::snapshot(since_seq)`
  returns a typed `LaneViewSnapshot`; pending approvals are now sorted `created_at` then `id`
  (previously unsorted).

### Release and test tooling

- **The craze pins and their CI.** `craze-pin.env` pins `CRAZE_TEST_SHA`, a merged craze
  `main` commit (craze v0.1.0's tag commit) that CI builds `craze`, `craze-fake-host` and
  `craze-fake-agent` from (the `.github/actions/craze-binaries` composite action, which
  shed-mobile's CI shares; `make craze-binaries` locally). shed-craze runs against the real
  hub, its cells fail rather than skip under CI's `SHED_CRAZE_REQUIRE=1`, and it vendors
  craze's wire fixtures at that sha (`wire.PIN`, diffed against craze's on every CI run).
  `make check-craze-pin` joins `make check`, and a new `pins` CI job runs it beside
  `check-roost-pin`. A new `machine-transport` CI job runs the live machine-transport leg on a
  real sshd, where the craze remote command is pinned by its `craze-bridge-hub` and
  `craze-providers-hub` scenarios.
  **At release time,** `release-plan.sh` runs `scripts/release/check-craze-pin.sh` for every
  stable tag that ships `server`: `CRAZE_RELEASE` must name a craze release whose tag commit
  equals `CRAZE_TEST_SHA`, or the tag is refused (an empty `CRAZE_RELEASE` included).
  `SHED_RELEASE_ALLOW_NO_CRAZE=<reason>` is the owner's loud emergency override, never set by
  CI. See the "craze pin" section of `RELEASING.md`.
- **The component recommender bootstraps a never-shipped component.**
  `recommend-components.sh` carries a `NEVER_SHIPPED` list whose members report the basis
  `(never shipped)` and are recommended unconditionally, instead of tripping the "no
  historical basis" hard error. The list is currently empty; a synthetic test proves the
  mechanism.
- Three tests stop asserting wall-clock budgets that only failed under parallel compile load
  (`charliek/shed#343`, covering `charliek/shed#335`): `shed-app`'s `wait_for` deadline is now
  a 60 s hang bound, `shed-broker`'s dead-address leg gets a 10x margin over its 300 ms
  budget, and `shed-core`'s TLS-rejection test classifies a typed `Stage` instead of matching
  error substrings.
- shedtest: `desktop/tools/shedtest/fake_lane_server.py` hosts the opencode lane fake over a
  control HTTP port (a startup JSON line, a per-agent method allowlist, wire-envelope
  builders, `/_/info`, `/_/stop`) so shed-mobile's Dart harness can drive it without
  re-deriving the agent's wire format. It also gains `hold_seed`/`release_seed`, so "no
  partial view before `Ready`" is observable rather than vacuous.

### Known issues

These are open at release time and affect users:

- [#369](https://github.com/charliek/shed/issues/369): Firecracker does not re-serve
  `--local-dir`/`--add-dir` 9P host mounts after a `shed-server` restart (VZ is unaffected).
  The restart resume walk re-dials the credential channel but deliberately does not re-run
  mounts.
- [#370](https://github.com/charliek/shed/issues/370): the roost-session installer exists only
  in the desktop and phone apps, so a CLI-only user on a shed with no `roost-session` has no
  unattended install path (the baked `extensions` image covers new sheds).
- [#371](https://github.com/charliek/shed/issues/371): `shed attach --run <cmd...>`, opening a
  roost tab with a command already running non-interactively, has no successor to `shed plan`
  yet.
- [#404](https://github.com/charliek/shed/issues/404): CI does not build the rootfs
  Dockerfiles before a tag, so the `extensions` stage's first CI build is the release itself.
- [#405](https://github.com/charliek/shed/issues/405): a crashed or SIGKILLed desktop app
  still orphans its ssh children (the orderly shutdown above covers quits and signals, not a
  crash).
- [craze#93](https://github.com/charliek/craze/issues/93): after a Stop, a session can be
  listed once more for about a second before its removal.
- [shed-mobile#37](https://github.com/charliek/shed-mobile/issues/37): the phone's craze
  create sheet drops the held request id on a failed manual retry.

## v0.8.2 — 2026-08-17

**Ships:** server, machine-rc

This patch makes the observatory real on live sheds: the guest rc hub, the v2
wire contract, and the cursor/codex/opencode signals shipped in the three
preceding blocks have all been sitting unreleased, so a rebaked rootfs is what
this tag is for. The client-side Rust porcelain (`sx`) and its Go↔Rust parity
harness land in-tree but ship **no release component** — `sx` is built from
`crates/` for now. `host-agent` and `desktop` are deliberately NOT bumped: they
pick up only library-level `crates/` changes (notably an `RcRunner` stdin
error-propagation fix the desktop will inherit), which ride the next desktop
release rather than forcing a DMG/appcast cycle here.

### Added

- **RC wire-contract v2 (`rc_version` 3 → 4).** The `shed-ext-rc` guest hub gains a
  `lane` field on every session DTO (always present; `"tui"` for every kind today),
  `kind_features` grows `feed`/`interrupt`/`attach` alongside the existing
  `post_input`/`approvals`/`watch`/`input` (`watch` is now deprecated in favor of
  `feed`, kept in lockstep; `post_input` stays current), and three reserved hub verbs
  — `POST /v1/sessions/{slug}/turn`, `/interrupt`, `/approvals/{id}` — are routed on
  both the hub and the server's proxy allowlist with their full 413/400/404/409
  precedence and success shapes pinned, so clients (mobile above all) can code
  against a stable surface before any lane implements them (every kind answers `409
  not_supported` today). The message feed gains an `approval_request` row type
  carrying a machine-readable `approval` block (id-keyed, last-write-wins), sessions
  gain a `pending_approvals` snapshot (hub-layer, empty this phase), and
  `needs_approval` becomes a legal `activity` wire value (still unproduced). New
  `capabilities` feature token `contract-v2` is the client's route-existence check.
  The Rust and Swift/TS mirrors are updated to match, and all four golden fixture
  copies are enforced byte-identical by a new parity guard. See
  `docs/extensions/rc-helper.md` for the full contract. Contract-only — no lane
  implementation, no new activity derivation, no client UI behavior change.

- **The rc observatory goes live: opencode dual-control, cursor/codex approval
  signals, kickoff hardening.** The contract-v2 verbs shipped as scaffolding above now
  have a real lane: **opencode's `turn`/`interrupt`/`approvals/{id}` are live**,
  steering the session through its TUI's embedded HTTP+SSE server while the same
  session stays tmux-attachable (dual control — a client and a human can watch/steer
  the same session at once). Every other kind still answers `409 not_supported`.
  `needs_approval` is now produced for the first time, from two different mechanisms
  matched to what each agent actually exposes: opencode derives it from live
  `permission.asked`/`question.asked` events (settled, demoted to stability on a dead
  SSE stream), while codex and cursor — whose native surfaces carry no
  approval-pending signal at all (codex's rollout JSONL provably filters approval
  records before they're written; cursor's hooks fire no approval event) — derive it
  from a debounced pane anchor and emit **informational** `approval_request` rows
  (`approvals` stays `"tui"`; no decisions are ever remotely honored). Cursor stops
  being stability-only: a hub-owned hook script (merged into `~/.cursor/hooks.json`,
  never clobbering existing entries) relays turn boundaries, tool calls/results, and
  assistant messages into a normalized message feed and `gated` input, over a new
  guest-internal ingest route (`POST /v1/ingest/cursor`, 256 KiB cap, never proxied by
  the server). Kickoff hardening: `shed create`/`attach`/`plan` gate on the target
  agent binary actually being installed (naming it in the error, instead of an opaque
  "died on create"), `shed plan` gains `--permission-mode`/`--skip` (previously
  `shed attach`-only), both `attach` and `plan` gain `--workdir`, and opencode gets a
  positive needs-auth classifier (its "Connect a provider" dialog) instead of reading
  `starting` until timeout. **Behavior break:** opencode's `POST /input` now returns
  the ordinary non-gated `409` — `kind_features.input` moved from `gated` to `turn` for
  opencode, and steering moves to the `turn` verb; no shipped client posted to
  opencode's `/input`, so first-party consumers move in lockstep. See
  `docs/extensions/rc-helper.md` for the full as-built contract.

- **RC engine seams for the Rust porcelain, and a `machines:` config section the CLI
  stops eating.** Three narrow, behavior-neutral changes on the Go side, landed for the
  Rust one-shot engine port (`sx`, below). (1) A new `SHED_RC_NO_HUB` environment
  kill-switch (any non-empty value) makes `shed-ext-rc`/`shed-machine-rc` skip the post-create activity-hub
  ensure — every `create` otherwise spawns or health-probes a detached `serve` daemon on
  `127.0.0.1:1029` unconditionally, which a hermetic test harness cannot tolerate.
  Unset, nothing changes. (2) The `warnHook` and `EnsureHub` diagnostic lines hardcoded
  the `shed-ext-rc: ` prefix regardless of binary, so **`shed-machine-rc` reported
  itself as `shed-ext-rc`**; both now stamp the running binary's own program name.
  (3) `~/.shed/config.yaml` may now carry a top-level `machines:` section (native RC
  hosts — the schema is owned by the Rust client core), and the `shed` CLI round-trips
  it **byte-intact** through the whole-document rewrite that `shed server add`, a
  shed-cache refresh, a token mint, or a `shed delete` performs. Previously any such
  command silently deleted a hand-added section. Go never interprets the subtree.

  The porcelain itself — `sx` (`crates/sx`: `agent`/`plan`/`ls`/`watch`/`attach`/`kill`
  across `local | machine:<name> | shed:<name>[@<server>]`, plus the engine-compat
  `sx rc <subcommand>`) — and the `tests/rc-parity` Go↔Rust differential harness that
  pins its wire compatibility **ship no release component**: they are unreleased dev
  tooling built from `crates/`, and giving `sx` a release component is future work.
  `shed-machine-rc` is unaffected as a product: it remains the machine hub provider
  (the hub is deliberately not ported) and the parity oracle. See
  `docs/extensions/sx.md`.

## v0.8.1 — 2026-07-28

**Ships:** server, host-agent, machine-rc, desktop

### Added

- **`auth.mode: mtls` — internet-exposable posture with key-bound client
  certificates.** A third auth mode alongside `open` and `token`: the client
  credential is a short-lived certificate bound to a private key that never
  leaves the client's device, issued over the same already-authenticated
  `_bootstrap` SSH channel that mints bearer tokens in `token` mode. The
  server's HTTPS listener runs `RequireAndVerifyClientCert` against a small
  internal CA — an unauthenticated peer can never send an HTTP byte or reach
  the router (live-verified: `curl -k` with no client cert gets no HTTP
  status at all). mtls is now the **recommended posture for anything
  internet-facing**; `token` is retained, unchanged, and not deprecated,
  because `curl`/scripts/CI/third-party callers can't present a client
  certificate. mtls inherits every `token`-mode invariant (SSH enforce, key
  source at preflight, TLS-only, `https_port` default 8443, non-loopback
  bind needing no acknowledgment) and re-validates the certificate's
  expiry/allowlist-membership/scope on **every request**, not just at the
  TLS handshake, giving it the same revocation-lands-on-the-next-request
  property tokens have always had. Revocation is coarser than token mode's
  per-token `RevokeBySubject`: it means removing the SSH key, which also
  cuts shell/SFTP access — a deliberate, documented tradeoff. An
  already-established SSE stream or `shed forward` tunnel survives
  revocation/expiry until it closes, identical to token-mode parity.
- **`shed server add` is SSH-first for every mode.** The old HTTP TOFU probe
  of `/api/info` survives only as the `open`-mode fallback; every other mode
  goes SSH-first (`--ssh-port`, default `2222`), confirms the host key, runs
  `_bootstrap`, and provisions whatever credential shape the returned bundle
  carries (bearer token or client certificate). **Behavior change:** adding
  against a `token`/`mtls` server now requires an allowlisted SSH key at add
  time, not just lazily on first API call.
- **Adaptive credential transport, both directions, zero manual steps.**
  Every secure-mode HTTP client (Go and the shared Rust core) is built once
  with both a dynamic client-cert resolver and bearer-header injection
  always installed; a mode flip on the server (`token` ⟷ `mtls`) or ordinary
  renewal is a pure credential-state change inside the provider — the
  underlying `http.Transport`/`reqwest::Client` is never rebuilt. An
  existing client entry silently re-bootstraps on its next command and
  migrates to whatever mode the server now reports, live-verified in both
  directions with zero manual steps.
- **Host-agent (both Go and Rust) hold their own credentials-scope
  certificate** on both the credential bus and egress transports when
  talking to an mtls server, mirroring the CLI's control-scope credential.
  The desktop↔host-agent UDS protocol gains a new mode-agnostic
  `credential.get` message plus a `hello_ack` capability advertisement, with
  explicit "upgrade shed-host-agent" / "upgrade the app" errors on either
  side of a version mismatch — desktop users upgrading to mTLS should
  upgrade `shed-host-agent` before or alongside the app (separate release
  selectors; see the upgrade guide below).
- **Desktop mtls support across all three client shapes.** The Swift macOS
  app (Rust-core path; the legacy `URLSession` path fails fast with an
  explicit error instead of attempting mTLS) and the Tauri Linux app's three
  broker modes (external agent, embedded broker, headless-coexist) all mint
  and drive an mtls server, relaying only the CSR — never the private
  key — across the host-agent UDS boundary. The app persists no credential;
  a cold launch re-mints in memory.
- **Docs.** [Security](https://charliek.github.io/shed/reference/security/#mtls-mode),
  [Security Configuration](https://charliek.github.io/shed/guides/security-configuration/),
  [Configuration](https://charliek.github.io/shed/reference/configuration/),
  [API reference](https://charliek.github.io/shed/reference/api/), and
  [Public VPS Deployment](https://charliek.github.io/shed/guides/vps-deployment/)
  all cover the mtls posture end-to-end, including the precise (not
  overclaimed) exposure guarantee, per-request re-validation, revocation
  coarseness, and the accepted limitations. A new [Upgrading to
  mTLS](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/token-to-mtls.md) guide covers
  the client-then-server rollout order, the SSH-first `shed server add`
  behavior change, the desktop component-upgrade ordering, and the
  fleet-wide-but-self-healing CA rotation story.

### Removed

- **The Go `shed-host-agent` is retired.** The shipped binary has been the
  Rust `crates/shed-host-agent` since the GoReleaser `builder: rust` swap;
  the Go twin under `cmd/shed-host-agent` survived only as rollback
  insurance and as one half of the Go-vs-Rust differential test harness.
  Both are gone, along with the two detached Go build ids, the
  release-snapshot assertions that pinned them, and `make build`'s
  `build-host-agent` target. **Install identity is unchanged** — same
  formula, same binary and archive names, same flags, env, and
  `status`/`version` surface; nothing about upgrading or running the agent
  changes. What does change is the rollback path: source-level rollback
  ends here, so falling back now means reinstalling the previous release's
  Homebrew formula. The harness kept its coverage rather than losing it —
  every cell's canonical wire output was recorded as a committed golden
  **while both implementations still agreed** (verified on macOS and Linux
  before the freeze), so it now pins the Rust daemon against those frozen
  values; the cross-language fixture vectors and their Rust/Swift consumers
  are untouched.

### Fixed

- **The desktop apps now lead with the remedy when `shed-host-agent` is too
  old to obtain a certificate.** This is the unattended Sparkle-update
  state — the app auto-updates, the Homebrew agent doesn't — and both
  clients mishandled it: the macOS app truncated the actionable clause off
  the end of the banner, leaked a raw `Config(message: "…")` enum wrapper
  into user-facing text, and then contradicted itself with a "check
  `~/.shed/config.yaml` and that shed-server is running" empty state
  pointing at two things that were fine; the Tauri app dropped failed hosts
  from its Sheds pane entirely, so the only symptom was an empty list with
  no explanation. The failure is now a typed case end to end: a short
  remedy-first sentence in the banner, transport detail demoted to the
  tooltip and log, an empty state that names the real cause, per-host error
  rows on the Tauri Sheds pane, and host tooltips on both.
- **A mint attempted before the host agent has announced its capabilities
  now says so.** It previously surfaced as a generic
  `credential resolution timeout` — the request's outer timeout cancelling
  the mint before the specific, actionable error could be produced — which
  read as a network problem rather than "the agent is wedged or still
  starting". Both the Rust and Swift minters now wait a bounded moment for
  the agent's handshake, in every auth mode, and report the actual
  condition; a burst of concurrent requests pays that wait once.
- **`shed --server B <cmd> <shed>` no longer operates on a different
  server.** `--server` was consulted only when the shed name missed the
  local location cache, so an explicit flag could be silently overridden
  for `delete`/`reset`/`stop`. An explicit `--server` now wins
  unconditionally; the cache still serves the unqualified form.
- **Concurrent `shed` processes no longer clobber each other's
  `~/.shed/config.yaml`.** Each process loaded the whole config, mutated
  its own entry, and wrote the entire stale snapshot back, so a credential
  persist racing any other config write could silently lose its recorded
  certificate paths and re-mint over SSH on every later command. Config
  writes now take a cross-process lock and re-read under it before
  mutating, credential persists verify the entry still exists and still
  points at the endpoint they minted against, and the temp file used for
  the atomic rename is unique per write.
- **`GET /api/info`'s `auth_mode` field keeps reporting the legacy `"secure"`
  spelling for token mode on the wire**, so already-released clients (which
  gate their bootstrap decision on that exact string) keep working unchanged
  against an upgraded server; current clients normalize `"secure"` back to
  `"token"` on decode. `open` and `mtls` are unaffected (`open` predates the
  rename; an mtls-mode `/api/info` is certificate-gated, so no pre-rename
  client can ever observe it).
- Several pre-existing bugs surfaced by this work, unrelated to mtls itself:
  `shed server rm ..` resolved (via `url.PathEscape` not escaping `..`) to
  `~/.shed` itself, risking deleting the entire client config directory;
  IPv6 server URLs were built by string concatenation instead of
  `net.JoinHostPort`; and `sdk.WithClientCertificates` unconditionally
  suppressed the bearer header the moment a certificate provider was wired,
  even while the provider held nothing — breaking token-mode authentication
  for any SDK consumer with a certificate provider configured.

## v0.8.0 — 2026-07-18

**Ships:** server, host-agent, machine-rc, desktop

### Added

- **Tauri desktop app embeds the credential broker — no separate `shed-host-agent`
  install needed.** The Linux client and the macOS Tauri beta can now broker SSH/AWS/
  Docker credential approvals **in-process**, so a default install is `brew install shed`
  (or `apt install shed`) plus the desktop app, full stop. A new `Preferences →
  Credential broker` setting (`Automatic` / `In-app (embedded)` / `External daemon`,
  default `Automatic`) picks the mode at launch: a running daemon ⇒ dial it as before
  (`external`, zero change for existing daemon users); a *headless* daemon (no desktop
  socket) ⇒ `headless-coexist` (mint-only, no in-app approvals, no namespace fights); no
  daemon ⇒ `embedded`. The mode is fixed for the process lifetime — changing the pref
  applies on the next launch, surfaced as `restart_required` in `broker.status` /
  `identify.broker_mode`. The embedded broker honors an existing
  `~/.config/shed/extensions.yaml` identically to the daemon, or synthesizes a working
  fresh-install default when none exists (all configured servers, SSH auto-detect routed
  to in-app approval); a malformed file fails the broker closed without taking the app
  down, surfaced in Preferences. The Swift macOS app is unchanged — it still uses the
  standalone daemon. Under the hood, the daemon's broker logic moved into a new library
  crate (`crates/shed-broker`), shared by the standalone `shed-host-agent` binary (now a
  thin shell around it — wire-identical, unchanged CLI/config/socket behavior) and the
  desktop app's new embedded path.
- **Multi-agent Remote Control sessions.** RC sessions (the detached `rc-<slug>` tmux
  sessions driven by `shed-ext-rc`) now run **codex**, **cursor**, and **opencode**
  alongside `claude-rc`/`claude-broker`/`shell`, each with its own pane classifier
  (`starting`/`ready`/`needs-auth`/`needs-trust`/`dead`). `shed attach --kind` accepts
  every kind and `--plan` ships a plan to all non-broker kinds. A generic permission
  tri-state — `default` \| `auto` \| `skip` — is accepted by every kind and mapped per
  agent to its real flags; the Claude kinds keep their full historical
  `--permission-mode` set. The `full` image installs all four agents (cursor-agent added;
  the codex runtime shim fixed so it starts under bun).
- **Capability discovery replaces error-string sniffing.** `shed-ext-rc capabilities`
  (also embedded in the `list` envelope) reports `rc_version`, the offered kinds,
  per-agent install/version, a feature set (`generic-perm`, `plan-stdin`, `prompt-b64`),
  and per-kind UI hints. `rc_version` (capability/protocol version, now 3) is decoupled
  from `SHED_RC_V` (metadata schema, still 2). An unrecognized kind is preserved verbatim
  and rendered neutrally rather than aliased to `claude-broker`.
- **`shed plan <file> --shed <name>` porcelain.** Ships a plan and runs it autonomously in
  one command: creates the shed if missing (with `--repo`), writes the plan to a
  HOME-rooted location inside the shed (never the workspace), starts an agent session
  under the `auto` posture, and reports it. Exit is `0` only when the session reached
  `ready` and the kickoff was delivered; `needs-auth`/`needs-trust`/failed-ship cases exit
  non-zero, print per-agent remediation, and leave the session and shed in place (a shed
  auto-created for a run is never deleted on failure). Plan delivery moved into the rc
  core (`create --plan-stdin` / `--prompt-b64`), shared by every orchestrator.
- **Server-side RC enrichment (`#242`, `#199`).** `GET /api/sessions` and
  `GET /api/sheds/{n}/sessions` now populate an `rc` object per `rc-*` row server-side (by
  execing `shed-ext-rc list` over the agent channel, cached per shed with a bounded
  concurrency/timeout and a `warnings` entry on degradation); `?rc=0` opts out. HTTP-only
  clients no longer fan out one SSH connection per shed to read RC state.
- **`GET /api/overview` + feature discovery.** One call returns the server info (with a
  new `features` array, also on `GET /api/info`), disk usage, and every shed with its
  rc-enriched sessions and per-shed `rc_capabilities` — a phone renders a host's landing
  and sessions views from a single HTTPS request. Blocks degrade independently with
  `warnings`; `?rc=0` and `?fresh=1` control enrichment and capability re-probing.
- **Desktop multi-agent support.** The shared Rust core and both desktop UIs (Swift
  macOS, Tauri Linux) gain the new kinds and the generic permission mode, gate the create
  sheet's kind chips on each shed's capabilities, surface `needs-auth` per agent, and
  apply the unknown-kind neutral-rendering policy.
- **Live RC activity (the rc hub).** `shed-ext-rc serve` runs a resident, on-demand,
  self-exiting per-shed daemon (loopback `127.0.0.1:1029`) that tails codex rollout and
  claude transcript JSONL — with a spinner-normalizing pane-stability engine as the
  universal fallback for every kind — to derive a live `activity` dimension
  (`working`/`needs_input`/`idle`/`unknown`) plus `activity_at` and a sanitized
  `last_message`, additive inside each session's `rc` block. Lifecycle trumps activity: a
  `needs-trust`/`needs-auth`/`dead` session reports none. `capabilities.features` gains
  `serve`, `activity`, and `messages`. Session listings enrich activity by consulting an
  already-running hub (~200 ms budget, never starting one), with instant fallback to the
  hub-less behavior.
- **Codex message feed + gated input.** The hub folds the codex rollout stream into a
  normalized, bounded per-session message ring served by
  `GET /v1/sessions/{slug}/messages` (`since`/`limit`, `truncated` on cursor
  misalignment), notified by a `message.appended` SSE event, and accepts
  `POST /v1/sessions/{slug}/input` gated on a fresh re-derivation of the session state
  (`kind_features` gains `watch` and `input: "gated"`, codex-only in this phase).
- **Server rc proxy + aggregate SSE.** `GET/POST /api/sheds/{name}/rc/*` reverse-proxies
  the hub's `/v1` API into a shed over `DialService` with a strict method/path allowlist,
  SSE flushing, header/body bounds, ensure-start (singleflight + circuit breaker), and
  credential-stripping — the server is the authorization boundary for the loopback-only
  hub. `GET /api/rc/events` is a demand-driven aggregate activity SSE stream across every
  shed (zero clients ⇒ zero upstreams). Both are advertised as the `rc-proxy` and
  `rc-events` feature tokens. `DialService` routes through the guest agent's vsock TCP
  proxy on **both** VZ and Firecracker, so the loopback hub is reachable on either
  backend; the proxy degrades to `503 RC_HUB_UNAVAILABLE` (and listings carry no activity
  fields) only when the hub is genuinely down or the image predates it. On Firecracker
  this also means `connect/{port}` now reaches loopback-bound guest services — parity with
  VZ — instead of dialing the VM's bridge IP (the peer address a guest service sees
  becomes `127.0.0.1`).
- **Tauri macOS app gains Sparkle auto-update.** The Tauri client now packages a macOS
  DMG (`ShedDesktop-<version>.dmg`) containing a signed `ShedDesktop.app` with an
  embedded `Sparkle.framework`, wired to
  the **same feed and EdDSA keys as the Swift app**
  (`https://charliek.github.io/shed/appcast.xml`). Updates are **user-invoked only** — the
  tray popover's **Check for Updates…** row is now live (no automatic background checks;
  Swift parity) — and the macOS bundle identity is aligned to `ai.stridelabs.ShedDesktop`
  so the eventual Swift→Tauri hop is a same-key, in-place update. On Linux the row stays a
  truthful "Updates arrive via apt" tooltip. Drivable over IPC via `updater.status` /
  `updater.check`.
- **Tauri mac DMG packaging + prerelease-tag release job.** New `make tauri-dmg-mac`
  packaging (Sparkle staged by `scripts/fetch-sparkle.sh`, signed in Sparkle's ordered
  inner→outer sequence) and a `desktop-macos-tauri` release job: **prerelease** desktop
  tags (`vX.Y.Z-rc.N`) build and — when Apple signing credentials are configured —
  notarize the Tauri DMG and append a **beta-channel** appcast
  entry, while stable tags keep shipping the Swift DMG (mutually exclusive gates). This is
  the beta rollout track — stable users are untouched until promotion.
- **Sheds dashboard auto-refresh + a Sheds Refresh button.** The Tauri client now polls
  the shed list every 5s — gated on the native window being visible (not WebKit occlusion),
  and refreshing immediately on regaining foreground — so a shed created out-of-band
  (`shed create` from the CLI, or another client) appears on an already-open dashboard with
  no manual action, matching the Swift host-poller. A `RefreshCw` **Refresh** button now
  sits in the Sheds header (shared markup with the Agents pane), and the dead "+ Add" hosts
  link (it only reopened the System pane) was removed. (#276)
- **macOS Tahoe glass app icon.** On macOS 26 a loose `.icns` is treated as legacy and inset
  on the system glass tile; the Tauri bundle now ships an Icon Composer catalog (orange as a
  native `srgb` fill + the owl as a translucent foreground layer, translucency tuned to 0.35)
  compiled by `actool` into `Assets.car` with `CFBundleIconName=AppIcon`, so the Dock icon
  renders edge-to-edge glass. Falls back gracefully to the flat `.icns` when `actool` is
  absent; flat PNG/`.ico` and Linux `.deb` hicolor outputs are unchanged. (#276)
- **Shared Rust client core gains the mobile client surface (Phase A).** `shed-core` and
  `shed-app` add — additively, library-only — the read-plane and RC surface the shed-mobile
  Flutter app uses, ported field-for-field from the Dart sources so Swift (UniFFI) and Tauri
  (and a later flutter_rust_bridge layer) consume one implementation: the `Overview` DTOs +
  `overview()` (`GET /api/overview`) with Dart-tolerant per-field decode; `list_sessions()`/
  `delete_session()`/`rc_messages()`/`rc_input()` and their DTOs; an `RcEvent` never-error
  decode with an `ActivityOverlay` fold plus a reconnecting `RcEventsWatcher` (byte-level
  idle timer, 500ms→30s backoff); `ServerInfo.features` + `has_feature()`; token-provider
  FSM knobs (`with_now`/`with_refresh_window`/`with_mint_cooldown`/…) with a stale-401
  `invalidate_if_current` guard; fail-closed token-bundle parsing; and rc permission modes.
  Three strictly-safer desktop changes ride along: keep a still-valid cached control token on
  a proactive-mint failure, the stale-401 invalidation guard, and one-segment URL encoding of
  identifiers that closes a path-traversal class (byte-identical requests for valid names).
  Also improves peer-ID detection portability toward Android. No manifest bump or FFI change
  in this PR. (#277)

### Changed

- **The monorepo now ships four independently selected release components.** A `vX.Y.Z` tag
  ships only the components whose version manifest equals the tag — `server`
  (`.claude-plugin/plugin.json`), `host-agent` (`crates/shed-host-agent/VERSION`),
  `machine-rc` (`cmd/shed-machine-rc/VERSION`), and `desktop` (`desktop/VERSION`) — so a
  one-line `shed-host-agent` fix no longer forces a full server + rootfs-image republish, and
  `shed-host-agent`/`shed-machine-rc` can now rev independently of server releases. Per-component
  goreleaser configs (`.goreleaser.{server,host-agent,machine-rc}.yaml`) replace the monolithic
  `.goreleaser.yaml`, so an unshipped component produces no release assets — load-bearing because
  apt-charliek indexes by scanning release assets (unshipped = unbuilt = no asset). A new
  `scripts/release/recommend-components.sh <X.Y.Z>` recommends the component set (minor/major →
  all; patch → changed-since-last-shipped), and each CHANGELOG entry's `**Ships:**` line is now
  enforced by `scripts/release/release-plan.sh` against the manifest-computed ship set on stable
  tags. **v0.8.0 is the first release cut under this model, and ships all four components.** (#278)

## v0.7.10 — 2026-07-08

**Ships:** server/CLI, desktop

### Added
- **Shed Desktop now ships from the monorepo.** The macOS menu-bar app and the
  Tauri Linux client (built on the shared `crates/` Rust core) are released from
  `charliek/shed` on the shared version line for the first time, jumping from the
  standalone repo's `v0.0.x` track to `v0.7.10`. macOS updates flow through Sparkle
  at the new feed (`https://charliek.github.io/shed/appcast.xml`); Linux installs via
  `apt install shed-desktop`. Existing `v0.0.13` installs migrate automatically via
  the final `charliek/shed-desktop` `v0.0.14` release, which repointed the update
  feed. (#248)

## v0.7.9 — 2026-07-08

### Changed

- **shed-extensions now builds from this repo (monorepo Phase 1).** The host
  binaries (`shed-host-agent`, `shed-machine-rc`) and the four guest extension
  binaries (`shed-ext-ssh-agent`, `shed-ext-aws-credentials`,
  `docker-credential-shed`, `shed-ext-rc`) are built in-tree; the rootfs image
  builds stage the guest binaries directly, replacing the
  `ghcr.io/charliek/shed-extensions` image and the `SHED_EXT_VERSION`
  Dockerfile pins — a bus-protocol change is now one PR, one tag, no
  version-skew window. The `shed-host-agent` and `shed-machine-rc` brew
  formulas and the `shed-machine-rc` deb publish from this repo's releases
  (version numbers jump from the extensions repo's v0.4.9 to this line), and
  the release job runs on macOS for the Touch ID CGO build. First release cut
  from the consolidated pipeline. (#243)

## v0.7.8 — 2026-07-03

### Fixed

- **Guest clock stays correct across host sleep.** A long-running guest shipped no
  time synchronization, so when the host slept the VZ guest's wall clock froze
  behind real time and was never re-synced on wake — breaking AWS SigV4/STS
  signing, TLS validity windows, and token expiry (observed ~3 h behind). Guest
  images now ship `systemd-timesyncd`, and `shed-agent` periodically steps the
  clock forward from the host-backed RTC (VZ; forward-only, gated on a large gap,
  bounded to a plausible window, and a clean no-op where no RTC exists).
  Firecracker has no RTC and its host doesn't sleep, so `timesyncd` covers it.
  Takes effect once you pull a rebuilt image. (#240)
- **`shed forward` works against secure-mode servers.** In secure mode the Connect
  route required the credentials scope, so the CLI's control token was rejected
  (403) and every `shed forward` connection reset. The route now accepts either
  the control scope (CLI) or credentials (host-agent reverse proxy); the credential
  bus stays credentials-only. (#238)
- **Background tunnels survive the token TTL on secure-mode servers.** The egress
  audit stream (`GET /api/egress/stream`) now accepts control or credentials
  (GET-only), and the CLI + tunnels share a self-refreshing bearer-token source
  that re-mints before expiry — so long-lived background tunnels no longer drop
  when the token TTL lapses. (#239)

## v0.7.7 — 2026-07-01

### Fixed

- **Zed Remote-SSH connects cleanly over the non-PTY exec channel.** The in-VM
  agent no longer folds the command's stderr into stdout, so Zed's
  length-prefixed protobuf readiness frame on stdout stays byte-clean while its
  JSON logs stay on stderr — completing the Zed fix started in #222/#225. (#230)
- **`shed exec` output stays 8-bit-clean when captured or piped.** `shed exec`
  now auto-detects whether stdin is a TTY instead of always requesting a remote
  PTY, so the PTY's `ONLCR` line discipline can't rewrite `\n`→`\r\n` or mangle
  control bytes when you pull binary data out of a shed. Interactive
  `shed console` still gets a PTY. (#233)
- **`shed delete` of a running shed is fast and streams progress.** Delete now
  takes a destroy path that SIGKILLs the VM immediately (it always discards the
  writable upper anyway) instead of running a ~30 s graceful guest shutdown, so
  a running-shed delete drops from ~30 s to ~1–2 s and no longer times out the
  client. Progress streams over SSE (`Terminating virtual machine… → Removing
  volume…`), and writable host-backed mounts (`--local-dir`/`--add-dir` and
  configured server `mounts:`) are still synced before the kill. Use `shed stop`
  for a graceful, restartable stop. Removes the no-op `--keep-volume` flag. (#234)

### Changed

- **Internal: the SSE streaming machinery is shared across create, delete, and
  image pull.** `handlePullImageSSE` now delegates to the same `streamSSE`
  pump/drain/terminal helper as create and delete (no wire-behavior change), so a
  future SSE fix lands in one place instead of three. (#235)

## v0.7.6 — 2026-06-30

### Added

- **Bootstrap secure-mode tokens via the system `ssh` client (`sdk/bootstrap`).**
  The host-agent now mints its `_bootstrap` token by invoking the system `ssh`
  instead of an in-process client, so the exchange honors the user's SSH agent,
  macOS Keychain, `IdentityAgent`, hardware keys, and `~/.ssh/config` — fixing
  bootstrap when the developer's key is passphrase-protected or agent-only
  (1Password, Secretive, hardware keys). The shed `known_hosts` stays the sole
  host-key trust root. (#226)
- **Sane tmux defaults baked into the VZ + Firecracker base images.**

### Changed

- **Bump the baked `shed-extensions` to v0.4.9** in both base images, so the
  `extensions`/`full` variants layer the latest published guest binaries. (#229)

### Fixed

- **Zed Remote-SSH (and other raw-SSH clients) can connect again.** The in-VM
  agent now uses blocking stdin reads on the exec channel, ending the
  binary-protocol desync that broke Zed; exec-channel teardown is also reliable
  on host disconnect (process-group SIGHUP, no orphaned commands or leaked
  handler goroutines). (#222, #225)
- **`shed tunnels start -d` truly daemonizes**, returning the terminal, and
  Ctrl+C / SIGTERM now stops tunnels gracefully instead of hanging on open
  tunneled connections. (#223, #224)
- **`shed image build` records the ref-index**, so `shed create --image <ref>`
  resolves a freshly built image instead of a stale pull; and the agent install
  layer is content-hash cache-busted (`SHED_INSTALL_SHA`) so a rebuilt agent
  can't be silently served stale from BuildKit's bind-mount cache. Fixes the
  dev-image rebuild loop — no more manual `docker buildx prune` or ref-index
  edits. (#227, #228)

## v0.7.5 — 2026-06-26

### Added

- **Run a plan autonomously on a shed (`shed attach` Remote Control mode + the
  `shed-plan` skill).** `shed attach <shed> --plan <file> -d` ships a plan into a shed
  and starts a Claude Remote Control session that executes it unattended, printing a
  `claude.ai/code` URL to watch/steer (the laptop can close). The plan is shipped to
  Claude's plans directory (`~/.claude/plans/plan-<slug>.md`, outside the workspace) and
  the kickoff references it; `--plan` and `-p` combine (generic kickoff by default, your
  prompt + appended plan path when given). `--kind`/`--prompt`/
  `--prompt-file`/`--edit`/`--plan-edit` cover session kind and kickoff-prompt sources;
  `--permission-mode` (default `auto`) and `--skip` (full bypass) set the autonomy
  posture; `--slug` connects to an existing `rc-<slug>`. Plain `shed attach` is
  unchanged. Requires Claude to be logged in inside the shed. The new `shed-plan`
  skill drives the end-to-end author → fresh shed → run → report flow. Supersedes the
  HTTP-enumeration approach in #199 (the same metadata is surfaced over SSH).
- **`shed sessions` surfaces RC metadata.** `rc-*` sessions show `KIND` and `RC-STATE`
  columns (and an `rc` object in `--json`), read from the in-shed `shed-ext-rc` binary;
  degrades silently when a shed is unreachable or lacks the binary.
- **Multi-line kickoff prompts.** `shed attach --prompt-file`/`--edit` may now be
  multi-line; `shed-ext-rc` delivers them as one input via a bracketed paste (prefer a
  plan file for large/multi-step work).
- **User-managed egress profiles (runtime, no server-config edit).** A second,
  runtime-editable profile store alongside `server.yaml`: `shed egress profile
  set <name> --file <doc>` / `edit` / `ls` / `show` / `rm`, backed by
  `GET/PUT/DELETE /api/egress/profiles[/{name}]` (control-scoped). User profiles
  are referenced by name exactly like config profiles (`--egress
  github,my-stack`). Server-config profiles stay a **read-only baseline** (a
  collision is rejected; `ls` tags each `source: config|user`); **editing a
  profile live-re-pushes every running shed that references it**; deleting a
  referenced profile is rejected. Profiles persist under
  `{state}/egress-profiles/`. See
  [Egress Control](docs/reference/egress.md#user-managed-profiles) (shed #214).

### Changed

- **Base images bump shed-extensions to v0.4.7.** `vz/Dockerfile` +
  `firecracker/Dockerfile` pin `SHED_EXT_VERSION=v0.4.7`, so the `extensions`/`full`
  rootfs images ship the `shed-ext-rc` with `--permission-mode`/`--skip`, onboarding +
  interstitial pre-seeding, and multi-line prompt delivery — i.e. `shed attach --plan`
  runs autonomously on these images (older images feature-detect and degrade).

### Fixed

- **`shed-server` postinstall uses an absolute path for config-validate.** The deb
  postinst invoked `shed-server config-validate` by bare name; it now uses the absolute
  install path so validation runs regardless of `PATH` at install time (shed #213).
- **`shed egress show --json` emits snake_case keys.** The `rules` map's profile
  definitions serialized with Go field names (`Mode`/`Allow`/`Deny`/`Rule`, plus a
  noisy `"Deny":null`) because `config.EgressProfile` lacked JSON tags —
  inconsistent with the rest of the API (`shed`, `resolved_ip`, …) and the YAML
  config keys. They are now `mode`/`allow`/`deny`/`rule` with `omitempty`. A minor
  `--json` **output-shape change**: no first-party consumer parsed the old shape,
  and Go clients interop across it (`encoding/json` matches field names
  case-insensitively).

### Docs

- **Egress: quickstart + recommended starter profiles.** `docs/reference/egress.md`
  gains a 3-step quickstart and a "Recommended starter profiles" section
  (`ai-agents`, `github`, `package-registries`, `os-updates`, `containers`, sourced
  from real-world sandbox allowlists) with apex-vs-wildcard guidance; a matching
  commented `egress:` block lands in `configs/server.example.yaml` (guarded by a
  validation test). The "plain HTTP is deny-by-default" caveat is corrected — plain
  HTTP uses the same allow/deny/rule chain as HTTPS.

## v0.7.4 — 2026-06-19

Local-first, zero-plaintext-secure network surface — finishes the `0.7` auth
line: the credential bus loses its plaintext escape hatch, binding is one knob
that defaults to loopback, and `http_port` is no longer required in secure mode.
A `0.7.x` patch that carries **breaking config changes** — see the
[upgrade guide](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.7.3-to-v0.7.4.md).

### Changed

- **One listener per mode — `internal_http_port` removed.** The credential bus
  (`/api/plugins/*`) and Connect tunnel (`/api/sheds/*/connect/*`) now ride the
  single listener (pinned TLS in secure mode, plain HTTP in open), gated by the
  `credentials` scope — so secure mode has no plaintext listener anywhere. Remote
  `shed forward` works uniformly again (the old split forced Connect to loopback).
- **`http_bind`/`ssh_bind` unified into `bind_address`, defaulting to loopback.**
  One interface governs every listener (HTTP, HTTPS, SSH) and **defaults to
  127.0.0.1 in both modes** — shed is local-development-first. Bind a routable
  address (`0.0.0.0`/`*`, `::`, or a LAN/tailnet IP) to expose it; in open mode a
  non-loopback bind also requires the new `allow_insecure_exposure: true` ack
  (secure mode needs none). A startup `WARNING` flags the new loopback default.
- **`http_port` is optional in secure mode** (no plain HTTP served there); it is
  omitted from `/api/info` and the written client entry. Open mode still requires it.
- **`bind_address` is format-validated** — a malformed value (hostname, typo,
  zoned IPv6) is rejected at `config-validate` time with a clear message rather
  than failing cryptically at `net.Listen` on startup.

### Breaking

- `internal_http_port`, `http_bind`, and `ssh_bind` are **rejected at startup**
  (the first removed; the binds renamed to `bind_address`).
- With no `bind_address` set, every listener now binds **loopback only** (was all
  interfaces) — a networked server becomes local-only until you set `bind_address`.
  The deb postinstall warns on upgrade; other channels surface it via a startup
  `WARNING`. Migration + recovery: [upgrade guide](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.7.3-to-v0.7.4.md).

### Packaging

- Fresh brew/apt configs ship `bind_address: 127.0.0.1` with inline guidance for
  exposing off-box (secure mode, or open + `allow_insecure_exposure`).
- The `full` rootfs image now bundles the `shed-ext-rc` guest binary
  (shed-extensions v0.4.6).

## v0.7.3 — 2026-06-18

CLI/API polish so `auth.mode: secure` (TLS-only) servers are first-class in the
`shed` client. Additive and backward-compatible — no config or behavior change
for existing deployments.

### Added

- **`/api/info` reports `https_port`** so a client can discover a secure server's
  TLS endpoint (omitted in open mode; older clients decode it as zero — no break).
- **`shed server list` shows the real control-plane `ENDPOINT` + a `SECURITY`
  column** (`secure` / `open` / `unpinned`) instead of the stale `HTTP`/`8080`
  column that a TLS-only secure server never serves. `--json` gains `endpoint`,
  `https_port`, `security`, `tls_pinned`, and the pinned cert fingerprint (never
  tokens). Derived from local config — no live probe, so STATUS is unchanged.
- **`shed server add` auto-discovers a secure server's TLS port.** With no
  `--https-port`, a refused plain-HTTP probe auto-retries the pinned-TLS
  bootstrap on the default secure port (`8443`); a new `--secure` flag skips the
  plain probe entirely. The trust gate (interactive prompt / `--trust-on-first-use`
  / `--tls-fingerprint`; never silent-trust under `--json`) is unchanged.

See [#209](https://github.com/charliek/shed/pull/209).

## v0.7.2 — 2026-06-16

Auth-surface simplification: the `auth.mode: open | secure` headline is
unchanged, but the intermediate states beneath it are removed so two invariants
always hold — **tokens ⟺ TLS ⟺ secure** and **https ⟺ secure**. **Breaking** (a
`0.7.x` patch; the auth interface is still settling) — but most LAN / Tailscale
deployments, and plain `auth.mode: secure` + `github_users` configs, are
unaffected.

### Changed

- **Secure mode is now TLS-only.** It no longer serves a plain-HTTP listener
  (not even on loopback) — only the pinned-TLS `https_port` listener faces
  clients. On-box tooling uses the HTTPS endpoint; `shed server add` against a
  secure server needs `--https-port`. A loopback credential-bus channel remains
  available only via the explicit, opt-in `internal_http_port` (unchanged).
- **Bundled shed-extensions bumped to v0.4.3** — the in-VM host-agent now mints a
  credentials token only for secure (`https`) servers, so the `extensions`/`full`
  image variants no longer log the spurious "token provider returned no token"
  WARN against open-mode servers.

### Removed (rejected at startup)

- **`auth.http.mode`** (and the whole `auth.http` block) — HTTP token
  enforcement now derives purely from `auth.mode: secure`.
- **`https_port` under `auth.mode: open`** — `https_port` requires secure mode
  (this is what lets a client treat an `https` `api_url` as proof of secure).
- **`auth.ssh.mode: enforce` under `auth.mode: open`** — use `secure`, or `warn`
  to stage an allowlist on a trusted network.
- An explicit **`auth.ssh.mode: off`/`warn` under `auth.mode: secure`** — secure
  forces `enforce`.

See [Upgrading v0.7.1 → v0.7.2](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.7.1-to-v0.7.2.md).

## v0.7.1 — 2026-06-15

Secure-by-default authentication that makes a public-VPS shed server safe to
deploy with a single `shed server add` — no token paste, no manual pinning.
Plus a guest-MTU fix for reduced-MTU / VPN paths and opt-in (off-by-default)
egress control. **One breaking change** — two removed config keys now hard-fail
at startup — but most LAN / Tailscale deployments are unaffected.

### Secure-by-default authentication (#207)

A redesign of how the server issues and tracks API tokens. A new binary
`auth.mode: open | secure` (default `open`) replaces the per-layer opt-in knobs.

- **Tokens are minted over SSH, not configured.** In `secure` mode `shed server
  add` opens a reserved `_bootstrap` SSH channel (authenticated by your
  allowlisted key against the pinned host key) and mints a scoped **control**
  token automatically — written to client config, never printed. The host-agent
  self-mints a **credentials** token the same way; the desktop is issued a
  control token over the host-agent socket. No `shed-server token new`, no static
  token list, no copy-paste.
- **Opaque, server-tracked tokens.** Tokens are random opaque strings stored
  server-side as SHA-256 hashes with a scope + 24h TTL; clients refresh
  transparently near expiry and retry once on a 401. Revocation is automatic —
  removing a key from the allowlist invalidates the tokens minted for it.
- **`secure` derives the hardened posture** (SSH-allowlist enforce + HTTP-token
  enforce + pinned TLS on `:8443`) from one switch; `open` mode is byte-identical
  to v0.7.0's default for LAN / Tailscale.
- **Scopes narrowed to `control` + `credentials`** (the `admin` scope is gone).

  **⚠️ Breaking (removed config keys hard-fail).** `public_exposure` and
  `auth.http.tokens` were removed; a config that still sets either is **rejected
  at startup** with a migration message. Token issuance is now automatic, so
  `shed-server token` has no subcommands. See the
  [v0.7.0 → v0.7.1 upgrade guide](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.7.0-to-v0.7.1.md) — most users
  (no `auth` block, or `auth.mode` unset) need no change.

### shed-extensions v0.4.2 (#207)

The `extensions`/`full` rootfs images bundle shed-extensions v0.4.2, whose
host-agent self-mints its `credentials` token over SSH (replacing the static
`credentials_token`) and serves the desktop's `token.get` request. Guest
binaries are unchanged, so no guest-side migration is needed.

### Guest MTU auto-detection for VPNs / reduced-MTU paths (#196)

Behind a VPN (or any host path with an MTU below 1500), full-size guest packets
were silently black-holed — `docker pull` failed with a TLS handshake timeout
even though `curl` to the same registry worked, because dockerd's larger
ClientHello exceeded the path MTU. shed-server now **detects the host's egress
path MTU when a shed starts** and lowers the guest's primary interface to match
(passed via a `shed.mtu=` kernel arg). On a normal 1500 path nothing changes, so
there is no penalty for the common no-VPN case.

- **Both backends** lower the guest MTU; on VZ an MSS-clamp rule additionally
  fixes Docker *container* egress behind a reduced-MTU path. (The Firecracker
  container-egress clamp is a fast-follow — its custom kernel lacks the
  `xt_TCPMSS` target.)
- New optional `vz.guest_mtu` / `firecracker.guest_mtu` config field (`0` =
  auto-detect; set `1280`–`1500` to pin a value when detection misses).
- Detection runs at VM start: toggling a VPN under a running shed needs
  `shed restart <name>` to re-detect.
- **Requires a rebuilt rootfs image** (the guest-side change ships in the image)
  — published with this release.

### Opt-in egress control (audit-first, Level 1) (#203)

See and optionally control what a shed's sandbox reaches on the network, for a
trusted team. **Off by default**; works on both backends.

- A new `shed-egress-proxy` child of shed-server (shipped in brew + deb)
  evaluates **composable named CEL profiles** (with `allow:`/`deny:` domain-glob
  sugar) per shed. Always-on deny-CIDR guards (IMDS/private/gateway, IPv6) are
  checked against **every** resolved address; the proxy resolves and **pins**
  the upstream IP (DNS-rebinding/metadata defense); CEL errors **fail closed**.
- `shed create --egress base,github`, plus `shed egress show|set|off` (live
  re-push + re-inject on a running shed). Per-shed listener port + token
  attribution; guest gets `HTTP(S)_PROXY` + an in-guest dockerd proxy drop-in.
- Durable JSONL audit + a recent-decision ring (`shed egress show`) + an SSE
  stream consumed by shed-host-agent → shed-desktop's view-only Egress feed.
- Configure with `egress.enabled` + `egress.profiles` in the server config; an
  invalid glob/CEL fails server start. **Honest posture:** Level 1 is
  cooperative (`HTTP_PROXY`-based), **not** a security boundary — see
  [Egress Control](docs/reference/egress.md) for the full bypass inventory.

## v0.7.0 — 2026-06-13

Optional, default-off authentication and transport encryption so a shed server
can be deployed on a public-internet VPS. Tailscale / LAN remains the unchanged
primary path — every new control is off by default, and existing deployments
are byte-identical until opted in.

### Optional auth + pinned TLS for public-VPS deployment (#198)

- **SSH key allowlist** — restrict the SSH control channel to specific public
  keys, optionally seeded from GitHub (`auth.ssh.github_users`), with a
  fail-closed last-known-good cache.
- **Scoped HTTP bearer tokens** — `control` / `credentials` / `admin` scopes
  minted with `shed-server token new --scope`, enforced deny-by-default when
  `auth.http.mode=enforce`. Bootstrap endpoints (`/api/info`,
  `/api/ssh-host-key`) stay exempt.
- **Native pinned TLS** — the server self-signs an ECDSA P-256 cert; clients
  pin it by SHA-256 fingerprint (`shed server add --https-port`), the same
  trust model as the SSH host key. No CA, ACME, or domain required.
- **Credential-bus hardening** — the plugin bus drops forged `/respond`
  envelopes and requires the `credentials` scope under enforcement.
- **`public_exposure` preflight** — refuses to start a public server unless the
  full bundle is present (SSH enforce + HTTP enforce + a strong token + TLS).
- **Network-surface controls** — `http_bind` / `ssh_bind` / `internal_http_port`
  / `trusted_proxy`, and an idle SSE keepalive for NAT survival.

See the new [Security reference](reference/security.md), the
[Public VPS deployment guide](guides/vps-deployment.md), and the
[v0.6 → v0.7 upgrade guide](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.6-to-v0.7.md).

### shed-extensions v0.4.1 (#200)

The `extensions`/`full` rootfs images bundle shed-extensions v0.4.1, whose
host-agent gains pinned-TLS + scoped-token support for the credential bus.
Guest binaries are unchanged from v0.4.0, so no guest-side migration is needed.

## v0.6.6 — 2026-06-12

Session env vars for the landing directory, a credential-brokering refresh
(shed-extensions v0.4.0), and a docs pass (host-agent quickstart + the
`${shed.version}` token).

### `SHED_WORKSPACE` / `SHED_ADD_DIRS` session env vars (#193)

`shed exec` and interactive logins now **export** the project landing directory
as `SHED_WORKSPACE` (the `--local-dir`/`--repo` project dir, or `/home/shed`)
and the colon-joined guest paths of any `--add-dir` mounts as `SHED_ADD_DIRS`.
The same values are mirrored to provisioning hooks.

### shed-extensions v0.4.0 (#197)

The `extensions`/`full` rootfs images now bundle shed-extensions v0.4.0 guest
binaries. Host-side, `shed-host-agent` gains an always-on, fixed-path credential
socket and a live `shed-host-agent status` that reports the config the running
agent actually loaded, plus opt-in AWS passthrough mode for SSO/SAML. The
bundled guest binaries' interface is unchanged, so no guest-side migration is
needed.

### Docs (#193, #195)

- The macOS quickstart drops the `desktop.enabled` / `socket_path` /
  `timeout_ms` config block — the approval channel is always on — and verifies
  setup with bare `shed-host-agent status`.
- Corrected the `${shed.version}` token docs (it expands only in shed config;
  published image tags and Dockerfile `FROM` lines use a concrete `:vX.Y.Z`),
  added an "Image references and `${shed.version}`" section, and slimmed the
  README.

## v0.6.5 — 2026-06-08

Docker's default `docker0` bridge now works on **both** backends, so plain
`docker run`, published ports, outbound NAT, and Testcontainers behave the same
on VZ and Firecracker — no per-project workarounds. Plus a fix for
`--local-dir` provisioning being silently skipped, and the `shed-extensions`
v0.3.7 credential-helper fix.

### Docker default bridge (docker0) on both backends (#191, #192)

The `full` image previously shipped `daemon.json` with `"bridge": "none"`,
disabling Docker's default `docker0` bridge — only `docker compose`
(user-defined networks) worked, so plain `docker run`, published ports, and
**Testcontainers** (the default network) got no IP and no port forwarding. Every
Testcontainers project had to carry a bridge-enabling workaround.

- **VZ (#191):** drop `"bridge": "none"` from `vz/daemon.json`. The vfkit guest
  kernel already has the netfilter/iptables NAT the bridge driver needs, and the
  image already sets `net.ipv4.ip_forward=1`.
- **Firecracker (#192):** the microVM's custom kernel shipped with `NF_TABLES`
  off, so dockerd couldn't create the `nat DOCKER` chain. The kernel-config
  fragment now asserts the `nf_tables` + `nft_compat` NAT path and the
  `x_tables` extensions Docker's rules use (all `=y` — a microVM has no loadable
  modules); `daemon.json` drops `"bridge": "none"` + `"iptables": false`; and
  the Dockerfile adds `net.ipv4.ip_forward=1` (the other half of outbound NAT,
  which FC was missing). Validated end-to-end on real FC hardware: clean boot
  with the bridge enabled, `docker0` present, published-port DNAT and outbound
  MASQUERADE both working.

### `--local-dir` provisioning no longer silently skipped (#190)

On a `--local-dir` shed, provisioning could be silently skipped (~1-in-6 on a
fast VZ host): `LoadConfig` read `.shed/provision.yaml` immediately after the
project mount, but the VirtioFS mount syscall returns before the host share is
coherent, so the read momentarily saw the file missing or empty and skipped all
hooks. `LoadConfig` now reads through a probe that distinguishes a genuinely
absent config from an unsettled mount and retries with backoff — a bare shed
with no config pays zero latency; a project landing dir retries until the mount
settles.

### shed-extensions v0.3.7 — credential-helper fix (#192)

Both images bump `SHED_EXT_VERSION` `v0.3.2 → v0.3.7`. The guest
`docker-credential-shed` helper now emits the standard `credentials not found
in native keychain` sentinel, so anonymous public image pulls work with
`credsStore=shed` intact (previously a misbehaving helper could block pulls).

### Docs (#189, #191, #192)

Refreshed the provisioning guide for the Docker-capable `full` image (the
docker-compose service pattern, an "installing language toolchains" section for
uv/bun/SDKMAN, and the `/etc/profile.d` / `/etc/environment.d` PATH-and-env
caveats for `shed exec`), added Gradle/TypeScript/Python provisioning tutorials,
and corrected stale image-variant claims (`base`/`extensions` don't ship Docker;
`full` ships Docker + mise + bun, not system Node/Python).

## v0.6.4 — 2026-06-07

Home-rooted workspaces: a shed's repo and mounted directories now live under
the home directory instead of the magic `/workspace` path, plus a new
`--add-dir` flag for mounting reference projects alongside a primary. The
server-config `credentials:` section is renamed to `mounts:`.

### Home-rooted workspaces (#188)

`/workspace` is removed (clean break). A bare shed lands in `/home/shed`;
`--repo` clones into `~/<reponame>` and lands there; `--local-dir` mounts a host
directory at `~/<basename>` and becomes the landing directory; the new
repeatable `--add-dir` (requires `--local-dir`) mounts additional host
directories at `~/<basename>` each as reference siblings. Two mounts can't share
a basename, and dotfile-style basenames are rejected. Interactive logins
(`console`, `attach`, raw `ssh`, VS Code Remote-SSH) and `shed exec` start in the
shed's landing directory. Project directories mount via VirtioFS (VZ) / 9P (FC),
each with a unique tag.

**Breaking:** pre-existing sheds created with `--local-dir` should be recreated —
their mount is not migrated and won't reattach on restart; other existing sheds
now land in `/home/shed` rather than `/workspace`.

### Config: `credentials:` renamed to `mounts:` (#188)

The server-config `credentials:` section is renamed to `mounts:` (identical
shape). The deprecated `credentials:` key still works as a fallback when
`mounts:` is absent; an explicit `mounts: {}` wins.

## v0.6.3 — 2026-06-06

Image refs that no longer need re-pinning each release; quieter,
self-observable host-agent reconnects; and a Firecracker networking fix.

### Image refs resolved from the server version (#187)

`default_image` / `image_aliases`, when unset, are now synthesized from a
release `shed-server`'s own version and resolved once at config load — so
`create`, image-prune reachability, and `/info` all see concrete refs,
without hand-editing pinned image tags on every upgrade.

### SDK: reconnect-log dedup + connection state (#186, #182)

The host-client SDK no longer logs a `WARN` on every reconnect attempt — a
persistently-down or namespace-conflicting server used to flood the log
(observed at 21 MB downstream in `shed-host-agent`). It now logs once on the
down-transition and `DEBUG` while it stays down. New `HostClient.Status()`
exposes per-namespace connection state (connected / reconnecting + reason),
so a host agent can report its own health without scraping logs.

### Firecracker: IP-conflict detection, netlink retry, TAP cleanup (#185)

Hardens the Firecracker network allocation path (Linux-only): passive
netlink-based IP-conflict detection in TAP/IP selection, netlink retry, and
TAP cleanup.

### Docs (#184)

Discovery docs cut to release shape.

## v0.6.2 — 2026-06-06

Image-pull overhaul: faster, clearer, and smaller. Pulls now download
blobs in parallel, render Docker-style live progress, and skip the layer
tarballs the host never boots from. **Non-breaking** — see
`https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.6.1-to-v0.6.2.md` for the one behavior change
(boot-only pulls).

### Boot-only image pulls (#179)

`shed image pull` and `shed create` now pull **boot-only** by default —
config + kernel + initrd + erofs, but not the OCI layer tarballs (the
host boots from the erofs and never reads them), cutting roughly 40% of
the download and on-disk size of a typical image (measured: VZ base
945→540 MB, FC base 539→333 MB). `--with-layers` pulls the full image or
hydrates a boot-only one; `shed image push` of a *pulled* image needs it
first (it fails a clear preflight, HTTP 409, otherwise). Building your
own image is unaffected — `shed image build` produces its layers locally.
`shed image ls` gains a `LAYERS` column (`full` / `boot-only`) and SIZE
now reflects real on-disk usage.

### Parallel blob downloads (#177)

Image blobs (layers + kernel/initrd/erofs) download concurrently, bounded
by a new `pull_concurrency` server config (default 3) — ~2× faster on a
high-latency link. Per-digest singleflight dedup; the first error cancels
the group; no tag advances on a partial pull.

### Docker-style live progress (#174, #175, #176, #178)

`shed image pull` and the pull leg of `shed create` render live per-blob
progress bars on an interactive terminal (size, percent, ✓), backed by a
structured byte-level progress wire format gated behind a `?progress=blob`
opt-in (so line-mode and older clients are byte-for-byte unchanged).
Piped / `--json` output is unchanged. Cached layers are now reported
("already present") instead of leaving gaps in the layer counter.

### Docs (#180, #181)

Image pull / build / push / on-disk architecture folded into the
[Images reference](docs/reference/images.md); new v0.6.1→v0.6.2
[upgrade guide](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.6.1-to-v0.6.2.md).

## v0.6.1 — 2026-06-03

### Images API: `alias` + `is_default` metadata (#171)

`GET /api/images` (and `shed --json image ls`) now label each config-sourced
image with its friendly `image_aliases` key (`alias`) and flag the
`default_image` entry (`is_default`). Both fields are additive and
`omitempty`, so existing clients and the `shed image ls` table view are
unchanged. This lets the shed-desktop New-Shed picker list aliases by name
with the default preselected, instead of requiring a raw ref. Also corrects
the documented `source` values to `config` / `user` / `dangling`.

## v0.6.0 — 2026-06-03

Image-system milestone: VM images move to a **Docker-style, ref-keyed
identity model**, replacing the old `_base`-tag / `base_rootfs` scheme.
This is a **breaking config change** — read
`https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.9-to-v0.6.0.md` before upgrading. The work lands in
three parts (the breaking core, an additive UX layer, a docs pass) plus
a CI-auth follow-up.

### Breaking: ref-keyed image identity + `pull_policy` (#168)

**Why**: a real upgrade-day failure — after a brew bump + config edit,
`shed image ls` still showed an internal `_base` tag pinned to the old
version, the old blob was un-addressable, and `shed create` silently
reused it.

Config keys change (the loader now **rejects** the removed keys rather
than silently ignoring them, which would recreate the original bug):

| Old (≤0.5.9) | New (0.6.0) |
|---|---|
| `base_rootfs: <ref>` | `default_image: <ref>` |
| `images: {…}` | `image_aliases: {…}` (optional) |
| _(none)_ | `pull_policy: missing` *(missing\|always\|never)* |

- **Identity is the Docker ref**, resolved O(1) via a
  `refs/<sha256(ref)>.json` sidecar index; `_base` is gone everywhere
  user-visible.
- **`pull_policy`** enforced in `EnsureImage`: `missing` (cache, pull if
  absent), `always`, `never`. A configured version bump is now a cache
  miss → auto-pull on next create.
- **`ls`/`rm`/`prune` are ref-keyed**: `rm` takes a ref/digest/label,
  blocks only on live shed/snapshot pins, and leaves the blob for prune
  (Docker model); prune protects the configured `default_image`/alias
  digests.
- **Packaging**: template, brew formula, example/dev configs migrated.
  New `shed-server config-validate`; the deb postinstall preflights the
  config and **skips the restart** on an un-migrated config (no
  crash-loop).

### Image UX layer (#169)

Additive — no `shed create` / boot-path change.

- **`shed image pull` streams progress over SSE** (like `shed create`),
  with a plain-JSON fallback so a new CLI still works against a pre-SSE
  server.
- **`shed image ls`/`inspect`** display the configured/pulled ref (then
  the manifest source-ref only as a cold fallback), so divergent tags
  (`:latest`, digest pin, mirror) stay in the `config` bucket.
- **`shed image rm`** warns + confirms when the target is referenced by
  server config (`default_image` / `image_aliases`).
- **`shed image prune`** groups output by image (ref + reclaimed size +
  total); `--verbose` lists the constituent blob digests.
- **`shed list -vv`** shows each shed's image as `<label> (sha256:short)`.

### Docs + cleanup (#170)

- Rewrote the residual prose still describing the old `base_rootfs` /
  `images:` / `_base` / tag-auto-discovery model across
  `reference/{images,cli,api}.md`, the VZ/FC setup guides, the
  build-your-own-image tutorial, and `development/testing.md`.
- Bumped stale `v0.5.0-dev` example configs to `v0.5.9`.
- Removed the now-dead `ImageDiskEntry.IsBase` API field.

### Release process

- CI: switched the release-bot token from the deprecated `app-id` to
  `client-id` for `create-github-app-token` v3 (#167).

**Upgrade**: this release changes the config format. Follow
`https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.9-to-v0.6.0.md` — rename `base_rootfs` →
`default_image`, `images:` → `image_aliases:`, and (optionally) set
`pull_policy`. The deb postinstall skips the service restart until the
config is migrated.

## v0.5.9 — 2026-05-31

Substantial maintenance release covering three areas: a complete
rebuild of the developer's local-shed-server validation workflow
(parallel dev server replacing the old swap-the-binary dance),
a hardening pass on the VM lifecycle and packaging (mount retries,
VMM exit verification, .deb postinst restart, `StartShed`
late-failure metadata persistence), and an internal refactor pulling
both backends onto a shared orchestrator `BackendStarter`. Also
adopts the `cc-plugins:release-workflows` convention for the release
pipeline.

No manifest format changes, no image cache wipe required — same
`shed image rm <tag> && shed image prune` upgrade workflow as v0.5.8.

### Parallel dev shed-server workflow (#157, #158, #159, #161, #162, #163)

**Why**: every server-side PR — VZ or FC — now has a one-command
path to validate against the developer's source tree, **without**
the pre-v0.5.9 swap-the-binary workflows that were stateful, hard
to back out of, and easy to leave dirty.

Replaces:

- The Mac "swap brew shed-server binary, run the suite, restore"
  workflow (deleted in #162).
- The Linux/FC "swap the .deb-installed binary on a remote box"
  workflow (deleted in #163).

…with a parallel dev shed-server running **alongside** the brew or
.deb production server on different ports + sockets, driven by new
Makefile targets:

| Target | Platform | What it does |
|---|---|---|
| `make dev-server-up` | Mac | Builds + launches `bin/shed-server` via `nohup` with `SHED_BUILD_TOOLS_REF` inline. Polls `shed -s my-server-dev list` for readiness. |
| `make dev-server-down` | Mac | Graceful TERM (5s budget) then KILL. Idempotent. |
| `make dev-server-up-fc` | Linux remote (`$SHED_FC_HOST=mini3` default) | Cross-compiles for remote GOARCH, scps binary + config, launches via `sudo nohup`. |
| `make dev-server-down-fc` | Linux remote | Same shape as the Mac target. |
| `make install-local-server` | Mac | Earlier-cycle "swap brew binary" path, kept for cases where parallel doesn't apply. Refuses to clobber without `FORCE=1`. (#158) |
| `make restore-brew-server` | Mac | Restore brew binary + clear env + restart brew. No-op when no backup. (#158) |
| `make install-remote-server` | Linux remote | scp + backup + swap + systemd notify. (#159) |
| `make restore-remote-server` | Linux remote | Same pattern as Mac restore. (#159) |
| `make test-integration-local` | Mac | End-to-end integration suite against local-built `shed-server`. (#158) |
| `make test-integration-local-fc` | Linux remote | Same suite, FC backend. (#159) |

The integration suite is the core fixture (#161): a Pytest harness
that bring-up + tears-down sheds against a known-up server, with the
"is the server ready" probe + timing assertions hardened to skip
correctly when the suite runs against a freshly-launched dev binary
(template_fallback cost inflates `agent_ms` ~4 s; not a regression).

The timing gates were split into two narrower regressions (#157):
- `test_create_agent_p50` — agent-phase p50 ≤ per-backend ceiling
  (skipped if any sample triggered `template_fallback`).
- `test_create_rootfs_template_present` — `rootfs_ms ≤ 100 ms`
  (host-side template-cache hit, no in-guest mkfs).

End result: a typical server-side PR cycle is now `make dev-server-up
&& make test-integration-local && make dev-server-down` on Mac, and
the same shape on the FC side. No binary swap, no leftover state.

### Lifecycle + packaging hardening (#150, #151, #152, #156)

**`.deb` postinst now restarts shed-server on upgrade (#150).** The
v0.5.8 → mini2/mini3 rollout surfaced that `sudo dpkg -i
shed-server_0.5.x_amd64.deb` over an existing install left the running
0.5.(x-1) process serving while `dpkg-query` reported 0.5.x — a
silent version skew between the package manager's view and the
actual binary in memory. `packaging/postinstall.sh` now does a
`try-restart` of `shed-server.service` only on **upgrade** (`$2` set);
fresh installs preserve the existing "edit `server.yaml`, then
start" contract. Closes the gap documented as a follow-up in
`https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.7-to-v0.5.8.md`.

**VMM-exit verification + PID-reuse guard on FC (#151).** Three gaps
in the stop/start lifecycle could silently leave shed running a
second VMM under the same name:

1. `stopShedLocked` flipped `meta.Status=stopped`/`PID=0` after
   `vm.Stop()` returned `nil`, even when the post-SIGKILL
   `waitForProcessExit` swallowed its 2s timeout.
2. `StartShed` only checked `IsRunning()` when `meta.Status=Running` —
   a stale `Status=stopped` with the process still alive bypassed
   the guard and spawned a second VMM.
3. FC's `IsRunning()` was a bare `kill -0 PID` check, false-positive
   on PID reuse after a long-stopped shed.

Fixed: lifecycle now verifies actual process exit before flipping
metadata, the start guard runs unconditionally, and FC's running
check cross-references the process command line.

**VirtioFS/9P workspace mount retry (#152).** A single transient
agent-RPC blip during the workspace mount used to kill an entire
10s VM bring-up — the only recovery was `shed delete` + recreate.
Both backends' mount paths now use a small bounded retry envelope
(new leaf package `internal/retry/`, scoped narrowly to avoid the
`config → vmimage → vmutil → config` import cycle that promoting
`withRetry` to `internal/vmutil` would have closed). Brief flakes
no longer escalate to a full failure.

**`StartShed` late-failure metadata persistence (#156).** When
`StartShed` succeeded through `PersistRunningState` and then a
downstream hook failed (most likely `MountLocalDir`, even with
#152's retries — a terminal third-attempt 9P/VirtioFS failure is
still possible), the cleanup stack unwound `remove from vms map` +
`stop VM` but never wrote `Status=Stopped` back to disk. Next list
would show the shed as `Running` with no underlying process. Now
the cleanup explicitly persists `Stopped` metadata as part of the
unwind.

### Internal refactors (#153, #154, #155)

**`StartShed` migrated to orchestrator `BackendStarter` on both
backends (#153 VZ, #154 FC).** Pre-v0.5.9, VZ and FC each had their
own ~200-line `StartShed` that duplicated metadata lifecycle, hook
sequencing, and cleanup unwinding. Both now delegate to a shared
`internal/orchestrator/BackendStarter` that owns the lifecycle
contract; each backend supplies only the actual VMM-bringup steps
via the `Starter` interface. Cuts each backend's bring-up code by
roughly half and gives the lifecycle a single source of truth (set
up to make #151's hardening simpler to land — the verification
logic now lives in one place, not two).

**Deleted `Backend.GetNetworkEndpoint` (#155).** Vestigial — zero
callers via the interface. The API layer's network-routing
(`internal/api/connect.go`) uses `Backend.DialService`, and
`Shed.IPAddress` is populated directly in each backend's
`metadataToShed`. The method was flagged as "a lie" in the
discovery doc (VZ returned a hardcoded `"127.0.0.1"`). Deleted
rather than typed-up; the contract is now `DialService`.

### Documentation (#160, #164, #165)

- **Integration suite workflow + e2e validation discipline (#160).**
  Documents the parallel-dev-server flow (post-#157/#158/#159) as the
  primary path for server-side PR validation, with the swap workflows
  deprecated and slated for deletion in the next cycle.
- **Retired discovery doc (#164).** `docs/discovery/integration-suite-server-coverage.md`
  is closed-out — every gap it identified is now addressed by #157-163.
- **Pre-release validation for build-tools + base image changes
  (#165).** New section in `docs/development/releasing.md` covering
  when `scripts/release-validation.sh` is the right gate (any change
  to `build-tools/`, `firecracker/`, `vz/`, `initramfs/`, or
  `scripts/build-*.sh`) vs the lighter local check (everything else).

### Release process — convention adoption (#166)

Adopts the `cc-plugins:release-workflows` convention now used by
every other repo in the constellation (strix, roost, prox, codelens,
envsecrets, shed-extensions). Net effect for maintainers: one
command (`/release-workflows:release vX.Y.Z`) handles changelog +
plugin.json bump + commit + tag + push, replacing the prior
"tag-then-let-CI-bump-plugin.json" pattern.

Specifically:

- **`HOMEBREW_TAP_TOKEN` + `APT_DISPATCH_TOKEN` PATs retired.** Both
  are now minted at workflow time as scoped `charliek-release-bot`
  GitHub App tokens (`owner: charliek` + `repositories: homebrew-tap`
  / `apt-charliek`) with `permission-contents: write` defense-in-
  depth. GoReleaser still reads `HOMEBREW_TAP_TOKEN` from env (it's
  token-source-agnostic); the workflow now sources it from
  `steps.tap.outputs.token`.
- **`sync-version` job deleted.** Plugin.json is now bumped LOCALLY
  by `/release-workflows:release` before tagging (the convention's
  source-tree-bump-local rule). Replaced by an inline
  `Verify plugin.json matches tag` jq cross-check in the `release`
  job that fails the release loud if a developer ever tags the
  wrong commit instead of silently fixing it up.
- **`actions/create-github-app-token@v3`** on both new mint steps
  (Node 24; resolves the upcoming Sep 2026 Node 20 EOL on GHA
  runners).
- **Branch protection ruleset on `main`** with the App
  (`charliek-release-bot`, id `3902108`) + admin role (id `5`) in
  `bypass_actors`. Previously shed had no branch protection at all.
- **New `sanity-check-app.yml`** (manual workflow) verifies the
  release-bot App reaches `charliek/shed` + `charliek/homebrew-tap`
  + `charliek/apt-charliek` before each release. Both runs validated
  before this release.
- **New `RELEASING.md`** — per-repo policy + failure-mode table +
  break-glass recovery runbooks.
- **`scripts/release/update-version.sh`** (new wrapper around the
  existing `scripts/set-version.sh`) adds a jq-verify of the bump,
  defending against the silent-failure mode of `set-version.sh`'s
  regex substitution if the JSON ever gains a nested `"version"`
  field.

All Docker pushes (build-tools + 6 image variants) intentionally
stay on `GITHUB_TOKEN` — canonical pattern for same-repo ghcr.io
packages, no need for an App token. The strict job ordering
(build-tools → vz+fc → smoke → release) is preserved; it's the
v0.5.2-era race fix that ensures the apt-charliek dispatch only
fires after every referenced ghcr image is live.

## v0.5.8 — 2026-05-29

Maintenance release closing two operational bugs surfaced while rolling
v0.5.7 out to mini2 / mini3 / the mac, plus a documented playbook for
the routine "I upgraded shed, clean up the old images and reclaim disk
space" workflow. No manifest format changes, no image cache wipe
required — not the v0.5.1 → v0.5.2 kind of upgrade.

See [https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.7-to-v0.5.8.md](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.7-to-v0.5.8.md)
for the operator upgrade steps and the cleanup playbook.

### `shed image prune` now protects tagged manifests (#147)

Pre-v0.5.8 prune followed Docker's "tags are informational" model: only
sheds, snapshots, and in-flight create markers protected blobs. That
made `shed image pull <tag> && shed image prune` a footgun on a fresh
host — prune deleted the manifest just pulled (no shed was yet pinning
it), either leaving the tag pointing at a missing blob or silently
reverting it to an older locally-cached manifest. mini2 saw `base` flip
from the v0.5.7 manifest back to a v0.5.3 manifest with the missing
`zip`.

v0.5.8 makes tags protective: the prune walker now treats every tag's
manifest digest as live, including the manifest's transitive blobs
(config, layers, kernel, initrd, rootfs erofs). The documented cleanup
workflow is now `shed image rm <tag>` first, then `shed image prune` —
same shape as Docker's `docker rmi` followed by `docker image prune`.

`vmimage.ProtectiveRefs()` and the relevant CLI docs were updated to
match. Four new unit tests in `internal/vmimage/manager_test.go` cover
the contract (tag protects manifest + transitive blobs; untag-then-
prune deletes the orphan; prune handles a stale tag without panic;
shed-pinned manifests still protected). Two existing `internal/vz`
prune tests were updated to untag their dangling fixtures up-front (the
snapshot-pin test already followed this pattern).

### Local image builds pin the Ubuntu kernel package (#148)

Pre-v0.5.8 `initramfs/Dockerfile` and `vz/Dockerfile` each installed
the `linux-image-virtual` apt metapackage independently. The two
installs run in separate `docker buildx build` invocations with their
own BuildKit cache; when those caches diverged (common in iterative
local rebuilds via `./scripts/build-vz-rootfs.sh`), the initramfs's
staged `erofs.ko` + `libcrc32c.ko` targeted a different kernel ABI
than the booted `vmlinuz` and the VZ guest panicked with
`SHED-INIT-03: failed to mount /dev/vdb at /lower (erofs)`.

GitHub Actions builds were safe (fresh BuildKit cache per runner), so
**published images on ghcr.io are unaffected**. The bug only bit
operators iterating on the image scripts locally.

v0.5.8 pins both Dockerfiles to `ARG LINUX_IMAGE_VERSION=6.8.0-124`
and installs `linux-image-${LINUX_IMAGE_VERSION}-generic` directly. A
new `make check-kernel-pin` target (wired into `make check`) fails
the build if the two values drift apart. The `initramfs/Dockerfile`'s
module-staging `find` is scoped to the pinned kver explicitly so a
wrong pin fails fast rather than silently picking a stale module.
`firecracker/Dockerfile` is intentionally not pinned: the FC rootfs
uses the custom `KERNEL_TAG`-built kernel and doesn't install
`linux-image-virtual` at all; FC's initramfs IS the same artifact
`initramfs/Dockerfile` produces, so pinning that file covers the FC
initramfs path automatically.

`docs/reference/images.md` gains a "Kernel version pinning" section
explaining the ARG, the bump procedure, and the FC carve-out.

### Documentation (#149)

New `https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.7-to-v0.5.8.md` with operator upgrade steps
for both Linux/.deb (with an explicit `systemctl restart shed-server`
callout — the .deb postinst doesn't restart automatically, tracked as
a follow-up) and macOS/brew (with the manual `server.yaml` images-map
bump that brew doesn't manage). Includes the four-step image cache
cleanup playbook covering both the shed-server image store and the
local Docker layer cache. `mkdocs.yml` nav updated; `images.md`
cleanup section cross-references the new page and now correctly
reports that tags are protective.

## v0.5.7 — 2026-05-29

Minor release with a **substantive behavior change to the SSH command
channel** (#131) plus the **consistency & simplicity refactor cycle**
from `docs/discovery/platform-runtime-optimization.md` §15 Phase 1+2
landing as one bundle. Also ships the §16 integration test suite (live
on both backends), a `shed-extensions` v0.3.2 bump, and `zip` in the
base images.

### Behavior change — raw SSH is now POSIX-shell by default (#131)

`shed-server` now wraps the SSH command channel server-side in
`bash -lc <raw>` (PR #146). This makes raw `ssh shed 'cmd | pipe'`
Just Work like every other dev VM (Docker, Codespaces, Coder,
devcontainers, Zed Remote-SSH, VS Code Remote-SSH, JetBrains Gateway,
`rsync`):

- Pipes, redirects, semicolons, `$VAR`, `$(…)`, `${…}`, and bash
  builtins all fire on the guest.
- `-l` sources `/etc/profile` + `/etc/profile.d/*.sh` + `~/.profile`,
  so mise, nvm, rustup, and similar PATH-mutating tools take effect
  for SSH-driven commands.

`shed exec`'s argv-literal semantics are preserved: the CLI single-
quote-wraps each argv element before SSH, and bash treats single-
quoted text as literal data. End result — `shed exec name -- echo
'$HOME'` still echoes the literal `$HOME`. The CLI quoter
(`cmd/shed/console.go:validateAndQuoteArgs`) is now the security gate;
a real-bash round-trip test (`TestShellQuoteBashRoundTrip`, 10
metacharacter cases including `$(rm -rf /)`, backticks, embedded
newlines, UTF-8) is the audit. NUL byte rejection added to the
quoter — it's the one byte single-quote wrapping can't safely carry.

Reference docs (`CLAUDE.md`, `docs/reference/cli.md`) rewritten to
reflect the new contract.

**Possible breakage:** anyone whose tooling relied on the old "raw
`ssh shed 'cmd'` runs `cmd` as literal argv (no shell)" semantics
will now see bash expansion. The `shed exec` CLI path is unaffected.

### Code shape (§15 Phase 1+2 — orchestrator refactor)

Same speed (or marginally faster), substantially less code, less
per-backend divergence. Every future feature / speed PR is now a
one-place change.

- **`healthPollInterval` 150 ms → 50 ms** (PR #133). Saves up to
  100 ms per create with zero downside — the agent gets probed a bit
  more often during the first ~1 s of boot, then never again.
- **`backend.Progress` split into `backend.Phase` + `backend.Status`**
  (PR #135). `Phase(ctx, name)` moves the timer; `Status(ctx, message)`
  emits the SSE event. Every call site migrated; the PhaseTimer log
  line now shows no duplicate phase entries.
- **Divergent backend config defaults documented** (PR #136). Per-field
  comments in `internal/config/server.go` explain the "why" of each
  VZ-vs-FC value (e.g. why `StartTimeout` is 60 s on VZ vs 30 s on FC).
- **LIFO cleanup-stack helper** (PR #137). New
  `internal/backend/cleanup.go` provides a `Register("step", fn)` →
  `RunReverse(err)` pattern; both backends' `CreateShed` migrated. ~250
  lines of inline rollback removed; future cleanup logic provably
  correct.
- **Shared `BackendCreator` orchestrator** (PR #138). New
  `internal/backend/orchestrator/create.go` implements the `CreateShed`
  lifecycle once against a small interface; contract tests against a
  mock backend pin the design.
- **VZ + FC `CreateShed` migrated to the orchestrator** (PRs #139 and
  #140). Each backend's `CreateShed` is now a thin `BackendCreator`
  implementation that delegates to the shared orchestrator. The inline
  duplicate code in both `client.go` files is gone.

`StartShed` / `--from-snapshot` orchestrator migration is deferred to
a follow-up (tracked in `docs/discovery/platform-runtime-optimization.md`
§15 as "2e (deferred)").

### Tests

- **§16 integration test suite MVP** (PR #132, plus operator docs in
  #141 and FC e2e calibration in #142). Pytest + subprocess, in-tree at
  `tests/integration/`, managed with `uv`. Five MVP tests parameterized
  over `["vz", "fc"]`; runs against VZ on the mac and FC against
  `mini3` (the brew-installed `my-server` and the SSH-attached
  `mini3` server respectively). `make test-integration` is now the
  canonical "before each PR" check.
- **`test_extensions_image_smoke`** (PR #145). First integration
  coverage for the `extensions` image variant: creates with
  `image="extensions"` and asserts each shed-extensions binary
  (`shed-ext-ssh-agent`, `shed-ext-aws-credentials`,
  `docker-credential-shed`) is present at `/usr/local/bin/` and
  executable. Gate for future shed-extensions bumps.
- **`test_exec_shell.py`** (PR #146). Eight tests × 2 backends that
  encode the #131 security model: five raw-SSH tests prove the
  `bash -lc` wrap fires (pipes, `$HOME`, `$(hostname)`, bash builtins,
  `/etc/profile.d` sourcing); three `shed exec` tests prove argv stays
  literal across the bash reparse.

### Images

- **`zip` added to the base apt-install** (PR #144, closes #129). Both
  VZ and Firecracker Dockerfiles already shipped `unzip`; sdkman,
  gradle wrappers, and any other tool that *creates* zip archives
  needed the matching `zip` packager. Negligible image-size cost
  (~110 KB), parity with `unzip`. Affects all three image variants
  (base / extensions / full).
- **shed-extensions v0.3.1 → v0.3.2** (PR #145). Picks up the upstream
  fixes for Touch ID approval in clamshell mode (#13/#14), Docker
  credential helper PATH under launchd (#15), and a handful of docs /
  Homebrew quality-of-life improvements. Affects the `extensions` and
  `full` image variants (the `base` variant doesn't layer
  shed-extensions).

### Docs

- **Runtime optimization discovery doc updated** (PR #143). §0 records
  §15 Phase 1 (#133, #135, #136), §15 Phase 2 (#137, #138, #139, #140),
  and §16 MVP (#132, #141, #142) all landed on `main`. Per-sub-phase
  `**Status:**` lines added throughout §15a / §15b. §15b 2d / 2e
  reflects the execution-time split (FC `CreateShed` migration vs the
  deferred `StartShed` migration). §15c Phase 3 marked deferred. §16
  milestone block captures the MVP plus the PR #142 calibration finding
  (delete-between-samples + FC ceiling bump 2100 → 2900 ms).
- **Integration test operator guide** in `CLAUDE.md` and the new
  Development → Testing docs page (PR #141).

## v0.5.6 — 2026-05-28

Patch release shipping a **Firecracker-only `shed create` speedup —
~20 % faster** (median wall-clock −450 ms on mini3) — plus structural
test coverage that locks the boot-ordering invariants the speedup depends
on across both backends. Drop-in upgrade from v0.5.5 — no config or
on-disk format changes; the FC win takes effect once the rebuilt FC base
image lands.

### Speed

- **Firecracker firstboot reorder** (PR #126). Order
  `shed-firstboot.service` `Before=ssh.service` only on the FC unit
  (was: also `Before=sysinit.target` / `shed-agent.service` /
  `network-setup.service`). The broad ordering gated `shed-agent` —
  which `shed create` waits on — by firstboot's full crng-blocked
  `ssh-keygen` duration. Measured on mini3 (apples-to-apples, same
  shed-server + same build pipeline, only the `Before=` line differs):
  median `agent` phase **2256 ms → 1804 ms (−452 ms / ~20 %)**; every
  after-sample beats every before-sample. `--repo` creates show **no
  regression** (FC has a static IP — `network-setup` stays fast and
  still gates the agent, so clone has the network when it runs).
  Host-key uniqueness invariant preserved (`Before=ssh.service` keeps
  keygen-before-sshd).

  The same change was deliberately **not** applied to VZ. On VZ the
  identical edit was measured to buy only ~150 ms on plain creates
  (fixed VMM/kernel overhead is the ceiling) *and* to regress `--repo`
  creates by ~450 ms (network readiness no longer overlaps boot — the
  host pays the DHCP wait serially before clone). See
  `docs/discovery/platform-runtime-optimization.md` §14 for full
  measurements and reasoning.

### Tests

- **Guest unit-file ordering invariants locked** (PR #127). Seven
  pure-file-parsing Go tests in
  `internal/vmutil/guest_unit_ordering_test.go` lock the boot-ordering
  decisions across FC and VZ — the FC firstboot `Before=ssh.service`
  edge and bans on the three removed `Before=` tokens; the FC
  `network-setup.service` `Before=shed-agent.service` static-IP
  guardrail; the *intentional* VZ non-changes (broad firstboot ordering
  + `network-setup` agent gating preserved); plus banned `After=`
  tokens on both backends' `shed-agent.service` and `WantedBy=`
  presence on firstboot + network-setup so the edges aren't unreachable
  code. Runs on every PR (no VM needed; GitHub-hosted runners are
  fine).

### Docs

- **Platform runtime optimization writeup updated** (PRs #125, #126,
  #127). §0 now records the corrected understanding — the agent's gate
  in the shipped config is `shed-firstboot` (~633 ms), not the
  projected `network-setup` DHCP wait. New §14 records the full v0.5.6
  measurements (VZ A/B and FC apples-to-apples) plus the failure-mode
  honesty for the security invariant (`Before=` is an ordering edge,
  not failure-propagation). §10 / §13 reframed: 3c is superseded; 3b
  shipped FC-only.

## v0.5.5 — 2026-05-27

Patch release fixing a v0.5.4 regression where the macOS/VZ copy-on-write
upper (the Phase 2 `shed create` speedup) silently failed to activate.

### Fixed

- **VZ upper-template activation** (PR #124). v0.5.4 resolved the
  `shed-build-tools` image tag without the leading `v` (`:0.5.4` instead
  of the published `:v0.5.4`), so the upper-template mint failed and
  `shed create` fell back to the slow in-guest `mkfs.ext4` — the v0.5.4
  speedup did nothing on a fresh install. Fixed by routing all
  build-tools ref resolution through one canonical helper that always
  v-prefixes the release tag. A warm `shed create` on Apple Silicon is
  back to ~1.8s (down from ~6s). Firecracker was unaffected.

## v0.5.4 — 2026-05-27

A performance-and-robustness pass on shed creation, plus plugin
distribution. Drop-in upgrade from v0.5.3 — no config or on-disk format
changes.

### New

- **Copy-on-write upper on macOS/VZ** (PR #119). A new shed's writable
  upper is now cloned (APFS `clonefile`) from a pre-formatted ext4
  template instead of being formatted inside the guest on first boot.
  That removes the multi-second in-guest `mkfs.ext4` from the boot
  critical path — a warm-cache `shed create` on Apple Silicon drops from
  ~5.9s to ~1.7s. The template is minted once via `mkfs.ext4` in the
  `shed-build-tools` container (which now ships `e2fsprogs`) and is
  sparse (~4 MB on disk for a 5 GB filesystem). Best-effort with a safe
  fallback to in-guest formatting, so creation never regresses. VZ only;
  Firecracker's in-guest `mkfs` is already fast (~0.2s) and is unchanged.

- **Per-phase create timing** (PR #118). `shed-server` logs one
  structured timing line per `shed create`, breaking the operation into
  named phases (image, rootfs, vm, agent, mounts, …). Server-log only —
  the CLI output is unchanged; this is a developer signal for seeing
  where create time goes. The agent health-poll interval was also
  tightened (500ms → 150ms).

- **Distributable Claude Code plugin** (PR #117). shed ships as a
  Claude Code plugin.

### Fixed

- **network-setup interface-rename robustness** (PR #123).
  `network-setup.sh` now re-resolves the network interface on each poll
  rather than latching a name the kernel may rename (`eth0 → enp0s1`),
  and the Firecracker script detects the interface dynamically instead
  of hardcoding `eth0`. Prevents a ~30s boot stall if network setup runs
  before the rename — a latent issue today, and a prerequisite for moving
  first-boot identity setup off the create critical path.

## v0.5.3 — 2026-05-25

Follow-up to v0.5.2's architectural fix. Two small features and a
big cleanup. No format changes, no breaking changes — drop-in
upgrade from v0.5.2.

### New

- **`shed-server doctor`** (PR #108). One-pass health report
  against the local Firecracker install. Each check reports
  `PASS` / `WARN` / `FAIL`; exits non-zero if any `FAIL` fires.
  Covers: KVM readable, docker on PATH, firecracker binary
  present, server.yaml parses, kernel_path sanity, bridge
  interface state, every installed tag's manifest + erofs blob
  chain, every enabled extension's manifest, systemd unit
  active. Honors `--config` so it reports the actual file in
  use, not a guess. Linux-only. Run it first when something
  feels off.

- **Registry-pull retry envelope** (PR #108). Wraps the two
  network-touching calls (`remote.Get` for the manifest
  descriptor, `remote.Layer + Compressed` for each loose blob)
  in a 3-attempt exponential backoff (1 s, 4 s). Retries on
  transient shapes — `net.OpError`, `io.EOF` /
  `io.ErrUnexpectedEOF`, `transport.Error` 5xx + 429, plus
  case-insensitive DNS / connection-reset / TLS-handshake-timeout
  string fallbacks. 4xx errors and context cancellations
  short-circuit so the user sees real diagnostics immediately.
  Closes a class of "shed-server pull-images failed because
  ghcr blipped for 200 ms during the kernel blob fetch" papercuts.

### Improved

- **File-credential migration hint** (PR #108). When a server.yaml
  credential's `source` is a regular file (not a directory) the
  validator now embeds the exact `~/.shed/sync.yaml` snippet the
  user needs, with name + source + target substituted in — lifts
  the error from "what do I do now?" to "paste this."

### Removed

- **Docker-daemon fallback dead code** (PR #107, -558 lines).
  v0.5.2 already made the on-host `mkfs.erofs` + docker-create +
  docker-export flatten path unreachable; this release deletes the
  dead implementation:
  - `internal/vmimage/manager.go`: `convertAndInstall` method;
    fallback branches in `EnsureImage` and `PullImage` — both now
    surface the registry pull error verbatim instead of the old
    "registry pull and docker fallback both failed" compound
    message.
  - `internal/vmimage/convert.go`: `convertFromDockerExport` and
    its helpers (`gzipFileWithDigests`, `mustBlobPath`,
    `dockerCreate`, `dockerExport`, `dockerRemove`,
    `dockerRunScript`, `extractKernel`, `extractInitrd`).
    `Convert()` now requires `OCIArchivePath`.
  - `internal/vmimage/cache.go`: `EnsureLowerFromManifest` (the
    local mkfs.erofs invocation), `CacheLowerExists`,
    `RemoveCachedLower`. Survivors: `CacheLowerPath`,
    `CacheLowerSize`, `CacheLowerExt` — still used by
    `PruneImages` to sweep v0.5.1-era legacy cache files during
    the upgrade window.
- **`erofs-utils` dep dropped** from both the brew formula and
  the deb. Hosts running shed-server no longer invoke
  `mkfs.erofs` anywhere. `apt remove erofs-utils` is safe after
  upgrade.

### CI

- Linux smoke gate (added in v0.5.2) now runs on every PR
  against this release line too — both v0.5.3 PRs were validated
  end-to-end on a fresh ubuntu-latest runner before merge.

### Net diff

```
v0.5.2 → v0.5.3:  9 files changed, +752 / -678 lines
```

## v0.5.2 — 2026-05-25

### Overlay-stability release

v0.5.1 shipped an end-to-end-broken Linux install: the on-host
`mkfs.erofs --tar=f -E force-inode-compact -z lz4` invocation in
`internal/vmimage/cache.go` triggered a writer bug in `erofs-utils`
1.7.1 (Ubuntu noble, Pop!_OS 24.04, the apt-charliek deployment
targets — and the version most distros currently package) where
inodes were marked as using big pcluster without the matching
superblock feature flag. The guest kernel then rejected the rootfs
at boot with `erofs: per-inode big pcluster without sb feature for
nid N`, `z_erofs_read_folio: failed to read, err [-117]`. Userspace
couldn't read /workspace and `shed create` failed at the 9P mount
step. The Docker backend and macOS VZ stack were unaffected; only
Linux+Firecracker was broken.

v0.5.2 moves `mkfs.erofs` off the host entirely. The image producer
mints the read-only rootfs erofs once at publish time inside the
new pinned `shed-build-tools` container, then ships the result as a
content-addressed OCI blob carried by a new manifest annotation.
Hosts download the blob and mount it directly — no local
`mkfs.erofs`, no host-distro variance in the on-disk filesystem
layout, no ~30 s mkfs step at first `shed create`. Net disk usage
on hosts drops ~37 % per cached image (the duplicate
`cache/<digest>.erofs` file goes away — the blob *is* the cache).

#### Breaking changes

- **Pre-v0.5.2 images are rejected at boot.** Cached images from
  v0.5.1 or earlier lack the new
  `io.shed.rootfs.erofs.digest` annotation and fail with a precise
  error pointing at the upgrade command. No silent fallback. **See
  the [v0.5.1 → v0.5.2 upgrade guide](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.1-to-v0.5.2.md)
  for the required `shed image rm` / `shed-server pull-images`
  sequence — users upgrading from v0.5.1 must wipe their cached
  images and re-pull.**
- **Host-side `erofs-utils` is no longer required.** Existing
  installs can `apt remove erofs-utils` after upgrade (the deb's
  declared `Depends:` will be relaxed in a follow-up; it currently
  still pulls erofs-utils as a transitive courtesy, harmless dead
  weight).
- **`shed exec` argv handling (carried from rev 1 of this changelog;
  same notes apply).** The backend no longer wraps non-empty argv
  in `bash --login -c "<joined argv>"` — argv is exec'd directly,
  Docker-style. Tools installed via rustup / mise / nvm / `~/.profile`
  PATH additions need an explicit `shed exec name -- bash -lc 'tool'`
  to source those startup files; the v0.5.1 wrapped path silently
  mangled pipes, redirects, and nested quotes through the SSH
  argv-as-string round-trip and is gone.

#### Architecture

- **New `ghcr.io/charliek/shed-build-tools:vX.Y.Z` image** (PR #103)
  carries pinned versions of the binaries shed invokes during
  image publish — currently `erofs-utils` v1.9.1 built from upstream
  source, `mkfs.erofs` / `dump.erofs` / `fsck.erofs`. Tagged in
  lockstep with shed-server releases. See
  [`docs/reference/build-tools.md`](docs/reference/build-tools.md)
  and the new `build-tools/` directory.
- **`io.shed.rootfs.erofs.digest` annotation** (PR #104) on every
  shed-built manifest points at the prebuilt erofs blob. Pull and
  push paths walk the annotation alongside
  `io.shed.kernel.digest` / `io.shed.initrd.digest` (same loose-blob
  pattern). `resolveManifestLower` now resolves the annotation to
  a blob path; the legacy `cache/sha256/<manifest-digest>.erofs`
  materializer is unreachable and gets fully deleted in v0.5.3.
- **`shed image build --build-tools-version <tag>`** pins the
  build-tools image the CLI invokes when minting the erofs.
  Defaults: release builds resolve to `ghcr.io/.../shed-build-tools:vX.Y.Z`
  matching the shed CLI's own version; dev builds resolve to a
  locally-built `shed-build-tools:dev` (no registry round-trip).

#### Operations

- **`resolveBaseRootfs` populates `Digest` on warm-cache hits** (PR
  #102) so `EnsureImage` no longer returns an empty digest that
  the backend defense layer would reject as "image resolved to a
  path outside the blob store." Without this fix any v0.5.x
  default `shed create` (no `--image` flag) against a server with
  the base image already pulled would hit the defense.
- **New `scripts/smoke-test-linux.sh` and `.github/workflows/smoke-linux.yml`**
  (PR #105) install-only smoke that gates every push to `main` and
  every release tag. Catches the v0.5.1 regression class (binary
  builds + unit tests pass, fresh apt install does not).
- **Sequenced release workflow** (PR #106) — `release.yaml` is gone;
  the goreleaser + apt-charliek dispatch jobs now live in
  `publish-images.yaml` after `publish-build-tools` →
  `publish-vz` / `publish-fc` → `smoke`. Eliminates the parallel
  race where the deb could go live on apt-charliek before its
  referenced ghcr images existed.

#### Documentation

- **New `docs/reference/build-tools.md`**: shed-build-tools image
  purpose, versioning, bump procedure.
- **New `https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.5.1-to-v0.5.2.md`**: required wipe + pull
  sequence, rationale for no on-host fallback, rollback notes.
- **Refreshed `docs/reference/images.md`** and `storage-model.md`:
  prose updated for the erofs-as-blob model; removed `mkfs.erofs`
  prerequisite from the "what hosts need" section.
- **`CLAUDE.md`** updated with the new model.

## v0.5.1 — 2026-05-22

### Flatten + host-native materialize

- **One flattened erofs lower per OCI manifest** replaces the
  multi-layer overlay + per-layer materialize VM. On both Linux and
  macOS, shed now reads every layer of an OCI manifest in order,
  applies OCI whiteouts (`.wh.foo`, `.wh..wh..opq`), and feeds the
  merged tree to `mkfs.erofs --tar=f` to produce one content-addressed
  erofs file at `{imagesDir}/cache/sha256/<manifest-digest>.erofs`.
  Boot becomes "mount one read-only lower + per-shed writable upper +
  overlay." This is the same pattern Lima / Colima / OrbStack /
  Podman Machine v5+ use.

- **Image sizes** stayed at the v0.5.1 plan numbers from earlier
  pre-release commits (drop nano/vim/jed/htop + locale strip, drop
  Cursor CLI from full, Bun replaces Node+Python+uv,
  linux-image-virtual instead of -generic, Docker moved to full). VZ
  full is ~50% smaller compressed than v0.5.0.

- **Vsock fix on VZ:** `linux-image-virtual` ships a minimal recommended
  modules tree without `vmw_vsock_virtio_transport[_common]`. The VZ
  rootfs Dockerfile now derives the matching
  `linux-modules-extra-<kvers>-generic` package name from the
  installed kernel and installs it alongside, so shed-agent can open
  its vsock listener.

- **systemd-firstboot.service is now masked** in the VZ rootfs. With
  the transient `/etc/machine-id → /run/machine-id` symlink, systemd
  evaluates `ConditionFirstBoot=yes` on every boot and the interactive
  wizard would block `sysinit.target` → `multi-user.target` →
  `shed-agent.service` indefinitely on `/dev/console`.

- **Boot-log preservation:** failed `CreateShed` paths now copy
  `console.log` to `{imagesDir}/../logs/<name>-<timestamp>.log` before
  the instance dir is removed. No more "rerun and hope it repeats"
  debugging.

### Required cleanup on upgrade

The cache layout changed from `<layer-digest>.{erofs,ext4}` to
`<manifest-digest>.erofs`, and the new prune walker only recognizes
`.erofs`. v0.5.0 `.ext4` cache files become orphans — wipe the cache
dir once on upgrade. The cache lives under `{images_dir}/cache/`, so
the exact path depends on backend config:

```bash
# Mac (VZ default)
rm -rf ~/Library/Application\ Support/shed/vz/cache
# Linux (Firecracker default — uses images_dir/cache)
rm -rf /var/lib/shed/firecracker/images/cache
```

`shed image prune` will GC any orphaned `.erofs` files automatically
on subsequent runs.

### New runtime dependency

`mkfs.erofs` (from `erofs-utils`) must be on PATH on the host running
`shed-server`:

- macOS: `brew install erofs-utils`
- Debian/Ubuntu: `apt install erofs-utils`

Shed errors at first materialize attempt with an install hint if
absent.

### Other

- `EnsureImage` prefers registry-direct pull over docker-export
  (closes #98). Cuts cold-start materialize wallclock on first pull,
  and produces multi-layer manifests with the shed-overlay initrd
  annotation rather than single flattened blobs.
- Local tags always win over the configured registry ref. Previously
  the server config's `ref:` had to match the manifest's
  `io.shed.source-ref` exactly, which broke local rebuild workflows.
- `shed image build` derives `--source-ref` from `shed version` so
  the published annotation tracks releases automatically.
- Initramfs no longer ships `mkfs.erofs` + `libgcc_s.so.1` + busybox
  tar/gunzip — materialize happens host-side, the initrd just mounts.
  Initramfs shrinks ~5-10 MB.
- `internal/firecracker/kernel-config-docker.fragment` keeps
  `CONFIG_EROFS_FS=y` so the Firecracker kernel can mount erofs
  without the host insmod choreography.

## v0.5.0 — 2026-05-18

### Release-readiness fixes

- **`shed image push --local` works from a Linux runner pointing at a
  `default_backend: vz` config.** The publish workflow stages a small
  config file with the relevant backend block; on the `ubuntu-24.04-arm`
  runner that meant `vz:`, which the strict validator rejected
  (`vz backend is only supported on macOS`). Added
  `config.LoadServerConfigForCLI` + `ServerConfig.ValidateNoHostCoupling`
  for the image-only flows that never start a VM. Callers that *do* start
  a VM (shed-server serve) still use the strict path.
- **`shed image build` picks the right tag prefix AND `io.shed.source-ref`
  for cross-builds.** The PR #92 fix corrected `--platform` for
  `--target shed-vz-*` invocations from a Linux runner, but the tag
  prefix (`shed-fc-` vs `shed-vz-`), kernel-extraction flag, and initrd
  flag were still derived from `runtime.GOOS` — so a Linux-built
  `shed-vz-full` image landed on disk tagged `shed-fc-full:latest` and
  its manifest's `io.shed.source-ref` annotation lied accordingly. The
  per-target table is now centralized and driven off `--target`
  uniformly. Added `--source-ref <ref>` so CI publish workflows can pin
  the annotation to the final `ghcr.io/charliek/shed-*-*:<version>` ref
  the image will be pushed to; without this, the server's
  `resolveImage` cache-hit check (which compares the manifest annotation
  against the configured `ref:`) missed on every subsequent `shed create`
  and forced a re-pull.
- **`shed image build` picks the right `--platform` for the target backend.**
  Previously the CLI inferred the platform purely from `runtime.GOOS`, so
  invoking `shed image build --target shed-vz-*` from a Linux runner (e.g.,
  the `ubuntu-24.04-arm` GitHub Actions runner used by the publish workflow)
  silently flipped to `linux/amd64`, which then crashed the per-layer ext4
  materialization step with `exec format error`. The CLI now inspects
  `--target shed-vz-*` / `shed-fc-*` and picks `linux/arm64` / `linux/amd64`
  accordingly; an explicit `--platform <plat>` flag is available as an
  override.
- **`POST /api/images/pull` no longer 405s.** A chi router precedence
  bug routed `POST /api/images/pull` to the parametric
  `DELETE /api/images/{name}` handler, returning `405 Method Not Allowed,
  Allow: DELETE`. Fixed in `internal/api/server.go` by mounting the
  static `/pull` route before the parametric `/{name}` sibling.
- **Legacy bundled-blob layout now surfaces an actionable error.**
  v0.4.x users upgrading without wiping `images_dir` previously hit a
  cryptic `... is a directory` error. `internal/vmimage/ocilayout.go`
  now detects this case and wraps it as `ErrLegacyBundledBlob`; the CLI
  surfaces a message pointing the user at [`https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.4-to-v0.5.md`](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.4-to-v0.5.md).
- **`image has N layers (max 16)` rejection now includes a recovery
  hint.** `internal/vmimage/registry.go` extends the pull-time
  `MaxLayers` error with concrete next steps (wait for the v0.5.0+
  published image, or rebuild locally with the backend's build script).
- **`SHED-INIT-04` panic cross-references the upgrade guide.** The
  initramfs overlay-mount panic in `initramfs/init` now points at
  [`https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.4-to-v0.5.md#shed-init-04-panic-during-vm-boot`](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.4-to-v0.5.md#shed-init-04-panic-during-vm-boot)
  so operators know to refresh the cached initramfs by re-running the
  build script.
- **New top-level [`https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.4-to-v0.5.md`](https://github.com/charliek/shed/blob/v0.9.0/docs/upgrades/v0.4-to-v0.5.md).** Walks v0.4.x →
  v0.5.0 with a "what's new", a keep/lose table, links into the
  backend-specific wipe steps in `vz-setup.md` / `fc-setup.md`, and a
  recovery-scenarios index keyed off the error strings users actually
  see (cryptic "is a directory", `>MaxLayers`, `SHED-INIT-04`, the
  now-fixed 405 on `/api/images/pull`). Added to the MkDocs nav under
  "Getting Started".
- **Getting-started doc gap repairs.**
  [`quick-start.md`](docs/getting-started/quick-start.md) now frames the
  published-vs-source install paths explicitly, routes source builders
  into the backend setup guides instead of dead-ending at `make build`,
  and drops the stale `VERSION=0.3.3` pin in favor of a
  `gh release view`-driven lookup.
  [`vz-setup.md`](docs/getting-started/vz-setup.md) and
  [`fc-setup.md`](docs/getting-started/fc-setup.md) gain a working
  local-build `server.yaml` example (omit `base_rootfs` + `images:`,
  rely on tag auto-discovery, pass `--image <tag>`), demote
  `kernel_path` / `initrd_path` to optional fallbacks for OCI images,
  spell out `shed-server serve --config <path>` (the binary doesn't
  read `~/.config/shed/server.yaml` by default), document `uppers_dir`
  as an optional FC config field that should track non-default
  `instance_dir`, restructure the FC manual-setup section so source
  builders see it as required rather than optional reference material,
  call out the Go-on-host requirement for the FC rootfs build script,
  and reframe `shed server add localhost` so users know it registers
  under the server's `name:` field (with `shed server list` to confirm).
  Concrete `:v0.5.0` placeholders replace the unresolvable `:v{version}`
  pseudo-syntax.

### Storage rewrite (Phase A / B / C)

- **`shed image build` preserves the docker layer structure (multi-layer per variant).** The previous flow flattened every variant to a single layer via `docker create` + `docker export`, defeating cross-variant sharing on disk. The new flow uses `docker buildx --output type=oci,dest=<tar>` and ingests each layer blob into the local store, so `base`, `extensions`, and `full` share their common parent layers byte-for-byte. The `vz/` and `firecracker/` Dockerfiles are consolidated (BuildKit 1.7 `--mount=type=bind` for context staging) to keep each variant under the 16-layer `MaxLayers` cap: VZ ships 5 / 7 / 9 layers and FC ships 6 / 8 / 10. Measured on an arm64 Mac with all three VZ variants built locally: **~5.0 GB total** (1.7 GB blobs + 3.3 GB cache) versus **~12 GB** for the same three under the old flattened model — about **60% less disk** for users who keep multiple variants installed. Single-variant footprint is roughly unchanged; the gain is from cross-variant blob dedup.
- **Multi-layer boot fixes surfaced during validation.** Three latent bugs only triggered once a variant carried more than one lower:
  - **vfkit bootloader cmdline:** `--bootloader linux,kernel=,initrd=,cmdline=…` is comma-separated key=value, and `shed.lowers=/dev/vdb,/dev/vdc,…` embeds commas vfkit interprets as bogus options (`unknown option /dev/vdc`). Switched to the dedicated `--kernel` / `--initrd` / `--kernel-cmdline` flags.
  - **`/proc` mounted after cmdline parse:** the initramfs read `/proc/cmdline` before mounting `/proc`, silently fell through to the legacy `LOWER_DEVS=/dev/vdb` fallback — accidentally correct for one lower, wrong for N. Fixed by mounting `/proc`, `/sys`, `/dev` first.
  - **`overlay.ko` module probe path:** only looked under `/lib/modules/…`, but on Ubuntu 24.04 the `/lib → /usr/lib` symlink lives in the bare-distro layer while the kernel module ships in the APT layer; inside an isolated layer ext4 only `/usr/lib/modules/…` resolves. Now probes both paths in every lower.
- **BREAKING — content-addressed image store + tag indirection (storage rewrite, Phase A):** The flat-file image cache (`{name}-rootfs.ext4` + `.source` sidecar + `.lock`) is gone, replaced by a Docker-style blob store at `{images_dir}/blobs/sha256/<digest>/` with tags at `{images_dir}/tags/<tag>.json`. Image identity is now the sha256 of the produced ext4 bytes. Tags name digests; multiple tags can point at one digest with no extra disk cost. **All existing images and sheds must be discarded on upgrade** — `shed-server` refuses to load v1 instance metadata with a clear delete-and-recreate message. Tag → blob resolution is atomic (tmp + rename), and concurrent EnsureImage/InstallBlob calls serialize per-tag and per-digest via flock. See [`docs/reference/storage-model.md`](docs/reference/storage-model.md) for the layout and lifecycle commands.
- **BREAKING — overlay-in-guest boot (storage rewrite, Phase B):** Each shed now boots from a writable per-shed *upper* (sparse `uppers/<name>/upper.ext4`, default 5 GB) mounted on top of the shared read-only *lower* (the cached blob's `rootfs.ext4`) via a new busybox-based initramfs that builds the overlay and `pivot_root`s into the merged tree. Both backends now pass the initrd from the per-image blob dir and append a second virtio-blk drive for the lower; the kernel cmdline drops `root=` and adds `shed.upper=` / `shed.lower=`. `CopyRootfs` is gone from the create path; new `EnsureUpper(uppersDir, name, sizeBytes)` allocates the sparse upper and the in-guest initramfs `mkfs.ext4`-formats it on first boot. Per-shed disk cost drops from a 2-5 GB rootfs clone to a few hundred MB of written upper, *independent of host filesystem reflink support*.
- **`shed create --upper-size <N>G` + `upper_size_default` config (storage rewrite, Phase B).** New per-shed override (1G-100G validated; integer-overflow guarded) plus per-backend default `upper_size_default: 5G`. Stored as `upper_path` + `upper_size_bytes` in instance metadata.
- **`shed reset <name>` (new, storage rewrite, Phase C).** Wipes and recreates the per-shed writable upper while leaving the shared lower image and `/workspace` (mounted post-boot, outside the overlay) untouched. Requires the shed to be stopped. `Backend.ResetShed` + `POST /api/sheds/{name}/reset` + `SHED_NOT_STOPPED` (409) sentinel.
- **Snapshots capture only the upper (storage rewrite, Phase C).** `shed snapshot create` now clones the per-shed upper instead of the merged rootfs, so snapshots are typically a few hundred MB rather than a full image. Snapshot metadata gains `lower_digest` pinning the underlying-blob digest; spawning from a snapshot inherits the pin. `shed snapshot info` warns when the pinned lower digest is no longer cached (`Lower digest: sha256:... (MISSING — pull or rebuild the image before spawning)`), and `shed create --from-snapshot` fail-fasts with an actionable error pointing at the original image tag.
- **`shed system df` per-shed accounting (storage rewrite, Phase C).** The per-shed row now reports only the writable upper (typically hundreds of MB), and the shared lower image is reported once under `images` rather than duplicated under every shed pinning it. The "physical bytes may overcount shared extents on APFS / reflink" caveat is dropped — the upper/lower split removes the double-counting. CLI numbers should now match `du -k` to within a few KiB.
- **Initramfs build pipeline (storage rewrite, Phase B).** New top-level `initramfs/` directory with a busybox-based init script and a dedicated `initramfs/Dockerfile` for the cpio.gz build. `scripts/build-initramfs.sh` wraps the Dockerfile stage. `scripts/build-{vz,firecracker}-rootfs.sh` stage the initramfs into a tempfile and call the new `shed image install` Go subcommand to atomically install the rootfs + kernel + initrd into the content-addressed blob store, advancing the variant tag. The legacy `scripts/install-blob.sh` (a partial bash re-implementation of the install protocol — no fsync, no flock, no JSON escaping) is deleted; the build pipeline now goes through the same code path as the runtime EnsureImage flow.
- **Metadata schema v2 (FC + VZ).** Instance metadata gains `lower_digest` + `lower_image_tag` + `upper_path` + `upper_size_bytes`, recorded at create time and inherited from snapshots when spawning. Snapshot metadata gains `lower_digest` so spawn-from-snapshot inherits the underlying-blob pin. Pre-v2 metadata loads now error with an actionable message pointing operators at manual `rm -rf` cleanup of the instance directory (since `shed delete` itself goes through `LoadMetadata` and would hit the same error).
- **Refcount-protected prune.** `shed image prune` walks `instances/*/metadata.json` and `snapshots/*/snapshot.json` and removes any blob whose digest has zero shed/snapshot references. Tags do **not** protect a digest (Docker model). `shed image rm <tag>` removes the tag only; the blob persists for `prune` to GC. `shed system prune --images` is wired through the same refcount path. The ref scanner fail-closes on snapshot-load errors so a transient I/O failure can't trick prune into deleting a still-pinned blob.
- **CLI:** `shed image ls` (alias `list`), `shed image rm` (alias `delete`), `shed image inspect <tag-or-digest>`, `shed image tag <src> <new>`, `shed image pull <docker-ref> [-t <tag>]`, `shed image install --rootfs <path> [...]`, `shed reset <name>`. `shed image build` now writes into the blob store and advances a tag — no `.source` sidecar, no `LinkCachedImage` hop. `shed image ls` output gains DIGEST and IN USE columns. `shed image rm` no longer claims `(freed X)` — only the tag is removed; `shed image prune` reclaims the blob. `shed create` gains `--upper-size`.
- **API:** New `POST /api/images/tag`, `POST /api/images/pull`, `GET /api/images/inspect/{name}`, `POST /api/sheds/{name}/reset`. `ImagesResponse.images[]` gains `digest`, `tag`, and `in_use` fields. `Snapshot` wire format gains a transient `lower_cached` bool (recomputed on each read; never persisted). `CreateShedRequest` accepts `upper_size_bytes`. Sentinel error mapping: `ErrShedNotStoppedSentinel` → 409 `SHED_NOT_STOPPED`; `ErrNotSupportedSentinel` → 501 (VZ-on-Linux + FC-on-darwin stubs both map here). Tag and pull request handlers return 400 `INVALID_REQUEST` for malformed JSON / empty fields / unsafe tag names.
- **Server config resolution.** `config.ResolveImage` and `config.ResolveBaseRootfs` look up cached images through the blob-store tag layer. A blob is treated as fresh when its `manifest.source_ref` matches the configured Docker ref; otherwise the resolver returns the Docker ref so `EnsureImage` can pull a new digest and advance the tag.
- **`shed-server pull-images`.** When `base_rootfs` and an `images:` entry share a Docker ref, `_base` is now realized as a tag pointing at the same digest — no hardlink dance needed (the blob is shared by definition).
- **Removed:** `vmimage.{CheckCache,WriteSource,SourceFilename,LinkCachedImage}` and the legacy `*-rootfs.ext4` flat-file layout. `inUseImageNames` closure plumbing replaced by a `vmimage.RefScanner` interface that returns shed + snapshot digest references.
- **Tests:** New `internal/vmimage/blobstore.go`, `refs.go`, plus rewritten manager/convert tests covering digest determinism, install atomicity, refs scanning, tag resolution, and config ResolveImage's tag-aware fast path. FC + VZ test fixtures install fake blobs through the public `vmimage` API rather than seeding flat files.

## v0.4.4

- **`POST /api/sheds` clone failures now reach the SSE stream (#84):** When `git clone` failed inside a freshly-created shed, the failure was logged to journald via `log.Printf` but never emitted on the SSE stream — the API client saw `event: complete` while `/workspace` was actually empty. Both backends (`internal/vz/client.go`, `internal/firecracker/client.go`) now emit a `progress` event with `warning: true` on clone failure, and a `Repository cloned` `progress` event on success. The `repo` phase always has a terminal event regardless of outcome. Shed creation itself is still considered successful when only the clone fails — the shed VM is healthy, the operator can clone manually after fixing whatever — so the schema-additive `warning: true` field is non-breaking for existing SSE consumers. The journald log is preserved for sysadmins.
- **In-VM `~/.ssh/known_hosts` seeded before SSH `git clone` (#85):** PR #58 (v0.4.0) removed the `git_ssh` credential mount that previously supplied both keys and host trust. The shed-extensions ssh-agent forwarding replaces *keys*, but the agent protocol carries no host trust — so a clone of `git@github.com:...` failed immediately with `Host key verification failed` before key auth even ran. The server now writes `~/.ssh/known_hosts` into the VM via the agent (`umask 077`, owned `shed:shed`) before invoking `git clone`, but only when the URL is SSH-form (`git@host:path` or `ssh://...`) — HTTPS / git:// / http:// URLs skip this step. Built-in defaults bake GitHub's published host keys (ed25519, ecdsa, rsa) into the server binary so the common case works with no operator config. No image rebuild needed; `~/.ssh` already exists in v0.4.x rootfs from the existing Dockerfile `mkdir`.
- **New `git.extra_known_hosts` server config:** Optional list of `known_hosts`-format lines that operators can paste in to trust additional SSH hosts (GitLab, GitHub Enterprise, self-hosted Gitea, etc.). Always *additive* on top of the built-in GitHub defaults — OpenSSH treats multiple lines for the same host as any-match-wins, so there's no `disable_default_hosts` flag. Validation runs at server startup: each entry must have at least three whitespace-separated fields and a recognized SSH key type (`ssh-rsa`, `ssh-ed25519`, `ssh-dss`, `ecdsa-sha2-nistp256/384/521`); malformed entries fail server startup with a clear error pointing at the bad index. Generate entries by running `ssh-keyscan <host>` on a trusted machine and pasting the output. Documented in `docs/reference/configuration.md` (new `## Git` section); commented example in `configs/server.example.yaml`. If GitHub or another host rotates keys, operators can extend trust via config without waiting for a release.
- **URL credentials no longer leak into SSE stream or server log:** Defense-in-depth follow-up applied during PR review. The SSE warning emits a fixed-string message (`Failed to clone repository (see server logs for details)`) — never `req.Repo` and never the wrapped `err`, since either could carry credentials from URLs like `https://user:pw@host/repo.git` (or from git/ssh stderr if a future refactor surfaces it into err). The server-side `log.Printf` line still logs the URL — operators need "which repo failed" to debug — but routes it through the new `config.SanitizeRepoURL` helper which strips just the password component from the URL's userinfo while preserving the username, scheme, host, and path. SSH-form URLs (`git@host:path`) and shorthand pass through unchanged.
- **Tests:** `TestCreateShed_SSE_SurfacesProgressAndWarning` (asserts `warning: true` propagates from backend through SSE handler, and that the warning message contains no URL fragments — `git@`, `://`); `TestGitConfigValidate` (table-driven, 11 cases covering valid ed25519/ecdsa/rsa, empty/whitespace/single-field/two-field/unknown-type rejections); `TestBuildKnownHosts_*` (nil cfg, nil git, additivity, exact-match dedupe, CRLF trimming); `TestIsSSHRepoURL` and `TestSanitizeRepoURL` (table-driven URL classification and password stripping). End-to-end validated on local Firecracker — HTTPS clone path emitted the new success event, SSH clone path wrote a 0600 shed:shed-owned `known_hosts` containing all three GitHub defaults plus a configured `gitlab.com` extra, and a malformed config was rejected at server startup. No Dockerfile / rootfs / agent-protocol changes — server-only release; v0.4.x rootfs images work unchanged.

## v0.4.3

- **Snapshot orphan reclamation:** `shed system prune --orphans` now reclaims partial snapshot directories left behind when a host crashes between `rootfs.ext4` and the atomic `snapshot.json` rename. Pre-fix these dirs were invisible to `shed snapshot list` and unreachable to prune; operators had to `rm -rf` manually. Race-safety is via a `.creating` marker dropped (durably, with `syncDir`) at the start of `CreateSnapshot` and removed via `defer` on every exit path. Stale markers (>24h) are treated as crash residue and the dir is reclaimed. Stat errors are fail-closed: a permission/transient I/O failure on either `snapshot.json` or `.creating` reports a `SkippedItem` rather than enqueuing the dir for deletion. Adds the `snapshot_orphan` kind to `FileEntry` / `PrunedItem`.
- **`shed system df` totals:** `SnapshotDiskEntry` now carries an `OtherFiles` slice (mirroring `ShedDiskEntry`), and both backends stat `snapshot.json` alongside the rootfs and add its bytes into the per-snapshot `Total`. CLI counts replace the hardcoded `len(snapshots) * 2` with a sum over `rootfs + OtherFiles`. The "snapshots and sheds spawned from them share extents via reflink" note is reworded so it no longer implies metadata bytes are shared.
- **`--from-snapshot` validation:** Mutual exclusion against `--image` / `--repo` is now wrapped in a new `ErrInvalidShedRequestSentinel` and routed through `mapBackendError` to a uniform 400 INVALID_REQUEST. The API handler keeps `ValidateSnapshotName` and the mutex check pre-SSE (so the SSE path doesn't surface a 200 + streamed error). Adds backend unit tests verifying the wrapped sentinel is returned.
- **`internal/lockmap` (new internal package):** `NamedMutexMap` consolidates the four duplicated per-name mutex maps (`createMu`/`createLocks` + `snapshotMu`/`snapshotLocks` × 2 backends). Zero-value-safe so existing tests that use `Client{}` continue to work without changes. The field rename `createLocks` → `shedLocks` matches the broader semantics already documented (Create/Start/Stop/Delete/snapshot-source — not just Create). Wrapper methods on `Client` are kept so callsites and lock-order docstrings stay put.
- **`TestHandleConnectSuccess` flake fix:** `handleConnect` now wraps the hijacked `clientConn` with `vmutil.BufferedConn` (mirroring the existing pattern in `internal/tunnels/connect.go`) so any bytes the HTTP server pre-buffered past the request headers aren't stranded. Eliminates the "read from VM side: unexpected EOF" failure that intermittently tripped CI on unrelated PRs.
- **Tests:** New `internal/firecracker/system_prune_test.go` (FC had no prune coverage before); new `TestPrune_SnapshotOrphans` table-driven harnesses in both backends; `internal/lockmap/lockmap_test.go` covers serialization + zero-value usage. No image/Dockerfile/rootfs changes — server-only release.

## v0.4.2

- **Snapshots — machine-id regeneration:** Every shed (fresh-create AND snapshot-spawn) now gets a unique `/etc/machine-id` at every VM boot. Pre-fix, `dbus`'s postinst baked a single UUID into the rootfs at Docker build time, so all sheds inherited it; spawning multiple sheds from one snapshot collided on identity. Fixed in both rootfs Dockerfiles via systemd's "transient machine-id" pattern: `/etc/machine-id` is a symlink to `/run/machine-id` (tmpfs), `/var/lib/dbus/machine-id` symlinks to `/etc/machine-id`, and `systemd-machine-id-commit.service` is masked so systemd doesn't replace the symlink with a regular file. PID 1 generates a fresh UUID per boot; nothing persists to disk. **Behavior change:** machine-id regenerates on every boot of the same shed, not just first boot. For applications that key persistent state on machine-id and expect it stable across reboots, recreate the shed instead of stop+starting it. Documented in `docs/reference/snapshots.md`.
- **Snapshots — SSH host key comment:** `shed-firstboot` now sets `/etc/hostname` BEFORE running `ssh-keygen -A`, so cloned sheds' SSH host keys carry the spawn's hostname (e.g. `root@my-spawn`) in the comment field rather than the source's.
- **Snapshots — internal cleanup:** `shed-firstboot` no longer touches machine-id (the previous `truncate + systemd-machine-id-setup` flow was broken — it pulled the source's value back from `/var/lib/dbus/machine-id`). With the rootfs symlink in place, machine-id is handled cleanly by systemd alone.

## v0.4.1

- **Snapshots:** Drop `ConditionVirtualization=vm` from `shed-firstboot.service`. In v0.4.0 the unit was loaded and enabled but never ran on snapshot-spawned sheds because `systemd-detect-virt` returns `docker` inside the Docker-built rootfs (container-y artifacts in `/` confuse detection), and the condition blocked the boot. The shed-firstboot binary already short-circuits when `/proc/cmdline` has no `shed.name=`, so the systemd-side gate was redundant. After this fix, snapshot-spawned sheds get fresh SSH host keys and the correct hostname on first boot. (The machine-id PID 1 caching caveat from `docs/reference/snapshots.md` still applies — fix is queued for a follow-up.)

## v0.4.0

- **Snapshots (new feature):** `shed snapshot create|list|info|delete` plus `shed create --from-snapshot <name>` on both backends (#81). A snapshot captures a stopped shed's rootfs as a named, immutable artifact (mode `0o444`) under a separate `snapshots_dir`; new sheds spawn from it via reflink (APFS clonefile / FICLONE) with their own writable rootfs. Snapshots survive deletion of the source shed and show up in `shed system df` with a reflink double-count note. Mutually exclusive with `--image` and `--repo`; `--local-dir` and credential mounts compose. Snapshot create of a `--local-dir`-backed shed surfaces a warning that workspace contents are not captured. See [`docs/reference/snapshots.md`](docs/reference/snapshots.md).
- **Snapshots — in-guest identity regeneration:** New `shed-firstboot` oneshot service (sysinit.target, before D-Bus / journald / sshd / shed-agent) regenerates `/etc/machine-id`, SSH host keys, and hostname when a cloned rootfs is detected (recorded shed name in `/var/lib/shed/identity.json` mismatches the boot-time `shed.name=` cmdline arg). Backends now append `shed.name=<name>` to kernel cmdline. Idempotent across normal restarts.
- **Snapshots — lifecycle lock broadening (internal behavior change):** `acquireCreateLock` is now a per-shed-name lifecycle lock taken by `Create`, `Start`, `Stop`, `Delete`, and `CreateSnapshot` of a shed-as-source. This closes TOCTOU races between snapshot-of-stopped-shed and concurrent Start/Delete of the same source. New separate `acquireSnapshotLock` keyspace serializes `CreateSnapshot` / `DeleteSnapshot` / `CreateShed --from-snapshot` for the same snapshot name. Lock-order rule: `snapshotLock -> createLock` (no AB-BA cycle). `DeleteShed` of a running shed uses an internal `stopShedLocked` helper to avoid re-entering the non-reentrant mutex.
- **`shed system df` (new):** New `shed system df` and `shed system df --verbose --all` for per-server disk usage reporting (#80). Categories: images (kernel/initrd/cached variants), sheds (rootfs + console logs + sidecars), snapshots, orphans. Returns both logical (apparent) and physical (block) bytes; `Notes` flag APFS clonefile and reflink double-counting.
- **`shed system prune` (new):** Scoped cleanup pass with `--scope images|instances|logs|orphans`, `--until <duration>`, `--dry-run`, and per-server `--all`. Age-based instance prune uses `mtime(metadata.json)` as the "last touched" proxy.
- **Reflink rootfs copies:** `CopyRootfs` now uses `clonefile(2)` on darwin/APFS and `FICLONE` (with `copy_file_range` and `io.Copy` fallbacks) on linux. `shed create` is near-instant and near-zero physical cost on supported filesystems; falls back transparently otherwise.
- **`CopyRootfs` writable-by-default:** All clone strategies now produce a `0o644` instance rootfs regardless of the source's mode. Required for spawn-from-snapshot (snapshot rootfs is `0o444` immutable) and a defensive no-op everywhere else.
- **Image cache:** `LinkCachedImage` auto-cleans stale `.tmp` orphans before retrying (#78); fixes a class of "ENOSPC after a previous interrupted conversion" failures.
- **Docs:** New [`docs/reference/snapshots.md`](docs/reference/snapshots.md) and [`docs/reference/disk-management.md`](docs/reference/disk-management.md). Snapshot subcommands added to the CLI reference.

## v0.3.5

- **Image cache:** Fix `shed-server pull-images` skipping `_base-rootfs.ext4` when `base_rootfs` shared a Docker ref with an `images:` entry. `pull-images` now hardlinks `_base` to the matching variant (zero extra disk) so the first subsequent `shed create` (no `--image`) is immediate instead of triggering an unexpected ~60s lazy pull. Verified on Firecracker (ext4) and VZ (APFS).
- **Image cache:** Make `shed image prune` source-aware for every Docker-ref entry (variants and `_base`). After a config ref bump (e.g. v0.3.3 → v0.3.4) stale `.ext4` caches whose `.source` sidecar no longer matches the current config ref are now reclaimed; previously they survived prune and had to be `sudo rm`'d manually.
- **Image cache:** Fix local-path exclusion in prune so a configured path like `images.prod: /var/lib/shed/firecracker/images/base-rootfs.ext4` protects the actual on-disk file, not just the map key. Prune derives the protected name from the path when it lives in `images_dir`.
- **Image cache:** `LinkCachedImage` helper uses atomic `os.Link`-to-temp + `os.Rename` so in-flight `CopyRootfs` readers keep valid open FDs on the old inode, and cleans up partially-written state if the sidecar write fails.
- **Docs:** New "`base_rootfs` vs `images:`" and "On-Disk Layout" sections in `docs/reference/images.md`, with per-backend (Firecracker/VZ) layout tables and an upgrade-and-reclaim cookbook. Cross-linked from `docs/getting-started/fc-setup.md`, `docs/getting-started/vz-setup.md`, and the `shed image prune` / `shed-server pull-images` entries in `docs/reference/cli.md`.
- **Config templates:** Bumped `configs/server.localmac.yaml` and `configs/server.localfc.yaml` image refs from `:v0.3.1` to `:v0.3.4`.

## v0.3.4

- **Firecracker:** Fix PS1 prompt showing time instead of shed name (Dockerfile heredoc with single-quoted PS1, matching VZ)
- **Firecracker:** Fix credential mounts (`~/.codex`, `~/.claude`, `~/.config/gh`) appearing as `root:root` inside the VM — `resolvePathOwner` now falls back to UID 1000 (shed user) for root-owned host dirs instead of triggering p9 passthrough
- **Firecracker:** Implement missing 9P ops (`UnlinkAt`, `SetAttr` chmod, `SetAttr` timestamps) on `remappingFile`; p9 library's localfs returned ENOSYS for these
- **Firecracker (security):** Skip `chmod`/`chtimes` on symlinks in 9P `SetAttr` — `os.Chmod` and `os.Chtimes` follow symlinks, which could let a guest modify files outside the shared directory by crafting a symlink (matches the existing `os.Lchown` bypass for ownership changes)
- **Firecracker / VZ:** Add `bubblewrap` to both Dockerfiles (required by Codex CLI sandbox); remove obsolete `// +build` tags
- **Tests:** Stabilize `TestHandleConnectSuccess` CI flake — replace `net.Pipe` mock with real TCP socketpair so `BidirectionalCopy`'s `CloseWrite`-based EOF propagation works correctly, add I/O deadlines, exercise both copy directions (#74, #75)

## v0.3.3

- **Breaking (deb only):** Rename deb package `shed` → `shed-server` and the release artifact to `shed-server_<version>_<arch>.deb` to avoid silent collisions with Ubuntu's `shed` hex editor. Add `Conflicts: shed` so the two packages can never coexist. Hosts on the old v0.3.2 deb need to `sudo apt purge shed && sudo dpkg -i shed-server_0.3.3_*.deb` (the old binary at `/usr/local/bin/shed-server` may have been silently removed by an `apt upgrade` — `readlink /proc/$(pidof shed-server)/exe` showing `(deleted)` confirms this)
- Document the deb as the primary Linux install path (#71)
- Align `configs/server.local.yaml` (localfc) with localmac defaults (extensions, mounts, images)

## v0.3.2

- Add `.deb` package support via GoReleaser nfpm for Linux (Ubuntu/Pop!OS) deployment
- Add `shed-server setup` command for automated Firecracker infrastructure provisioning (Linux-only)
- Add `shed-server pull-images` command to pre-cache VM images from Docker refs (cross-platform)
- Add Homebrew tap automation via GoReleaser
- Add VZ entitlement codesigning in Homebrew post_install
- Improve Homebrew config with platform-specific defaults and extensions guidance
- Update docs for Homebrew install workflow

## v0.3.1

- Add Docker credential helper to experimental images (docker-credential-shed, guest Docker config)
- Enable `docker-credentials` namespace in local dev server config
- Bump shed-extensions to v0.3.1
- Add DialService, Connect API, and vsock TCP proxy (#62)
- Run initial extension health check immediately (#61)

## v0.2.0

- Replace `typescript` image variant with `experimental` (default + shed-extensions credential brokering)
- Publish `shed-vz-experimental` and `shed-fc-experimental` images to ghcr.io
- Add `--shed-ext-version` flag to build scripts for local development
- Add SFTP support and `environment.d` loading in shed-agent
- Consolidate health checks onto message bus with heartbeats
- Upgrade GitHub Actions to Node.js 24 compatible versions
- Fix hardcoded image versions in docs, reorient Quick Start

## v0.1.2

- Fix kernel extraction failing on Firecracker images due to `set -euo pipefail` aborting on glob mismatch before reaching the `/boot/vmlinux` fallback path

## v0.1.1

- Include custom Firecracker kernel in published images — users no longer need to compile a kernel or run `build-firecracker-kernel.sh` when using published images
- Add `GetNeedsInitrd()` to ImageConfig interface to make initrd extraction optional (VZ only)
- Update `extractKernel()` to handle both VZ-style compressed and FC-style uncompressed kernels
- Default Firecracker `kernel_path` to `{images_dir}/vmlinux` (auto-populated from published images)
- Defer Firecracker `kernel_path` validation when Docker refs are configured
- Extract `hasAnyDockerRef()` and `dockerRunScript()` shared helpers
- Update Firecracker setup docs and example configs for kernel-in-image workflow

## v0.1.0

### Features

- Add VZ backend for macOS Apple Silicon using vfkit/Virtualization.framework
- Add `--local-dir` flag for mounting host directories as workspace (VZ with VirtioFS, Firecracker with 9P)
- Add image extensibility with Docker ref support and multiple image variants
- Add image delete and prune commands for managing cached rootfs images
- Add Firecracker image management parity with VZ backend
- Add plugin message bus for extensible VM-host communication
- Add CI workflow to publish VZ and Firecracker base images to ghcr.io on release tags
- Add SSE progress streaming for shed create
- Add enriched shed metadata and tiered CLI verbosity

### Firecracker Backend

- Add 9P filesystem and UID remapping for local-dir mounts
- Add exclude patterns to credential mounts
- Add credential change notifications over persistent vsock channel

### VZ Backend

- Switch to VirtioFS for credential mounts
- Add Docker CE networking in guest VMs
- Add multiple image variants with multi-stage Dockerfile (base, default, typescript)
- Fix DNS resolution and credential transfer

### Fixes

- Fix credential exclude glob matching for dir/* patterns
- Fix SSH config incompatibility causing git clone failures
- Fix console hang after shell exit by closing PTY master promptly
- Fix race condition in Firecracker dialer and exec stdin framing
- Fix shed exec PATH and improve backend error propagation
- Fix VM provisioning failing on first run due to state file check
- Fix credential sync tar failure on ephemeral files

### Documentation

- Unify image reference documentation for both VZ and Firecracker backends
- Restructure Firecracker docs into getting-started and reference sections
- Add comprehensive shed lifecycle documentation across all backends
- Add provisioning, tunnels, and file sync reference pages

### Infrastructure

- Upgrade golangci-lint to v2.10.1 managed via mise
- Add Dockerfile linting to CI

## v0.0.1

Initial release of shed, an SSH-based development environment manager.

### Features

- Docker container backend with bind mounts and Docker exec
- Firecracker microVM backend with vsock communication, TAP networking, and rootfs overlays
- SSH server (port 2222) and HTTP API (port 8080)
- Provisioning and file sync for containers and VMs
- SSH tunnel management for port forwarding
- Tmux session management for persistent CLI sessions
- Credential mounts for CLI tools (Git, SSH, AWS, etc.)
- Bidirectional credential sync for Firecracker VMs
- Graceful shutdown hooks for Firecracker VMs
- JSON output flag for machine-readable CLI output
- Repo URL validation with shorthand expansion (e.g., `owner/repo`)
- Configurable timeouts for create and start operations
- MkDocs-based documentation

### Firecracker Backend

- Run VM commands as non-root shed user
- Kernel build scripts and Firecracker v1.14.1 support
- Config validation with upper-bound constraints
- Version metadata for VM instances

### Infrastructure

- CI with linting and tests
- Release pipeline with GoReleaser and GitHub Actions
