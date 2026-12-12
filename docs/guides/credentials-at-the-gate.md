# Credentials at the gate

A [gated shed](../reference/network.md#gated-sheds) can use a credential without holding it. The shed holds a **placeholder**, a random string that is worth nothing anywhere else. The real value stays at **the gate**, the program on the server that already carries the shed's traffic. When a request carrying the placeholder goes to a host the credential is bound to, the gate puts the value in on the way out. A search of the shed's disk, environment and processes finds no real token.

This page is for the person who sets up the desktop app and for the admin of the server. The mechanics are in [Network](../reference/network.md#terminated-hosts) (termination, the CA, rules for paths and methods), [Credential delivery](../reference/delivery.md#gate-credentials) and [The provision contract](../reference/provision-contract.md). What this does and does not protect is in [Limits](#limits), and a short version is in [Security](../reference/security.md#credentials-at-the-gate). For the usual delivery, where the value is a file in the shed, see [Credentials in a shed](credentials-in-a-shed.md).

## What it takes

| You need | Why |
|---|---|
| A source that can mark a credential "add at the gate": the desktop app, a program speaking [provision contract v3](../reference/provision-contract.md), or the account service, where a person marks a GitHub token or an environment value ([below](#from-the-account-service)) | A [credential plugin](../reference/credential-plugins.md#gate-credentials) cannot mark one yet |
| A shed created `--network gated` | The gate carries the traffic of a gated shed only. In any other mode the shed gets the placeholder and the tool fails there ([below](#a-shed-that-is-not-gated)) |
| Rule sets that allow the credential's hosts on port 443 | The gate checks the rules at each request. A host the rules do not allow gets nothing, the value included |
| A server of this release on Firecracker or VZ | Both hold the gate's work; the remote backend has no `gated` mode |

A server older than this release, or a stream the server did not confirm as contract v3 (the echo header on the stream's `200`), gets no gate credentials: the desktop leaves out every item that holds a value marked for the gate, and the shed holds nothing for it. See the [upgrade guide](../upgrades/v0.14-to-v0.15.md#contract-v3-and-mixed-versions).

## Set it up on the desktop

Everything is in `delivery.toml` (the app's [credentials file](../desktop/credentials.md#deliverytoml)). There is no new editor for it; the Credentials view shows the settings.

### The GitHub token

```toml
[github]
enabled = true
at_gate = true
```

The token that `gh` holds is bound as the credential `github` with these hosts:

| Host | Header | Form |
|---|---|---|
| `github.com`, `gist.github.com` | `Authorization` | `basic` (the gate keeps the user the shed sent) |
| `api.github.com`, `codeload.github.com`, `uploads.github.com` | `Authorization` | `bearer` |

The shed still gets its `hosts.yml` and the git config that makes `gh` the credential helper. The token in `hosts.yml` is the placeholder.

The server's built-in `github` rule set allows all five of these hosts.

### Model API keys

```toml
[api-keys]
enabled = true
env_files = ["~/.config/shed/keys.env"]

[[api-keys.gate]]
variable = "ANTHROPIC_API_KEY"

[[api-keys.gate]]
variable = "OPENAI_API_KEY"

[[api-keys.gate]]
variable = "CODEX_API_KEY"
```

Each `[[api-keys.gate]]` entry names a variable of one of the `env_files`. The key is still delivered as an environment variable, with the placeholder as its value, and the real value is bound to the hosts. With only `variable`, three presets apply:

| Variable | Host | Header | Form |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | `api.anthropic.com` | `x-api-key` | `raw` |
| `OPENAI_API_KEY` | `api.openai.com` | `Authorization` | `bearer` |
| `CODEX_API_KEY` | `api.openai.com` | `Authorization` | `bearer` |

`codex exec` reads `CODEX_API_KEY` and ignores `OPENAI_API_KEY`, so a Codex run needs its own entry.

Any other variable names all three of `host`, `header` and `scheme` (`bearer`, `basic` or `raw`):

```toml
[[api-keys.gate]]
variable = "EXAMPLE_API_KEY"
host = "api.example.test"
header = "Authorization"
scheme = "bearer"
```

A credential's name is its variable lower-cased with `_` changed to `-` (`anthropic-api-key`). That name is what `shed network show` and the audit log print. A variable that is named but absent from the env files binds nothing, and the app reports a problem in its preview. While any `[[api-keys.gate]]` entry is set, craze's `providers.toml` is left out of every delivery (the problem reads "api-keys.craze was left out: keys are held at the gate; craze in the shed takes them from the variables"), because that file could hold a key the env files do not account for; craze in the shed reads its keys from the variables, which carry the placeholders. When craze has no such file, the problem says it does not exist instead; `craze_providers = false` drops it. A key in an env file the app refuses to bind (too large, readable by others, not UTF-8) is still protected: it is never sent in any item. A variable that is not a preset needs all three of `host`, `header` and `scheme`, or none of them. The value of a variable is the first line that sets it in the env files, and two keys with equal values, or one inside another, are not sent (the app reports a problem and leaves out the items that held them).

The Credentials view shows the same settings: a **Keep the token at the gate** switch on GitHub and a **Keys at the gate** list on API keys ([the desktop's page](../desktop/credentials.md#holding-a-credential-at-the-gate)).

### What the swap does

The gate changes a header only where the shed sent the placeholder:

| Form | The shed sends | The gate sends |
|---|---|---|
| `bearer` | `Bearer <placeholder>` or `token <placeholder>` | the same word, then the value |
| `basic` | `user:<placeholder>` in Basic form | `user:<value>` (the shed's user, unless the rule names one) |
| `raw` | the placeholder as the whole header | the value |

Any other header value, and an absent header, goes through unchanged. A token the shed chose for itself is left alone, and a request no tool marked gets no credential. A placeholder sent to any other host goes as it is.

## Create a shed

```bash
shed create bot --repo owner/name --network gated --rules github,github-extras,models
```

`--repo owner/name` clones over HTTPS on a gated shed, not SSH, so the clone uses the token through `gh`. A full URL is used as given; git over SSH needs a key in the shed and a port 22 rule, and is outside what this page promises.

The clone, a `git push`, `gh api user` and a model call then work from inside the shed with no real value in it.

**Server mounts.** A gated shed gets no server mounts unless you name them: the server's credential directories (for example `gh`) would put real tokens in the guest, and the gate passes them because they are not placeholders. An admin's create without `--mounts` stores none, `--mounts all` means none, and `shed create --network gated --mounts all` is refused (name the mounts instead). A mount over a delivery target such as `~/.config/gh` makes the writer refuse that item (`other_filesystem`). A person's sheds never get server mounts, and a service client's sheds keep its policy's `server_mounts`. A gated shed created before this release keeps the mounts it was created with ([upgrade guide](../upgrades/v0.14-to-v0.15.md#gated-sheds-created-before-v015)).

## What the shed holds

| Where | What |
|---|---|
| `~/.config/gh/hosts.yml` and the other files a provider writes | The placeholder where the token would be |
| `~/.config/environment.d/50-shed-delivery.conf` | The placeholder as the value of each gate variable |
| craze's `~/.craze/native/providers.toml` | Not delivered while a key is held at the gate; craze reads the placeholders from the variables |
| `/usr/local/share/ca-certificates/shed-gate.crt` | The shed's CA certificate |
| `/etc/environment.d/60-shed-gate.conf` | Six variables that point other trust stores at the CA |

A placeholder is `shedgate_` followed by 32 lower-case characters (`a-z`, `2-7`). It is not secret, and it is the same for a credential across `shed provision` and restarts of the same shed.

The **server** puts the placeholder in. The source sends the real value wherever the tool expects it, and the server replaces every occurrence in every file and variable before anything is written. It refuses the whole answer if the value still appears afterwards. A built-in provider or a plugin needs no placeholder logic of its own.

### The CA and the six variables

The gate ends the shed's TLS connection to a host it terminates and makes its own to the real host, so the shed has to trust a certificate the gate signs. Each shed has its own CA, made when the shed first needs it. The server installs it through the agent, as root, at create and at every start: it writes the certificate, runs `update-ca-certificates` when the file changed, and writes `/etc/environment.d/60-shed-gate.conf`:

```text
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/shed-gate.crt
AWS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=/etc/ssl/certs/ca-certificates.crt
DENO_TLS_CA_STORE=system
```

This happens **only when the shed terminates a host**: it holds a gate credential, or its rules carry a `paths` or `methods` entry. A gated shed that does neither is not touched. If the install fails at create, the create fails. If it fails at start, the start goes on with a warning and `shed network show` says `CA not installed`; the next start tries again. The agent reads the variables for `shed exec` and SSH sessions. See [Limits](#limits) for what does not.

## `shed network show`

```bash
shed network show bot
```

```text
Shed:       bot (created 2026-12-06 10:15:02)
Mode:       gated: only the hosts in its rule sets
Rule sets:  github (built in), github-extras (this server), models (built in)
Reaches:    only the hosts in its rule sets
Gate:       loaded
Credential: github (github.com, gist.github.com, api.github.com, codeload.github.com, uploads.github.com): held
            anthropic-api-key (api.anthropic.com): held
```

Each credential has one line: its name, its hosts and its state. No line holds a value or a placeholder.

| State | Meaning | What to do |
|---|---|---|
| `held` | The gate holds the value | Nothing |
| `missing (source offline)` | The gate has no value: the shed was started, or the server or gate restarted, and the source did not answer. Requests carry the placeholder and fail upstream with a 401 | Open the desktop app on the machine that answers for you; the server asks again after 30 seconds, 2 minutes and 10 minutes, and at the next start or `shed provision` |
| `missing (the source answered, but the gate did not take the values)` (reason `not_pushed`) | The server holds the values but has not got them to the gate yet | Wait; the server retries. `shed stop` and `shed start` if it stays |
| `missing (withheld from the gate: the shed's user could not be checked against the user list)` (reason `owner_unknown`) | The server takes its users from an account service and its list is not trusted yet, so it keeps the values back from the gate. They are not cleared | Nothing: they are pushed again once the list is trusted |
| `missing (not asked for: ...)` (reason `not_asked`) | The shed was started by a script key or a service client, which asks the source for no values (the same after a server restart). The server records this before the VM runs, and such a start fails if it cannot be recorded | `shed provision`, or a start by the shed's person |
| `missing (not in the source's last answer, or the answer said nothing for this person; restore it there, then shed provision)` (reason `not_in_answer`) | The source answered at a start or a refresh without this credential: it was deleted or unmarked, or the answer said nothing for you | Restore it at the source, then `shed provision` |
| `missing (the source binds it to other hosts or headers than the shed has; shed provision takes the new binding)` (reason `binding_changed`) | The source now names other hosts or headers for the credential than the shed was set up with. No value is taken for it, so the old rules never get a new value | `shed provision` |
| `placeholder only` (`placeholder_only` in the JSON) | The shed is not gated, so nothing swaps its placeholder | Create a gated shed ([below](#a-shed-that-is-not-gated)) |
| `host not allowed` (`host_not_allowed`) | The shed's rule sets allow none of the credential's hosts on 443 | Add the hosts to a rule set (a new shed: rule sets are fixed at create) |
| `CA not installed` (`ca_not_installed`) | The install in the shed failed, so tools there do not trust the gate | `shed stop` and `shed start`; if it keeps failing, check that the image has `sudo` and `update-ca-certificates` |

When more than one reason applies, the order is `not_pushed` (the values are loaded and the push failed), then `not_asked`, then `source_offline`. A person's `shed provision` clears `not_asked` when the request is dispatched to the source, so an offline source then shows `source_offline`.

When some hosts are allowed and others are not, the line is the state followed by `; host not allowed:` and the names of the others, for example `held; host not allowed: api.example.test, files.example.test`. The credential swaps nowhere on those hosts until the rules allow them. `CA not installed` is shown in place of `held`. The route, [`GET /api/sheds/{name}/network`](../reference/api.md#get-apishedsnamenetwork), carries the same states in `gate_credentials`.

## A shed that is not gated

An `open`, `isolated` or `none` shed never holds a gate credential's value: the gate is what holds it, and those modes have no gate. The shed gets the placeholder, so a tool that uses the credential fails with a 401 until the work moves to a gated shed. `shed create` and, after an accepted delivery (delivered or partial), `shed provision` print one line for each such credential, and `shed network show` says `placeholder only`:

```text
Credential github is a placeholder only in this open shed: its value is held only by a gated shed.
```

## Restarts, stop and start

Values are held in memory, at the gate and in the server, and nowhere on disk. The shed's CA key is the one file kept (in the shed's metadata directory, never in the shed).

| Event | What happens |
|---|---|
| Restart of `shed-server` | The gate keeps the values it holds. The server asks the source again (once) only if a credential's value is missing at the gate |
| Restart of the gate (Firecracker) | The server pushes the state again from its memory; swaps resume |
| Restart of a VZ stack child | The helper replays the state it holds; swaps resume |
| `shed stop` | The values are dropped. Nothing is kept. A shed stopped and started during a delivery drops that delivery's values too |
| `shed start` by the shed's person | The server asks the source again (the desktop, or the account service). Until it answers, `shed network show` says `missing (source offline)`, and the server retries after 30 seconds, 2 minutes and 10 minutes |
| `shed start` by a script key or a service client | Asks for nothing: `missing (not asked for)`, also after a server restart, until `shed provision` or a person's start |
| `shed provision` | A new answer replaces the values with no restart. Placeholders stay the same, and new credentials get new ones |
| `shed reset` | The shed's placeholders go with its disk. Run `shed provision` afterwards |
| A snapshot restore or a fork | The new shed has no gate credentials and no values. Run `shed provision`; the guest's copied placeholders fail until then |
| The account service's user list is not trusted | The values are withheld from the gate, never cleared, and pushed again once the list is trusted |
| `shed assign`, or a change of the shed's user | The values are cleared |

A start asks for values only, from the user's machine source and only on a v3 stream. It writes no file: files change only at create and `shed provision`, and a credential the shed did not already have is ignored until `shed provision`. So is a credential whose hosts or headers the source changed under the same name (a `host` edited in `delivery.toml`, say): the server takes no value for it, and `shed network show` says `missing` until `shed provision` binds it to its new rules. The old value is not kept for it either, so neither the old nor the new value reaches a host the credential no longer names. The request uses at most half of the user's request slots, so it never keeps a `shed provision` out. While the desktop is offline, the shed starts and its tools fail upstream with a 401; when the desktop's stream connects, the server asks it again.

## A 401 from a tool

A 401 from a gated shed's tool means the upstream saw the placeholder, or no credential at all.

| Check | Fix |
|---|---|
| `shed network show` says `missing` | The desktop is offline, the source answered without that credential, or it changed the credential's hosts since the last `shed provision`. Bring it online; `shed provision <name>` |
| The state is `host not allowed` for the host the tool calls | Add the host to a rule set. A rule set is fixed when the shed is created, so create a new shed |
| The tool sends the key to a host the credential is not bound to | The placeholder goes through unchanged and the upstream refuses it. Codex, for one, also sends its key to `chatgpt.com`; that host is not bound, and a 401 there is expected and harmless. Bind another host with an `[[api-keys.gate]]` entry only if the tool needs it |
| The tool puts the key somewhere other than a header | A key in a URL or a request body is outside what the swap does (see [Limits](#limits)) |
| The shed was created before the credential was set up | `shed provision <name>`; a credential a shed did not have is added only by a provision |
| The tool fails on a certificate | It does not read the six variables or the system store. See [Limits](#limits); `shed network show` says `CA not installed` when the install failed |
| A request is refused with a 403 by the gate, not the upstream | See `shed network log <name> --denied`; the reasons `path_refused` and `method_refused` are in [Network](../reference/network.md#the-audit-log-and-shed-network-log) |

Some APIs echo part of a rejected key in a 401 body. OpenAI's, for one, repeats the first 8 and last 4 characters of the key it was sent. What a shed reads there is the placeholder's characters, as the shed sent them.

## From the account service

A person of an [account service](credentials-from-the-account-service.md#credentials-at-the-gate) marks a GitHub token or an environment value at the service, not in `delivery.toml`. The rest is the same: a gated shed on a Firecracker or VZ server holds a placeholder, an open shed gets the placeholder only (its value is never delivered), and a cloud shed gets the credential delivered as usual. The server also asks the service again at each start and every `delivery.refresh_interval` (10 minutes by default), so a value changed there reaches the gate within about one interval. That page has the states, the timer's load and what a bind or unbind does.

Two rules for a person:

- **Replace a token that was delivered before it was marked.** Marking it does not remove the copy already in a shed. Make a new token, mark the new one, run `shed provision` in each shed (or create it again), and revoke the old one.
- **Store a marked value once.** A copy of it kept in another, unmarked credential is left out of sheds on a server with a gate.

## Narrowing what a credential can do

A credential at the gate can do whatever the token allows at its hosts, for whatever in the shed asks. Rules narrow that. An entry with `paths` or `methods` limits a host to those requests (see [Network](../reference/network.md#paths-and-methods)):

```yaml
network:
  rule_sets:
    widgets:
      allow:
        - host: api.github.com
          paths: ["/repos/example/widgets/*", "/user"]
          methods: [GET, POST]
```

The entries of a shed's rule sets are a **union**: if any entry names `api.github.com` with no `paths` or `methods`, that entry allows every request there, whatever the narrow entry says. To narrow a host, no set the shed uses may allow it plainly. The built-in `github` set does, so give the shed a set of your own that replaces it (a set under `network.rule_sets` with a built-in's name replaces the built-in whole), or leave `github` out.

## Limits

This is what a gated shed that holds gate credentials can and cannot claim. It is stated plainly, because it is easy to read more into "the value is not in the shed" than it says.

**It can claim:**

- No gate credential's value is in the shed: not in a file, the environment, a process, or git's config. The server enforces this when it writes the answer, and the live test searches for it.
- The value leaves the gate only in a request to one of the credential's hosts, which the shed's rules allow (the path and method included), and where the shed sent the placeholder.
- No audit line, log line, error, status or record holds a value.

**It cannot claim:**

- **The value is used on the shed's behalf.** Anything in the shed can make the gate send the value to the credential's hosts, and so do whatever the token allows there: push to another repository, create a gist. Rules for `paths` and `methods`, and a narrow token, limit it.
- **Responses are not redacted.** An endpoint that echoes the request's headers returns the value to the shed.
- **A guard, not a proof.** The server refuses an answer in which the value remains in a form it knows: as it is, in base64 (standard or URL-safe, at the three alignments), percent-encoded, in hex, or with JSON escapes. A form it does not know is not caught.
- **The leftover rule guards against a cooperative source copying a value by accident.** It is not a defence against a source that wants a value in the guest: such a source could simply not mark the credential. A source that writes most of a value next to another value's occurrence can also have a placeholder complete it (the placeholder's random part decides, so it succeeds about one time in 32). The rule does catch a value that the fixed `shedgate_` prefix would complete, and occurrences that overlap.
- **Some APIs echo the end of a key.** A 401 body may repeat the last characters of the key it refused. That is the placeholder's end when the shed sent the placeholder.
- **Paths are checked strictly on every terminated host,** including a host terminated only because of a credential. A path with an encoded slash (`%2f`), a dot segment, an empty segment, a `;`, or a `%` that does not decode twice is refused with a 403. A GitHub API call whose path holds a branch name with a slash, encoded as `%2f`, is one such. A literal `%` in a terminated request's path is refused too.
- **Methods:** `CONNECT`, `TRACE` and `TRACK` are refused on a terminated host, whatever the rules.
- **A tool that sends its key outside a header** is not covered: a key in a URL, a query parameter or a WebSocket frame. The gate swaps headers.
- **A host a tool sends the key to that the credential is not bound to** gets the placeholder, which fails there. Codex, for one, sends its key to `chatgpt.com` as well as `api.openai.com`.
- **Domain fronting** stays possible for the hosts the gate does not terminate.
- **Containers.** A Docker container has its own root file system and does not trust the CA. The server does not restart Docker (a restart ends running containers, and a third start within a minute of boot leaves Docker down), so a container that must trust the CA needs a Docker restart of your own and the CA mounted in.
- **Systemd units, cron jobs and containers** do not see the six variables.
- **A tool with its own set of roots** that ignores all six variables fails on terminated hosts: a JDK outside the distribution, conda's certifi, an older Node.
- **A delivered environment item can override the six variables,** which breaks trust of the CA for that shed. Do not deliver a variable with one of those names.
- **On VZ** the values and the CA key are held by a process of the logged-in user (the shed's network helper), the same user whose desktop already holds them.
- **The CA has no name constraints.** A leaked key could sign for any name, but only for the guest that trusts that shed's CA.
- **Not covered:** git over SSH, AWS request signing, keys in a query parameter, database protocols, and the sign-in of a coding agent's subscription.
- **A stopped shed's start needs its source online** to get its values back: the desktop, or the account service.
- **Credential plugins** cannot mark a credential for the gate yet. They deliver as before, the value in the shed.
- **A token delivered before it was marked stays where it was delivered.** Replace it ([below](#from-the-account-service)).
