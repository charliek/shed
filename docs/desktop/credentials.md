# Credentials

The desktop app is a person's **credential source**: when a shed is created, or `shed provision` runs, the server asks the app on the person's bound machine for the credentials the shed should hold, and the app answers from what you configured. Nothing is asked per use and nothing is stored by the server. What happens after the answer is on the [Credential delivery](../reference/delivery.md) page; the wire format is the [provision contract](../reference/provision-contract.md). On a server where the [account service](../guides/credentials-from-the-account-service.md) answers for you, the app is not asked at all.

The **Credentials** entry in the sidebar, between Agents and Activity, is where you set this up. Preferences holds General and Terminal only. The app holds one delivery stream per server and answers each request on its own, with no prompt.

!!! warning "Scope every provider to the servers you trust"
    The app opens a delivery stream to **every server in your shed config**, and, for a local user, the first machine that connects for you on a server becomes your source there (a person of the account service is bound only by **Answer from here** or `shed source use`). Of the [`only` rules](#the-only-rules), only `servers` is checked by the app against the server that actually asked. `backends` and `repos` are matched against what the server wrote in its request, so a dishonest server can satisfy them. A provider scoped to "every server this machine answers on" delivers its items to any configured server that asks. Scope each provider you turn on to the servers you trust with it.

## The Credentials view

The view has four parts. It reads and writes `~/.config/shed/delivery.toml`; a settings-file error shows its fixed text and where it is, never the file's content. Every text is chosen by a code, never taken from a server's words.

### Where

One row per configured server, saying who answers there for you:

| Row says | Meaning | Action |
|---|---|---|
| This machine | This machine is your source; the row shows the stream's state. Where the account service answers again after a stop, the row says "The account service answers here if you stop." | **Stop answering from here** (and **Answer from here** when this machine stopped answering there but the server still names it: a stop whose outcome was uncertain) |
| Another machine, by name | A different machine of yours is bound | **Answer from here** |
| The account service | The account service answers; with its URL, and "not delivering to this server" when the server says so | **Answer from here**, where the server allows a machine of yours to answer instead (a Firecracker or VZ server); none on a remote-backend server |
| Nobody | No source is bound there | **Answer from here** |
| Cannot be reached | The server did not answer, or its answer could not be read: the row keeps what was last known, or says nothing is known yet | none until it answers |

**No common delivery version.** When the server and the app share no delivery version, a row shows the words below instead of the stream's state. It is the server's `426 DELIVERY_VERSION_UNSUPPORTED` (a server newer than this app, which speaks version 3 only), or a server older than v0.15 whose stream did not confirm version 3. The row cannot tell which, so the words name both sides. They show on every row, including before any machine is bound there, and a refused stream binds nothing.

| Row | Words |
|---|---|
| This machine's own row | "not connected: the server and this app share no delivery version (upgrade the shed server if it is older than v0.15; otherwise upgrade this app)" |
| Any other row | "this machine cannot answer here: the server and this app share no delivery version (upgrade the shed server if it is older than v0.15; otherwise upgrade this app)" |

Each row also says whether this machine is **paused** there, whoever answers there now. A row offers no action while its server cannot be reached, whatever it last showed: the server could not take the action. The rows are the servers your shed config lists now, read again each time the view is shown: a server you add while the app runs appears, and its actions work. If the config cannot be read, the view keeps the servers it last listed and says so, and both actions are refused until it reads again: an action is never sent to a server the config may no longer name, or at an endpoint it may have changed.

On a service row where a machine may answer, the row says "This machine would answer here instead of the account service." There is no confirmation dialog: the line states the consequence, and **Stop answering from here** undoes it. A machine you bind replaces the service on that server; the two are not merged.

**Answer from here** is the pin `shed source use` makes. It first waits for this machine's stream to reach the server (for a person of the account service, the server remembers the machine without binding it), then binds it; if the server still does not know the machine after the stream is restarted once, the action says this machine could not be introduced to the server (the server answered, but still does not know it). A person's machine can be bound only by this action or `shed source use`: connecting never binds. For a local user, **Stop answering from here** is `shed source unbind` plus a pause that sticks: the server binds the first of your machines to connect, so an unbind alone would be undone within seconds by this app's own stream. The app keeps the servers it is paused on in `paused-servers.json` beside `machine.json` (mode `0600`), stops that server's stream first, then unbinds; where another of your machines is the source there, it only stops this machine and leaves that machine's binding alone. A stop therefore survives restarts, and only **Answer from here** lifts it: a server that leaves your config keeps its pause, and if it is added back (or its entry could not be read for a while) it is still paused, says so, and offers **Answer from here**. If the file cannot be read, every server is treated as paused and the view says so; the next stop or answer writes it afresh from the servers in your config, so the pauses of servers no longer in the config are lost (the file could not be read, so nothing remembers them). If a change to it cannot be saved, the view says that instead: the list in use still holds, so this machine keeps answering wherever it has not stopped, but the change may not survive a restart. Where the account service is the fallback (a bound machine of a person, on a Firecracker or VZ server), a stop is one unbind naming this machine and **no pause**: the server never binds a person's machine by itself, so there is nothing for a pause to prevent, and the account service answers again at once. The stop is offered on this machine's row only; where another machine of yours answers, nothing is sent. A stop first reads the server's answer. If it cannot be read (busy, unreachable, malformed), the app cannot tell whose answer it is, so it pauses first, as for a local user, and the read after the pause decides: a local user's goes on as above; a person's (the account service answering, or a machine of theirs bound) is the person's stop, and the pause is taken back; a read that still says nothing sends nothing and leaves this machine paused there, which the row says. If the pause cannot be taken back, the stop says so and this machine stays stopped there until **Answer from here**. A server where only the account service answers (remote backend) has no action: its answer is not this machine's to give or withhold.

While the account service answers, the app re-checks the server's sources document on a timer: every 5 minutes while the last document it read said no machine may answer there (`machine_source: refused`, a remote-backend server), every 30 seconds otherwise (a machine of yours may answer, the document does not say, as a server older than 0.13 sends it, or none has been read yet). Each re-check sees a bind made elsewhere (from the CLI, or by an admin) and connects the stream, and presents this machine if the server does not know it (it evicted it, say). A server upgraded under a running app from 0.12 is noticed within 30 seconds; **Answer from here** appears once its document says a machine may answer.

### What

One row per provider, titled and described from the provider's own descriptor, showing where its items land, its scope in words, and whether it is set up. Actions are **Set up**, **Edit**, **Turn off** and **Remove**. Under the five providers sit the rows of any [credential plugins](#credential-plugins) you registered. **Set up** opens the form. A provider cannot be turned on until its required fields are filled, in the form and again where the settings are written.

Scope is one of:

- **Every server this machine answers on, including ones you add later.** This writes no `only.servers`.
- **Only these**, with a tick for each such server.

Backends are three ticks (`firecracker`, `vz`, `remote`) and repos are patterns (`owner/name`, `*` within a part). The `files` form edits `mode` and a scope for each file. A stored passphrase command stays opaque: the form reports it as set and offers **Replace**, **Clear** or **Keep**.

### Check

**Check** shows what a shed would get. Pick a shed from the list, or a server with a backend (a repo is optional). Before it runs, it says which commands it will run (`gh`, the passphrase command, and "the plugin `<name>`" for each credential plugin that is on and in scope for the target, when those providers are set up). Pressing it re-reads the settings first and runs nothing (`settings_changed`) if that run list differs from the warning shown: a command added or removed (a provider or plugin turned on or off, or a scope edit that brings one into the list or takes it out), `gh`'s path or the passphrase command changed, or a plugin's `command`, `env` or `timeout_seconds` edited (each plugin carries a keyed revision of its registration). Any other change, such as a file path or a scope edit that leaves the list as it was, does not stop it; it is checked with the settings as they are. Items are listed in words, with details on request; an error is one of a fixed set of messages. It never shows a value.

### Recent deliveries

The last answers this machine gave: when, server, shed, items and problems. Names, targets, sizes and fingerprints only; never a value.

## The five providers

| Provider | Delivers |
|---|---|
| `ssh-key` | One key pair: `~/.ssh/id_<type>` (`0600`) and its `.pub` (`0644`). A key with a passphrase is refused. With `sign_commits`, git in the shed signs commits with it. |
| `github` | The token your own `gh` holds, as `~/.config/gh/hosts.yml`, with a git config that makes `gh` git's credential helper for github.com. |
| `api-keys` | craze's `~/.craze/native/providers.toml` (API keys only; never the ChatGPT-plan token file) and one environment variable per `KEY=VALUE` line of each env file you list (each file `0600` or stricter). |
| `envsecrets-login` | `~/.envsecrets/config.yaml` and its passphrase, so the shed pulls secrets for itself. The passphrase comes from a file or from a command. |
| `files` | Files copied as they are, each with a target, a base (`home`, or `project` for stage 2 after the clone) and a mode (`0600` or `0400`). For static credentials. |

Other sign-ins (a cloud CLI's, a registry's) are not delivered by a provider of their own: sign in inside the shed, or deliver the login file with `files`. See [Credentials in a shed](../guides/credentials-in-a-shed.md), which also states the trade: a usable credential is inside the shed while it runs, and anything there can read it.

## Credential plugins

A plugin is a program you register by hand in `delivery.toml` as a `[plugins.<name>]` table; the app runs it for each delivery and delivers what it answers, with the same rules as any provider. Its row sits under the five, tagged **plugin**, with **Set up** or **Edit**, **Turn off** and **Reload** (never **Remove**: edit the file). A Check runs a plugin that is on, needs a server picked, and shares 60 seconds among its plugins. Every run is logged on this machine at `delivery/plugins/<name>.log` under the app's state directory; the log is the one place a plugin's own words go. Plugins are off, with fixed words in the view, while `delivery.toml` or `~/.config/shed` can be changed by another user. See [Credential plugins](credential-plugins.md) for registration and a walkthrough, and the [protocol reference](../reference/credential-plugins.md).

## delivery.toml

Every table is optional, and a provider whose table is absent does not deliver. A `[plugins.<name>]` table registers a [credential plugin](credential-plugins.md#register-a-plugin). An unknown key is refused, so a misspelt key fails loudly. A setting that names a file takes an absolute path or one starting `~/`.

```toml
[ssh-key]
enabled = true
key_file = "~/.ssh/id_ed25519"      # its public half is key_file + ".pub"
sign_commits = true                 # git signs commits with this key

[github]
enabled = true
gh = "/opt/homebrew/bin/gh"         # optional; default "gh" on the PATH
at_gate = false                     # optional; true holds the token at the gate

[api-keys]
enabled = true
craze_providers = true              # optional; default true
env_files = ["~/.config/shed/keys.env"]
[[api-keys.gate]]                   # optional; hold this key at the gate
variable = "ANTHROPIC_API_KEY"      # a preset names its host, header and form

[envsecrets-login]
enabled = true
passphrase_file = "~/.config/envsecrets/passphrase"
# or: passphrase_command = ["security", "find-generic-password", "-s", "envsecrets", "-w"]

[files]
enabled = true
[[files.file]]
from = "~/.npmrc"
to = ".npmrc"
[[files.file]]
from = "~/work/widgets.env"
to = ".env"
base = "project"                    # "home" (default) or "project"
mode = "0400"                       # "0600" (default) or "0400"
only = { repos = ["example/widgets"] }
```

### Holding a credential at the gate

`at_gate = true` under `[github]`, and a `[[api-keys.gate]]` entry per key, mark a credential to be held at the gate: a gated shed gets a placeholder and the gate adds the value on its way to the hosts the credential names. The presets are `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` and `CODEX_API_KEY`; any other variable also needs `host`, `header` and `scheme`. See [Credentials at the gate](../guides/credentials-at-the-gate.md#set-it-up-on-the-desktop).

The Credentials view has a switch, **Keep the token at the gate**, on GitHub, and a list, **Keys at the gate**, on API keys, with one entry per variable (**Variable**, and for a variable that is not a preset **Host**, **Header** and **Scheme**). Preview says "values kept at the gate reach the shed as placeholders". A Check also lists, apart from the delivered items, what is **held at the gate**: each credential by name and the hosts the gate may use it on (never a value). Only a gated shed whose rules allow a host gets the value there; any other shed gets only the placeholder.

The app speaks delivery version 3 only, and needs a server of **v0.15 or later**. It uses a stream only when the server confirmed version 3 (the `X-Shed-Delivery-Version: 3` echo on the `200`) and closes any other, so a value is never sent to a server that cannot hold it at the gate. Nothing is delivered through a stream that was closed.

A variable named under `[[api-keys.gate]]` that no env file sets binds nothing and is a problem. Craze's `providers.toml` is held back whenever any `[[api-keys.gate]]` entry is set, with the problem `api-keys.craze was left out: keys are held at the gate; craze in the shed takes them from the variables`: the file is opaque to the app, so it could hold a key no env file accounts for. When craze has no such file, the app reports that it does not exist instead, as it does without gate entries; set `craze_providers = false` to drop that problem. A key in an env file the app refuses to bind (too large, readable by others, or not UTF-8) is still protected: its value is never sent in any item.

The protection does not depend on scope. When a request falls outside the `only` rules of `api-keys` (or of `github` with `at_gate = true`), that provider delivers nothing, but the app still reads the values it marks (the env files' marked variables, or the token from `gh auth token`), so a `files` entry that copies the env file or gh's `hosts.yml` is left out. Within one answer each file is read once, as the file its path named when the answer first read it (so a link and its target are one file): if you rewrite, create or relink an env file while a delivery is being built, every provider sees the same contents, so the key bound at the gate is the key any copy holds. With `at_gate = true`, every token in gh's `hosts.yml` is protected too, for every host and account in it, not only the one `gh auth token` gives. The app finds that file as gh does, from the app's own environment (`GH_CONFIG_DIR`, else `$XDG_CONFIG_HOME/gh`, else `~/.config/gh`), and also reads every `files` entry that copies a file named `hosts.yml`. A copy of gh's file under another name, made outside the app, is not recognised.

A marked line is protected in the shapes other dotenv readers accept, even where the app does not bind it: a byte order mark at the start of the file, lines ended by a lone carriage return, `export`, a quoted name (`"KEY"=value`), quoted values (`"`, `'` or a backtick), an inline comment (`KEY="value" # prod`), a trailing `;`, and `KEY: value`. The bare key is protected in each, so another item that holds it is left out. The same holds when the request's time runs out before `api-keys` can start: it still reads its env files (a short local read) and protects their marked keys. `github` with `at_gate = true` needs `gh auth token` for that. When it cannot be run (no `gh`, a failure, a timeout, or the time already up: the app runs no command after that), the token cannot be kept out of other items, so no item is delivered at all, with a problem from `github` (`timed_out` when the time ran out, else `unreadable`). A `gh` that answers that it is signed out is an answer, and the rest is delivered.

A passphrase command runs as an argv with no shell, in its own process group, with a time and output bound, and its output never reaches a message. The app never shows a stored command.

### The `only` rules

Any provider, and any `files` entry, may say where it delivers:

```toml
[github.only]
servers = ["work"]                  # the server's name in ~/.shed/config.yaml
backends = ["remote"]               # "firecracker", "vz", "remote"
repos = ["example/*"]               # owner/name, `*` within a part
```

Every list given must match, an absent list does not restrict, and a list is never empty. A `files` entry is held to its provider's rules and its own. The file is read again for each request, so a change applies to the next create.

Only `servers` holds against a dishonest server: the app knows which server's stream a request came in on. `backends` and `repos` are read from the request, which the server writes. Use `backends` and `repos` to keep an honest server's sheds tidy, and `servers` to decide who can draw a provider's items at all.

## A shed's detail and Deliver again

Each shed row shows its delivery state: delivered, partial, not delivered, none or not applicable, with the expired items and owed steps. Its detail lists the four steps, the last delivery and its failure, the problems and the items. **Deliver again** runs `shed provision` for that shed, one at a time per shed, even if you close the detail or switch panes. An admin looking at another user's shed sees the state alone and no Deliver again.

## What the app never shows

No pane, preview, status, log or IPC answer carries a delivered value, a passphrase or a passphrase command's arguments. Fingerprints are keyed hashes made with a key the app creates once under its state directory (`0600`). The last answers kept for status are redacted: names, targets, sizes and fingerprints only.

IPC ops for all of this (`delivery.status`, `delivery.settings`, `delivery.set`, `delivery.describe`, `delivery.preview`, `delivery.recent`, `sources.list`, `source.unbind`, `shed.delivery`, `shed.provision`, `activity.server_list`) are listed on the [IPC](ipc.md) page. `activity.server_list` reads each server's [activity feed](../reference/api.md#get-apiactivity), which the Activity pane shows merged across servers.
