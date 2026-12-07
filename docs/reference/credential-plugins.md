# Credential plugins

A **credential plugin** is a program you register by hand in the desktop app's `delivery.toml`. When the app answers a [provision request](provision-contract.md) as a person's [credential source](delivery.md), it runs each plugin that is on and gives it the request; the plugin answers with files and environment variables, and the app delivers them beside what the built-in providers produce. This page is the protocol, version 1, as the app implements it. For registering one and using it, see [Credential plugins in the desktop app](../desktop/credentials.md#credential-plugins) and the [guide](../desktop/credential-plugins.md).

A plugin runs on the machine that is the source, as the person who runs the app, and only there. The server never runs one. It does see that one answered, as it sees each built-in provider: the plugin's registered name is the `provider` of its items and problems, its items are named `<plugin>.<name>`, and its problems carry the app's fixed words (see [What leaves the machine](#what-leaves-the-machine)). It never sees the program, its arguments, its `env` table or its form's values.

## How the app runs a plugin

The app starts the program with the registered arguments and one more, the verb: `describe` or `provide`. It writes one JSON document to the program's standard input and closes it, and reads one JSON document from its standard output.

| Rule | Detail |
|---|---|
| Exit status | `0`: the document on standard output is the answer. Any other status, or a signal: a failure, and standard output is ignored. |
| Standard error | For the author. The app keeps the last 64 KiB and writes the last 16 KiB of that to the plugin's [log](#the-log). It is never a failure on its own. |
| Environment | The app's own, with the registration's `env` table added over it (both verbs). A desktop app started from the Dock or a launcher often has a shorter `PATH` than your shell. |
| Working directory | Not specified. Use absolute paths. |
| Process group | The program runs in its own group. At a time limit, or when standard output passes its bound, the whole group is killed. After the program exits, what is left on the pipes is read for at most 500 ms, then the pipes are closed: a descendant that keeps one open cannot hold the run. |
| Documents | UTF-8, one object, no member named twice, no `null`, no member the protocol does not define, at most 16 levels of nesting, nothing after the object but white space (a trailing newline is fine). |

### Limits and timeouts

| Limit | Value |
|---|---|
| `describe` run time | 5 seconds, from when the call starts (waiting for a slot spends it) |
| `provide` run time | `timeout_seconds` of the registration (1 to 120, default 15), and never more than what is left of the call's budget |
| A delivery's budget | The request's deadline less 2 seconds |
| A Check's budget | 60 seconds, shared by every plugin that Check runs |
| Plugin processes at once | 4 in the whole app, `describe` and `provide` together; a run that waits for a slot spends its budget, and one that gets none in time is `timed_out` |
| `describe` standard output | at most 256 KiB |
| `provide` standard output | at most 6 MiB |
| Items in an answer | at most 64 |
| Problems in an answer | at most 16 |

Output past its bound kills the run, and the document is refused `too_large`: a `provide` gives the problem `The plugin <name> gave an answer that was refused (too_large).`, and a `describe` gives no descriptor (`too_large`).

Two kinds of limit apply, at two different times:

| When | Limits | What breaking one costs |
|---|---|---|
| Reading the plugin's document | standard output's bound, the document rules, at most 64 items and 16 problems, the member rules in the tables below | the whole document is refused, with one `command_failed` problem naming its [class](#refusal-classes) |
| Assembling the delivery (the answer builder, the same one the built-in providers use) | one file's content at most 1 MiB, the [provision contract's](provision-contract.md) path, variable and value rules, refused targets and variables; then, across **every** provider's items together, all files at most 4 MiB and the environment file at most 256 KiB | that item alone is left out with a problem, and the others are delivered |

So a `text` of 1 MiB and one byte parses, and only that item is left out.

## Version negotiation and growth

`describe` is sent `{"versions":[1]}`: the versions this app speaks. A plugin answers with the `version` it will be spoken to in, one of those offered. A `describe` answer naming a version that was not offered is refused `unsupported_version`.

A later app offers more (`{"versions":[1,2]}`). A version 1 plugin answers `1` and is spoken to in version 1 for good. The app sends a `provide` in a version above 1 only to a registration whose `describe` named that version. A `provide` is sent in version `1` when the app holds no descriptor for the registration, and the answer's `version` must equal the request's, or it is refused `unsupported_version`.

## Gate credentials

Plugins are unchanged by [credentials at the gate](../guides/credentials-at-the-gate.md): the protocol is still version 1, and a plugin cannot mark an item "add at the gate" yet, so what it delivers is a file or a variable in the shed, holding the value. A later release may add that. The server's [substitution](delivery.md#gate-credentials) still applies to a plugin's items: if the value of a gate credential from another provider occurs in a plugin's item, the server replaces it with the placeholder, and refuses the whole answer if it cannot.

## `describe`

The app asks what the plugin needs: the fields of the form it draws in the Credentials view. A `describe` must be quick, must not prompt and should not use the network.

Request:

```json
{"versions":[1]}
```

Answer:

```json
{"version":1,
 "title":"Hello",
 "summary":"Delivers a greeting: an example credential plugin.",
 "lands":"$HELLO_GREETING and ~/.config/hello/greeting.txt",
 "fields":[
   {"key":"greeting","kind":"text","title":"Greeting","help":"The words the greeting starts with.","required":true,"default":"hello"},
   {"key":"loud","kind":"switch","title":"Loud","default":false},
   {"key":"punctuation","kind":"choice","title":"Punctuation","choices":["!",".","?"],"default":"!"}]}
```

| Member | Rule |
|---|---|
| `version` | Required. One of the versions offered. |
| `title` | Required. 1 to 64 bytes, printable. |
| `summary`, `lands` | Required. 1 to 256 bytes each, printable. `lands` says where the items arrive, in words. |
| `fields` | Required, at most 16, possibly empty. |

Each field:

| Member | Rule |
|---|---|
| `key` | Required. `[a-z][a-z0-9_]{0,31}`, unique in the list, and not `enabled`, `only`, `command`, `env` or `timeout_seconds` (the registration's own keys). It is the key in `[plugins.<name>.config]` and in the request's `config`. |
| `kind` | Required: `text`, `switch` or `choice`. |
| `title` | Required. 1 to 64 bytes, printable. |
| `help` | Optional. Up to 256 bytes, printable. |
| `required` | Optional boolean, default false. Not allowed on a `switch`. The plugin cannot be turned on while a required field is empty. |
| `default` | Optional. A string for `text` (up to 1,024 bytes, no control character), a boolean for `switch`, one of `choices` for `choice`. |
| `choices` | Required for `choice`, and allowed only there: 1 to 64 distinct strings of 1 to 128 printable bytes. |

## `provide`

The app asks what to deliver to one shed.

Request:

```json
{"version":1,
 "config":{"greeting":"hello","loud":false,"punctuation":"!"},
 "server":"work",
 "reason":"create",
 "deadline":"2026-11-28T10:00:28Z",
 "user":"ada",
 "shed":{"name":"widgets","id":"q6c3g4ymb5m2dkxwe7kyz5hhzu","backend":"firecracker",
         "repo":{"url":"git@git.example.test:example/widgets.git","name":"example/widgets"},
         "project_dir":"/home/shed/widgets"}}
```

| Member | Present | Meaning |
|---|---|---|
| `version` | always | The version `describe` chose, or `1` when the app holds no descriptor for this registration. |
| `config` | always | The stored `[plugins.<name>.config]` as it is: strings and booleans. It may be empty, and a key may be absent: apply your own default. The app stores a field only when a person sets it in the form: a save keeps the stored fields, so an empty string or `false` is a value someone chose, never one the form filled in. A required field left at the default the form shows is not stored; the app judges it by that default, and you apply it yourself. It may hold a key the form no longer shows, until the next save from the app. |
| `server` | always | The server's name in your shed config. The one member the app vouches for. A plugin is never run without one. |
| `check` | only on a Check, as `true` | You pressed **Check**: nothing will be written to a shed. |
| `reason` | always | The request's: `create`, `provision`, `start` or `refresh`. On a Check, `provision` for a named shed, `create` for a server, backend and repository. |
| `deadline` | always | The request's deadline as `YYYY-MM-DDTHH:MM:SSZ`. On a Check, the end of its 60 second budget. |
| `user` | when not empty | The shed's user. |
| `shed` | always | `name`, `id` and `backend` (`firecracker`, `vz` or `remote`) always; `repo` (`url`, and `name` when the URL gives an `owner/name`), `local_dir` and `project_dir` when the request has them. On a Check with no shed picked, `name` and `id` are placeholders. |

Everything but `config`, `server` and `check` is **what the server wrote**. Treat it as untrusted data, not as the person's word.

Answer:

```json
{"version":1,
 "items":[
   {"name":"npmrc","kind":"file","base":"home","path":".npmrc","mode":"0600","text":"//registry.example.test/:_authToken=abc\n"},
   {"name":"token","kind":"env","variable":"REGISTRY_TOKEN","value":"abc","expires_at":"2026-12-01T00:00:00Z"}],
 "problems":[{"code":"signed_out","detail":"the token is not set"}]}
```

| Member | Rule |
|---|---|
| `version` | Required: the request's version. |
| `items` | Optional, default empty, at most 64. |
| `problems` | Optional, default empty, at most 16. |

Each item:

| Member | Rule |
|---|---|
| `name` | Required. `[a-z0-9][a-z0-9._-]{0,31}`, unique in the answer (a repeat refuses the answer). The app delivers it as `<plugin>.<name>`. |
| `kind` | Required: `file` or `env`. |
| file: `base` | Required: `home` or `project`. |
| file: `stage` | Optional, `1` or `2`. Default `1` for `home` and `2` for `project`; `project` with `1` refuses the answer. |
| file: `path` | Required. The [provision contract's](provision-contract.md) path rules. |
| file: `mode` | Optional, default `0600`. One of `0400`, `0600`, `0644`. |
| file: `content` or `text` | Exactly one. `content` is base64. `text` is the file's content as a string (any UTF-8, control characters and the empty string included). At most 1 MiB either way, judged when the delivery is assembled: a larger file costs that item only. |
| env: `variable`, `value` | Required. The contract's rules (a variable such as `PATH` or `HOME` is refused). |
| `expires_at` | Optional. The contract's time form. |

Each problem:

| Member | Rule |
|---|---|
| `code` | Required: one of `missing_input`, `unreadable`, `signed_out`, `passphrase_protected`, `conflict`, `command_failed`, `timed_out`, `expired`. |
| `detail` | Optional. Up to 1,024 bytes of any text: **for the plugin's log on this machine only**. |

There is no `provider` and no `fingerprint`: the app sets both.

### What the app does with the answer

- A document that breaks a rule above is **refused whole**, with one `command_failed` problem naming a class from a closed list (below). No item of it is delivered.
- An item that parses but breaks a contract rule (a target the contract refuses, a variable it refuses, a file over 1 MiB) becomes a problem, and **the other items are kept**. The delivery's totals (all files 4 MiB, the environment file 256 KiB) are judged across every provider's items, the built-in ones included.
- Two items with the same or nested targets, or an item that collides with another provider's name or target, are all left out with `conflict`, as between the built-in providers.
- A `project` item is left out when the request has no project directory, and is written by the server only when its stage 2 runs.

### Refusal classes

| Class | The document |
|---|---|
| `not_json` | is not UTF-8, not one JSON object, nests too deep, has trailing bytes, names a member twice or holds a `null` |
| `unknown_member` | has a member the protocol does not define where it stands (including a file item with an env member, or the reverse) |
| `missing_member` | lacks a member it must have |
| `wrong_type` | has a member of the wrong JSON type |
| `unsupported_version` | names a version that was not offered, or not the request's |
| `bad_field` | has a descriptor text or a field that breaks its rule |
| `bad_item` | has an item that breaks a rule of the protocol's own (a name, a base, a stage, a mode, content) |
| `bad_problem` | has a problem with an unknown code or a `detail` over 1,024 bytes |
| `too_many` | has more fields, choices, items or problems than allowed |
| `too_large` | is over its byte bound |

A `describe` that gave no descriptor says one of these classes, or one of the run's: `exit_status`, `signal`, `timed_out`, `too_large` (output past its bound), `program_not_found`, `program_unsafe` or `failed`.

### Failures with no answer to read

| What happened | The problem | Code |
|---|---|---|
| The program is not found | `The plugin <name> was not run: its program was not found.` | `missing_input` |
| The program fails the [safety check](#the-program-check) | `The plugin <name> was not run: its program must be a file only you (or root) can change.` | `missing_input` |
| It ran out of time (or never got a slot) | `The plugin <name> did not answer in time.` | `timed_out` |
| It exited non-zero | `The plugin <name> exited with status N; details are in the plugin's log on this machine.` | `command_failed` |
| A signal ended it | `The plugin <name> was ended by a signal; details are in the plugin's log on this machine.` | `command_failed` |
| It printed more than 6 MiB | `The plugin <name> gave an answer that was refused (too_large).` | `command_failed` |
| The document was refused | `The plugin <name> gave an answer that was refused (<class>).` | `command_failed` |

Every timeout is `timed_out`, including a program that ran past its own limit.

## What leaves the machine

From a plugin's run the app sends the server, shows in a Check or keeps in Recent deliveries:

- the plugin's registered name, as the `provider` of each of its items and problems;
- each item's name (as `<plugin>.<name>`), kind, stage, base, path or variable, mode, size, fingerprint and expiry;
- each item's **content or value, in the answer to the server only**;
- each problem's **code**, with words the app writes: `The plugin <name> reported: <words for the code>.`, or one of the fixed failures above (`The plugin <name> did not answer in time.`, for example).

Choose a plugin's name with that in mind: it is not a secret.

It never sends or shows a problem's `detail`, the program's standard error, or any other byte of its standard output. The descriptor's strings and the stored config go to the app's own view and no further. The app's IPC never carries the registration's `command`, `env` or its values, and every revision it shows is a digest keyed with the machine's fingerprint key, so none can be used to check a guess at an argument or a variable's value.

!!! warning "An item's name and path are published"
    A plugin that puts a secret in an item's **name**, a file's **path** or a variable's **name** has published it: those are sent to the server and shown in a Check. Only the item's content or value is a secret to the app.

## Rules for authors

- Never use `user`, `shed` or `repo` to decide **whether** someone may have a secret, only **which** one. The server wrote them. Scope the plugin to the servers you trust with `only.servers`: that is the one rule the app checks against the server that actually asked.
- Treat those strings as data, never as shell text. Start the program you call with an argument list, not through a shell.
- Expect two runs at once. Keep any session cache in a file of your own, written atomically.
- The working directory is not specified.
- Exit `0` and report a problem when you can answer at all, so the person sees what went wrong in the app's words. Exit non-zero only when you cannot answer, and say why on standard error.
- Never put a secret in an item's name or path, nor in standard error: the [log](#the-log) holds whatever you print.
- Read the request as strictly as the app reads your answer. The [`hello` example](https://github.com/charliek/shed/tree/main/examples/credential-plugins/hello) does.

## The program check

Before each run, the app expands a leading `~/` and requires the program to be an absolute path to a **regular file** owned by you or by root, with **no group or other write bit**. A symbolic link is followed and the file it leads to is judged. Otherwise the run is not started and the problem is `missing_input` (the program was not found, or fails the check), with the fixed words above. A path that is not valid UTF-8 once `~/` is expanded (a home directory whose name is not) is refused the same way, so the path checked is always the path started. The check and the start count against the run's time: a program on a mount that does not answer is `timed_out` at the run's deadline, and anything it starts late is stopped before its process slot is given back.

| What is wrong | Fix |
|---|---|
| Group or other can write the program | `chmod 700 <program>` (or `install -m 0700` it again) |
| Another user owns it | `sudo chown "$USER" <program>`, or install your own copy |
| `command`'s first string names a directory or another non-file | Name the program file itself |

Two limits are part of the design:

- **The check and the spawn are two steps.** They resolve the program's path separately, and a file changed or swapped in between is not caught. So keep the program, and **every directory on its path** (each one from `/` down, and those a symbolic link on the way leads through), writable only by you or by root: the check judges the file alone, and whoever can change a directory on the path can put another program at it after the check.
- **The interpreter is not checked.** For a script, the check applies to the script, not to `python3` or the program its first line names, and not to the directory holding the script or to the files the script reads.

## The settings file check

The app reads `delivery.toml` the same way whether or not it registers a plugin: opened once, non-blocking (a FIFO at the path cannot stall it), and judged on the opened file. A symbolic link is followed and the file it leads to is judged. Two different outcomes follow from what it finds:

| Outcome | When | What works |
|---|---|---|
| `settings_unreadable` | The file is not a regular file (a directory, a FIFO), is larger than 1 MiB, is not UTF-8, or breaks the schema | **Nothing** delivers, built-in providers included: each answer carries one `delivery` problem, the view shows the error in fixed words (with a line and column when the file is not valid TOML or breaks the schema; otherwise what is wrong, such as `delivery.toml is not a regular file` or `delivery.toml is larger than 1 MiB`), and every save is refused `settings_unreadable` until the file is fixed. |
| `plugins_unsafe` | The file reads, registers at least one plugin, and either the file or the directory holding it (`~/.config/shed`) is not owned by you or has a group or other write bit | The built-in providers work as before. **No plugin is described or run**, and the view and each answer say, in fixed words, `Plugins are off: delivery.toml (or its directory) can be changed by another user. Run: chmod 600 ~/.config/shed/delivery.toml` |

While plugins are off, every write to the file by the app is refused (`plugins_unsafe`), because a save would make the file the app's own and so trust every registration in it. The words name the commonest fix; the full remedy depends on what is wrong:

| What is wrong | Fix |
|---|---|
| Group or other can write the file or the directory | `chmod 600 ~/.config/shed/delivery.toml` and `chmod 700 ~/.config/shed` |
| Another user owns the file or the directory | Make it yours: `sudo chown "$USER" ~/.config/shed ~/.config/shed/delivery.toml`, or move the file aside, create the directory and file again as yourself, and copy the contents in |
| The path is not a regular file | Replace it with a regular file (this is `settings_unreadable`, not `plugins_unsafe`) |

## The log

For every run, whatever its outcome (a timeout included), the app writes `delivery/plugins/<name>.log` under its state directory (macOS `~/Library/Application Support/shed`, Linux `$XDG_DATA_HOME/shed` else `~/.local/share/shed`; `SHED_BROKER_STATE_DIR` replaces it). The directory is mode `0700` and the file `0600`. Each run replaces the file through a temporary file and a rename; of two runs at once, the last to finish is kept.

```text
time: 2026-11-28T10:00:03Z
verb: provide
outcome: exit status 0
detail: the greeting is empty
stderr (the last 40 bytes):
shed-plugin-hello: something it printed
```

| Line | Holds |
|---|---|
| `time`, `verb`, `outcome` | When, `describe` or `provide`, and how it ended (`exit status N`, `ended by a signal`, `timed out`, `printed more than its bound`, `program not found`, `program refused: not a file only its owner may change`, `could not be run`) |
| `refused` | The class, when the answer was refused |
| `detail` | Each problem's `detail`, in order |
| `stderr` | The last 16 KiB of the program's standard error |

Nothing in the log goes into a problem, a Check, a status, an IPC answer or a request to a server. It holds whatever the program printed, so a plugin must not print a secret.
