# shed-plugin-1password

A credential plugin for the shed desktop app that delivers fields of 1Password items to
your sheds. It reads the vault with the 1Password CLI (`op`), signed in as a 1Password
service account, and speaks the plugin protocol, version 1. Python 3, standard library
only.

> **Tested only against a fake `op`.** Its tests run it against `tests/fake-op`, which
> answers in the JSON shape 1Password's documentation gives (links below). It has not
> been run against a real vault or a real `op`. Try it with a throwaway vault first.

## What it delivers

`provide` lists the vault's items that carry the tag, reads each one, and looks at each
field's **label**:

| Label | Delivered as |
|---|---|
| `env:NAME` | the environment variable `NAME`, with the field's value |
| `file:<path>` | a file at `~/<path>` in the shed (mode `0600`), holding the field's value |
| `file:project:<path>` | a file at `<path>` in the shed's project directory; **per-repository items only** |
| anything else | nothing (`username`, `password`, `notesPlain` and the rest are left alone) |

With **Per-repository items** on, items tagged `shed:<owner>/<name>` are delivered too,
for a shed whose repository is `<owner>/<name>` (the name the server reports, for example
`example/widgets` for `git@git.example.test:example/widgets.git`).

The app delivers each item under the plugin's name (`onepassword.env-npm_token`, say) and
holds it to the same rules as any other provider: a target the app refuses (for example
`file:.ssh/authorized_keys`) or a variable it refuses (for example `env:PATH`) is left out
with a problem, and the other items are still delivered.

An item's name is built from the variable's name or from a digest of the file's path,
never from a value or an item's title. A file's path and a variable's name do leave your
machine (the server and the preview show them), so never put a secret in a label.

## Its form

| Field | Kind | Default | What |
|---|---|---|---|
| `vault` | text, required | none | The vault to read, by name or ID. |
| `tag` | text | `shed` | Items with this tag are delivered to every shed. No comma. |
| `per_repo` | switch | off | Also deliver items tagged `shed:<owner>/<name>` for the shed's repository. |

1Password returns items whose tag sits *under* the one asked for (`shed/archive` for
`shed`). The plugin delivers an item only when the item itself, as `op item get` prints
it, carries the tag exactly (or, for a per-repository item, `shed:<owner>/<name>`
exactly). An item whose `tags` cannot be read is left out with an `unreadable` problem.

## Set it up

1. Create a 1Password service account that can read only the vault you deliver from
   ([1Password: get started with service accounts](https://www.1password.dev/service-accounts/get-started/)),
   and keep its token in a file only you can read:

    ```bash
    mkdir -p ~/.config/op && chmod 700 ~/.config/op
    install -m 0600 /dev/null ~/.config/op/shed-token
    # paste the token into ~/.config/op/shed-token
    ```

2. Install `op` ([1Password CLI](https://www.1password.dev/cli/)), and copy the plugin
   somewhere only you can change (the app refuses to run a program its group or others
   may write), from this folder:

    ```bash
    mkdir -p ~/bin
    install -m 0700 shed-plugin-1password ~/bin/shed-plugin-1password
    ```

3. Register it in `~/.config/shed/delivery.toml` (created if it does not exist; if the
   file defines `plugins` as an inline table, `plugins = { … }`, add it there instead),
   then make the file and its directory yours alone:

    ```bash
    mkdir -p ~/.config/shed
    cat >> ~/.config/shed/delivery.toml <<'EOF'

    [plugins.onepassword]
    enabled = false
    command = ["~/bin/shed-plugin-1password"]
    timeout_seconds = 60          # one op call per item: allow more than the default 15
    only = { servers = ["work"] } # optional: the servers it delivers to

    [plugins.onepassword.env]
    OP_SERVICE_ACCOUNT_TOKEN_FILE = "~/.config/op/shed-token"
    # OP_BIN = "/opt/homebrew/bin/op"   # when op is not on the app's PATH
    EOF
    chmod 700 ~/.config/shed
    chmod 600 ~/.config/shed/delivery.toml
    ```

4. In the app's Credentials view, the **1Password** row appears under the built-in
   providers. **Set up** draws the form; save it to turn the plugin on, then **Check**
   with a server picked to see what it would deliver (names, targets and sizes, never a
   value).

## Its environment

| Variable | What |
|---|---|
| `OP_SERVICE_ACCOUNT_TOKEN` | The service account token. When set, it is used. |
| `OP_SERVICE_ACCOUNT_TOKEN_FILE` | A file holding the token, read when `OP_SERVICE_ACCOUNT_TOKEN` is not set. A `~/` at its start is your home directory (the plugin expands it; the app passes the value as written). |
| `OP_BIN` | The `op` program: an absolute path, a path with a slash (made absolute), or a bare name looked up on the `PATH`. Without it, `op` is looked up on the `PATH` the app was started with. A `PATH` lookup searches only its absolute entries: an empty or relative entry, which the working directory would resolve, is skipped. |

Set them in the plugin's `env` table. The token is handed to `op` in its environment and
nowhere else: it is never printed and never passed as an argument.

## What it reports

It exits 0 with a problem whenever it can answer, so the app can say what went wrong (at
most one problem per code):

| Code | When |
|---|---|
| `missing_input` | `op` is not found; no vault is set; a setting is not of its field's kind; the tag holds a comma; a `file:project:` field on an item that is not per-repository; an `env:`/`file:` field with no value |
| `signed_out` | no token is set, the token file is empty, or `op` says it is not signed in or the token is refused |
| `unreadable` | the token file cannot be opened or read, or is not a regular file; a field's text is not Unicode; an item's `tags` cannot be read (that item is left out) |
| `timed_out` | the time left before the request's deadline ran out before `op` answered |
| `command_failed` | `op` failed in another way (an unknown vault, say), printed something that is not JSON, or printed more than 8 MiB |

A failure reading one item loses that item only; signed out or out of time ends the run
with no item. The app shows only the code, in its own words. Each problem's detail is
fixed text naming the call and how it ended (`op item get <id>: op exited 1`, say), and
which item and field label it concerns; it goes to the plugin's log on your machine,
`delivery/plugins/onepassword.log` under the app's state directory, and nowhere else.
What `op` prints on stderr is read only to tell "not signed in" from other failures: it is
never copied into a detail, the log or the answer, since a diagnostic can hold a value.

## How it calls `op`

Always with an argument list, never through a shell, so a server's words (the shed's
name, its user, its repository) cannot become a command:

```text
op item list --vault=<vault> --tags=<tag> --format=json
op item get <item id> --vault=<vault> --format=json --reveal
```

Each call's time limit is what is left before the request's deadline, less the app's own
2 s margin and half a second to write the answer, measured on a monotonic clock, and at
most 120 s. The registration's `timeout_seconds` (and, for a Check, its 60 s shared by
every plugin) can end the whole run sooner: the app then stops the plugin and reports
`timed_out` itself. `op` runs in the plugin's own process group, so when the app ends
the run (its time limit, or the app shutting down) `op` and anything it started end too.
Each call's cutoff is fixed before `op` starts; at the cutoff, or when `op` prints more
than 8 MiB on stdout, the plugin kills `op` and waits a quarter of a second at most. Its
stderr is kept up to 16 KiB. `op` is resolved once to an absolute path (`OP_BIN`, or `op`; a
bare name on the `PATH`'s absolute entries only, never in the working directory), and that path is checked and run. `op` gets no stdin, so it cannot prompt. The token file is opened
non-blocking and must be a regular file.

The JSON shapes it reads are from 1Password's documentation:

- `op item list` and `op item get`, their flags and examples:
  <https://www.1password.dev/cli/reference/management-commands/item/>
- the item JSON (`id`, `title`, `category`, `vault`, `fields[]` with `id`, `type`,
  `purpose`, `label`, `value`, `section`):
  <https://www.1password.dev/cli/item-template-json/> and
  <https://www.1password.dev/cli/item-fields/>
- `--format json`, and `reference` on a field:
  <https://www.1password.dev/cli/reference/>
- the service account token in `OP_SERVICE_ACCOUNT_TOKEN`:
  <https://www.1password.dev/service-accounts/use-with-1password-cli/>

The documentation shows no `tags` member in this JSON. The plugin requires it on each
item it delivers (see [Its form](#its-form)): if your `op` does not print `tags`, every
item is left out with an `unreadable` problem, and this plugin needs changing.

## Test it

```bash
python3 tests/test_plugin.py
```

The tests run the plugin against `tests/fake-op` and the canned items under
`tests/fixtures/` (one folder per vault): env and file fields, per-repository items,
exact tags (with and without `tags` in the listing), signed out, `op` missing, a refused
target, a diagnostic holding the token and a value, an unrelated diagnostic that only
looks like a sign-in failure, output past its bound with a descendant holding the pipe,
a stderr flood, `op` ending with the plugin's process group, the deadline (with a
controlled clock for a slow start), `OP_BIN` resolution, UTF-8 under another locale, and
strict reading of requests.
They pass only when every test passes and none is skipped. The shed repository's crate
test `crates/shed-provision/tests/onepassword_plugin.rs` runs them, and reads the
plugin's answers with the app's own parser and answer builder.

## Try it by hand

```bash
echo '{"versions":[1]}' | ./shed-plugin-1password describe
echo '{"version":1,"config":{"vault":"Dev"},"server":"work","reason":"create","deadline":"2999-01-01T00:00:00Z","shed":{"name":"widgets","id":"q6c3","backend":"vz"}}' \
  | OP_BIN=tests/fake-op FAKE_OP_DIR=tests/fixtures FAKE_OP_TOKEN=t OP_SERVICE_ACCOUNT_TOKEN=t \
    ./shed-plugin-1password provide
```
