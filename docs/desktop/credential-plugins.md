# Credential plugins

A credential plugin is a program you write or install that gives the desktop app one more source of [delivered credentials](credentials.md): a vault, a company tool, anything a script can read. You register it by hand in `delivery.toml`. The app asks it what it needs, draws its form in the **Credentials** view, and runs it each time a shed is created or provisioned, beside the five built-in providers.

This page is the guide: registering a plugin, what the view shows, and a walkthrough with the `hello` example. The protocol a plugin speaks is on the [Credential plugins](../reference/credential-plugins.md) reference page, which also says what leaves your machine and what a plugin's author must do.

!!! warning "A plugin is a program that runs as you"
    Registering a plugin lets `delivery.toml` start a program on your machine, with your environment, every time a delivery asks. The app refuses to read plugins from a file other users could change, and refuses to run a program they could change, but it cannot judge what the program does. Install only plugins you trust, scope each to the servers you trust with `only`, and never copy a registration from a source you have not read.

## Register a plugin

A plugin is a `[plugins.<name>]` table in `~/.config/shed/delivery.toml`. The app never writes `command`, `env` or `timeout_seconds`; you do, by hand. It writes `enabled`, `only` and `[plugins.<name>.config]` from the form.

```toml
[plugins.onepassword]
enabled = false
command = ["~/bin/shed-plugin-1password"]
timeout_seconds = 60
only = { servers = ["work"] }

[plugins.onepassword.env]
OP_SERVICE_ACCOUNT_TOKEN_FILE = "~/.config/op/shed-token"

[plugins.onepassword.config]      # written by the app from the form
vault = "Dev"
per_repo = true
```

| Key | Rule |
|---|---|
| table name | The plugin's name and its items' provider. `[a-z0-9][a-z0-9_-]{0,30}`, no dot. Not `ssh-key`, `github`, `api-keys`, `envsecrets-login`, `files`, `git-config`, `delivery` or `plugins`. At most 16 plugins. |
| `enabled` | Required boolean. The form's **Set up** turns it on. A plugin that is off is still described (so its form can be drawn) but never runs for a delivery. |
| `command` | Required, 1 to 16 strings, none holding a NUL. The first is the program: an absolute path or one starting `~/`. The other strings are its first arguments; the app adds the verb (`describe` or `provide`) after them. No shell is involved. |
| `timeout_seconds` | Optional integer, 1 to 120. Default 15. A run never outlasts what is left of its call's budget (a delivery's, or a Check's 60 seconds). |
| `only` | Optional. The same [`only` rules](credentials.md#the-only-rules) as any provider: `servers`, `backends`, `repos`. Only `servers` holds against a dishonest server. |
| `env` | Optional table of strings, added over the app's environment for both verbs. At most 32 variables, names `[A-Z_][A-Z0-9_]{0,127}`, values up to 8,192 bytes with no NUL. This is where a plugin finds a token file or a program's path. The app passes the values as they are: a plugin that takes a path here expands `~/` itself, as the 1Password example does. |
| `config` | Optional. What the form stored: at most 32 keys `[a-z][a-z0-9_]{0,31}`, each a string (up to 1,024 bytes, no control character) or a boolean. |

An unknown key, or a value of the wrong type, is refused with its location in the file and never its value. Comments in the file are lost when the app saves it.

### The file and the program must be yours alone

When `delivery.toml` registers a plugin, the app requires the file **and** the directory that holds it (`~/.config/shed`) to be owned by you with no group or other write bit. Otherwise no plugin is described or run, the five built-in providers work as before, and the view says:

```text
Plugins are off: delivery.toml (or its directory) can be changed by another user. Run: chmod 600 ~/.config/shed/delivery.toml
```

The words name the commonest fix. What to do depends on what is wrong:

| What is wrong | Fix |
|---|---|
| Group or other can write the file or the directory | `chmod 700 ~/.config/shed` and `chmod 600 ~/.config/shed/delivery.toml` |
| Another user owns the file or the directory | `sudo chown "$USER" ~/.config/shed ~/.config/shed/delivery.toml`, or create them again as yourself and copy the contents in |

While plugins are off the app writes nothing to the file for any provider: a save would make the file the app's own and so trust every registration in it. A change you make in the view is refused (`plugins_unsafe`) until the file and directory are fixed.

That is different from a file the app cannot read at all: one that is not a regular file (a directory, a FIFO), is larger than 1 MiB, is not UTF-8 text or breaks the schema. Then **no provider delivers**, built-in ones included, the view shows the error in fixed words (a line and column for a TOML or schema error; otherwise what is wrong, such as `delivery.toml is not a regular file`), and every save is refused `settings_unreadable` until you fix the file. See [the settings file check](../reference/credential-plugins.md#the-settings-file-check).

The program is checked before **each** run: it must be an absolute path to a regular file owned by you or root that no other user can write. Otherwise the run does not start and a Check says `The plugin <name> was not run: its program must be a file only you (or root) can change.` Install it with `install -m 0700`; if another user owns it, `chown` it or install your own copy; if `command`'s first string names a directory, name the program file itself. The check covers the program file only, not its interpreter or the files it reads; see [the program check](../reference/credential-plugins.md#the-program-check).

## In the Credentials view

A plugin's row sits under the five built-in providers, in name order, titled and described by what the plugin said about itself, with a **plugin** tag. The row's words come from the app and the plugin's descriptor, never from a server.

| Row | Meaning |
|---|---|
| Reading what this plugin needs… | The app is running the plugin's `describe` (5 seconds at most). The view asks again every second until it answers. Nothing is described while plugins are off. |
| This plugin could not describe itself (`<class>`) | The answer was refused or the program did not run. `<class>` is one of the [refusal classes](../reference/credential-plugins.md#refusal-classes) or `exit_status`, `signal`, `timed_out`, `too_large`, `program_not_found`, `program_unsafe`, `failed`. Fix the plugin, then **Reload**. |
| This plugin was registered since this view was read. Reload it to see its form. | You added or edited the registration while the view was open. **Reload**. |
| This plugin's registration changed since this view read it. Reload it to see its form. | You edited `command`, `env` or `timeout_seconds` by hand. **Reload**. |

The actions:

| Action | Does |
|---|---|
| **Set up** (off) / **Edit** (on) | Opens the form drawn from the plugin's descriptor: a text field, a switch or a choice for each field, then the usual scope. **Save and turn on** writes `[plugins.<name>.config]` and turns it on. A plugin cannot be turned on until its required fields are filled. |
| **Turn off** | Sets `enabled = false`. Needs no descriptor. |
| **Reload** | Forgets what the app knows of the plugin and runs its `describe` again. Use it after you fix a plugin or edit its registration. |

There is no **Remove**: a plugin is registered and removed by editing `delivery.toml`.

A form is saved against the **revision** it was drawn from, a keyed digest of the registration and the descriptor. If you edit `command`, `env` or `timeout_seconds` by hand between opening a form and saving it, the save is refused (`conflict`) and the form is discarded: nothing is written on the strength of a registration you did not see. If the plugin has not described itself, the only possible change is turning it off (`not_described`).

### Check

**Check** lists, in its note, what it will run: `gh` and the passphrase command when those providers are on, and "the plugin `<name>`" for each plugin that is on and that its `only` rules let through for the Check's target. Pressing it re-reads the settings first and runs nothing (`settings_changed`) if that run list is no longer the one in the note: a command added or removed (a provider or plugin turned on or off, or a scope edited so that one now joins or leaves the list for this target), `gh`'s path or the passphrase command changed, or a plugin's `command`, `env` or `timeout_seconds` edited (each plugin in the list carries a keyed revision of its registration). Any other change does not stop it; the Check runs with the settings as they are. A plugin is told it is a Check and shares **60 seconds** with the Check's other plugins. It shows names, targets and sizes, never a value.

A Check that runs plugins needs a server: pick a shed, or a server with a backend (a repository is optional). With neither, no plugin runs and the Check says `Pick a server to check a plugin.` for each one that is on. A plugin that your `only` rules do not let through for the Check's server, backend and repository is not run either.

A plugin that failed is one problem in fixed words, for example `The plugin hello exited with status 1; details are in the plugin's log on this machine.`, with the log's path under it.

### The log

Every run, whatever its outcome, is written to `delivery/plugins/<name>.log` under the app's state directory (macOS `~/Library/Application Support/shed`, Linux `$XDG_DATA_HOME/shed` else `~/.local/share/shed`; the directory `0700`, the file `0600`). It holds the time, the verb, how the run ended, the class of a refused answer, each problem's `detail` and the last 16 KiB of the program's standard error. This is where a plugin's own words go: they never reach a server, a Check or the app's other logs. The log's path is shown under a failed plugin's row and in its Check. See [The log](../reference/credential-plugins.md#the-log).

## Walkthrough: the `hello` example

`hello` holds no secret. It has one field of each kind and delivers one environment variable and one file built from them, so you can see the whole path: register, set up, Check, create a shed. You need Python 3 on the machine that runs the app, a checkout of the shed repository, and a server that this machine answers for (see [Credentials](credentials.md#where)).

1. **Copy the program** somewhere only you can change, from the repository's root:

    ```bash
    mkdir -p ~/bin
    install -m 0700 examples/credential-plugins/hello/shed-plugin-hello ~/bin/shed-plugin-hello
    ```

    Try it by hand; it prints its descriptor:

    ```bash
    echo '{"versions":[1]}' | ~/bin/shed-plugin-hello describe
    ```

2. **Register it.** Add this to `~/.config/shed/delivery.toml` (the file is created if it does not exist), then make the file and its directory yours alone. `work` stands for the server you will use throughout: its name in your shed config (`shed server list`), which this machine answers for.

    ```bash
    mkdir -p ~/.config/shed
    cat >> ~/.config/shed/delivery.toml <<'EOF'

    [plugins.hello]
    enabled = false
    command = ["~/bin/shed-plugin-hello"]
    EOF
    chmod 700 ~/.config/shed
    chmod 600 ~/.config/shed/delivery.toml
    ```

    The file may already hold other providers' tables. Appending is safe, as long as no `[plugins.hello]` table exists yet and the file does not define `plugins` as an inline table (`plugins = { … }`): TOML cannot add a `[plugins.hello]` table to one. In that case, add `hello` inside the inline table, or rewrite it as `[plugins.<name>]` tables.

3. **Open the Credentials view** in the app's sidebar. Under the five providers a **Hello** row appears with the **plugin** tag. If it says "Reading what this plugin needs…", wait a moment; if it says the plugin was registered since the view was read, press **Reload**. If the view says "Plugins are off", fix the file and directory as [The file and the program must be yours alone](#the-file-and-the-program-must-be-yours-alone) says (the two `chmod` commands from step 2 for a mode, `chown` when another user owns either), and open the view again.

4. **Set it up.** Press **Set up** on the Hello row. The form has **Greeting** (text, required, filled with `hello`), **Loud** (a switch, off) and **Punctuation** (a choice, `!`). Under them, scope it: choose **Only these** and tick `work`. Press **Save and turn on**. The app writes `[plugins.hello.config]`, turns the plugin on and leaves `command` as you wrote it.

5. **Check it.** In the Check section choose **A server**, pick `work` and the backend your sheds there run on (the picker starts on it when every shed the app lists for `work` runs on one backend; otherwise it starts on VZ, so choose **Firecracker** for a Firecracker server), and leave the repository empty; or choose **A shed** and pick a shed on `work`. The note says which commands will run, including "the plugin hello". Press **Check**. The list shows two rows, each the provider's title and where the item lands, and no value: `Hello: $HELLO_GREETING` and `Hello: ~/.config/hello/greeting.txt`. Press **Details** to see each item's target, kind, stage, mode, size and fingerprint. The greeting itself arrives in step 6: the words, then the server's name, then the punctuation, so with the server named `work`, `hello, work!`.

6. **Create a shed** on that server and read what arrived:

    ```bash
    shed -s work create demo
    shed -s work exec demo -- sh -c 'echo "$HELLO_GREETING"; cat ~/.config/hello/greeting.txt'
    ```

    Name the server with `-s` (`--server`): a plain `shed create` goes to your default server, which the plugin's scope may leave out. Both lines say `hello, work!` (with your server's name). To deliver it to a shed you already have, run `shed -s work provision demo`.

7. **See the log.** `hello` prints nothing on success, so its log holds only the run's outcome. Read it at `delivery/plugins/hello.log` under the state directory. To see a failure, open **Edit**, set **Greeting** to a single space and save, then press **Check** again: the plugin answers with a `missing_input` problem, the Check says `The plugin hello reported: something it needs is not set.`, and the log's `detail` line says why.

To remove it, delete the `[plugins.hello]` tables from `delivery.toml` and the program from `~/bin`.

## The 1Password example

`examples/credential-plugins/onepassword/` delivers fields of 1Password items: a field labelled `env:NAME` becomes an environment variable, a field labelled `file:<path>` a file in the home directory, for the items of one vault that carry a tag. With **Per-repository items** on, items tagged `shed:<owner>/<name>` are delivered to a shed of that repository, and their `file:project:<path>` fields land in its project directory. It reads the vault with the 1Password CLI (`op`), signed in as a service account, and sets `timeout_seconds = 60` because it makes one `op` call per item.

Its README gives the form, the registration with its `env` table, the token handling and the exact `op` calls. Two things to know before you use it:

- **It has been tested only against a fake `op`** that answers in the JSON shape 1Password's documentation gives. It has not been run against a real vault. Try it with a throwaway vault first.
- Its README states a few specifics: files it delivers are always mode `0600`; an item is delivered only when the item itself carries the tag exactly (an item tagged `shed/archive` is left out, and one whose tags cannot be read is left out with a problem); and a target or variable the app refuses (`file:.ssh/authorized_keys`, `env:PATH`) costs that item only, with a problem, while the others are delivered.

Never put a secret in a field's label: a file's path and a variable's name are sent to the server and shown in a Check.

## When something fails

| You see | Meaning | Do |
|---|---|---|
| Plugins are off: `delivery.toml` (or its directory) can be changed by another user | The file or `~/.config/shed` is writable by someone else, or is not yours | `chmod 700 ~/.config/shed; chmod 600 ~/.config/shed/delivery.toml`; if another user owns either, `chown` it to yourself (see [above](#the-file-and-the-program-must-be-yours-alone)) |
| The settings file cannot be read (a line and column for a TOML or schema error; otherwise "not a regular file", "larger than 1 MiB" or "not UTF-8 text") | `delivery.toml` is not a regular file, is too large or breaks the schema; nothing delivers | Fix or replace the file; saves are refused `settings_unreadable` until then |
| The plugin `<name>` was not run: its program was not found | `command[0]` does not exist | Fix the path in `delivery.toml`, then **Reload** |
| The plugin `<name>` was not run: its program must be a file only you (or root) can change | The program is not a regular file, or is group or other writable, or another user owns it | `chmod 700` the program; `chown` it if another user owns it; point `command` at the file itself if it names a directory |
| The plugin `<name>` did not answer in time | It outran `timeout_seconds` or what was left of the delivery's (or Check's) budget | Raise `timeout_seconds` (up to 120) if the plugin is slow, or fix the plugin |
| The plugin `<name>` gave an answer that was refused (`too_large`) | It printed more than 6 MiB | Fix the plugin |
| The plugin `<name>` exited with status N | The program failed | Read the plugin's log |
| The plugin `<name>` gave an answer that was refused (`<class>`) | The answer broke the protocol | Fix the plugin; the class says which rule |
| The plugin `<name>` reported: `<words>` | The plugin could answer and said what is wrong, as one of the contract's problem codes | Read the plugin's log for its own words |
| Save refused: the registration or form changed | You edited `command`, `env` or `timeout_seconds` since the form was drawn | Close the form, **Reload**, and open it again |
