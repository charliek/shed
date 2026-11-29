# shed-plugin-hello

The smallest credential plugin for the shed desktop app: an example to copy, holding no
secret. It speaks the plugin protocol, version 1. Its form has one field of each kind,
and it delivers one environment variable and one file built from them.

| Field | Kind | Default |
|---|---|---|
| `greeting` | text (required) | `hello` |
| `loud` | switch | off |
| `punctuation` | choice: `!`, `.`, `?` | `!` |

It delivers, under its own name:

| Item | What |
|---|---|
| `hello.greeting` | `HELLO_GREETING`, the greeting with the server's name: `hello, work!` |
| `hello.file` | `~/.config/hello/greeting.txt`, the same words and a newline (mode `0644`) |

A greeting it cannot deliver (empty, or one that would make the variable start with a
space or hold a character that is not printable) is answered with a `missing_input`
problem and no item. It reads its requests as strictly as the app reads its answers:
UTF-8, one object, no repeated member, no `null`, no unknown member, integer versions;
anything else exits 1 with a line on stderr. Python 3, standard library only.

## Register it

Copy the program somewhere only you can change (the app refuses to run a program that
its group or others may write), and name it in `~/.config/shed/delivery.toml`:

```bash
install -m 0700 shed-plugin-hello ~/bin/shed-plugin-hello
chmod 600 ~/.config/shed/delivery.toml
chmod 700 ~/.config/shed
```

```toml
[plugins.hello]
enabled = false
command = ["~/bin/shed-plugin-hello"]
```

The plugin's row appears in the app's Credentials view, under the five built-in
providers. **Set up** draws its form; saving it writes `[plugins.hello.config]` and turns
the plugin on. The app never changes `command`.

## Try it by hand

```bash
echo '{"versions":[1]}' | ./shed-plugin-hello describe
echo '{"version":1,"config":{"loud":true},"server":"work","reason":"create","deadline":"2026-11-28T10:00:28Z","shed":{"name":"widgets","id":"q6c3","backend":"vz"}}' \
  | ./shed-plugin-hello provide
```

What it prints on stderr goes to the plugin's log on your machine, and nowhere else.
