# CLI Reference

Complete reference for the `shed` command-line interface.

!!! warning "Migration from v0.4.x"
    Two image commands were removed in the OCI image rollout:

    - `shed image build --from <ref>` — use [`shed image pull`](#shed-image-pull) instead. Pulls are now registry-direct via `go-containerregistry` and don't require a Docker daemon.
    - `shed image install` — host-side blob install. The same effect is now produced by `shed image build`, `shed image pull`, or `shed image load`.

    The variant lineup also changed. The old `default`, `devtools`, and `experimental` variants are replaced by `base` and `full` (a third variant, `extensions`, existed for a time and was removed in v0.11). See [Images](images.md) for the new lineup.

## Global Flags

| Flag | Short | Description |
|------|-------|-------------|
| `--server` | `-s` | Target server (overrides default) |
| `--verbose` | `-v` | Increase output verbosity (`-v` for expanded, `-vv` for full detail) |
| `--config` | `-c` | Config file path (default: `~/.shed/config.yaml`) |
| `--json` | | Emit structured JSON to stdout (suppresses verbose output) |

## Server Management

### shed server add

Adds a new server to the client configuration.

```bash
shed server add <host> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--name` | `-n` | Derived from host | Friendly name for server |
| `--ssh-port` | | `2222` | SSH port used for first contact (host-key pin + credential bootstrap) |
| `--port` | `-p` | `8080` | HTTP API port; used only by the no-credential fallback (ignored when `--https-port` is set) |
| `--https-port` | | | HTTPS port to reach the server on: overrides the port its bootstrap bundle reports, and selects the TLS endpoint for the no-credential fallback |
| `--secure` | | `false` | Fallback only: go straight to TLS on the default secure port (8443) instead of probing plain HTTP |
| `--fingerprint` | | | Expected SSH host-key fingerprint (`SHA256:...`); verified out-of-band and fails on mismatch |
| `--tls-fingerprint` | | | Expected TLS cert fingerprint (`sha256:...`); verified out-of-band and fails on mismatch |
| `--trust-on-first-use` | | `false` | Trust the server's SSH host key (and TLS cert) without prompting |
| `--identity-file` | | | The SSH private key this entry uses, and the only one ssh offers for it (see [One SSH key per entry](#one-ssh-key-per-entry)) |

**First contact is over SSH.** `server add` scans the server's SSH port (`--ssh-port`, default `2222`), pins the host key in `~/.shed/known_hosts`, and then mints a credential over the reserved `_bootstrap` SSH channel. The bundle the server returns describes everything else — API port, TLS pin, and which credential shape the server issues — and the entry is only saved after an authenticated `GET /api/info` over that endpoint succeeds.

This order is what makes an `auth.mode: mtls` server addable at all: its HTTPS listener requires a client certificate to complete the handshake, so an unenrolled client cannot read `/api/info` over HTTP first. Since the SSH port is no longer discovered from `/api/info`, a server listening on a non-default SSH port needs `--ssh-port`.

The host key is confirmed before it is pinned, closing the add-time MITM window: the command prints the SHA256 fingerprint and, on an interactive terminal, asks you to confirm. Supply `--fingerprint SHA256:...` (read from the server's startup log) to verify out-of-band, or `--trust-on-first-use` to accept without a prompt. When stdin is not a terminal (scripts/CI), the key is trusted on first use unless `--fingerprint` is given; `--json` refuses to trust silently. A host already pinned with a **different** key is a hard error — never a silent re-pin.

What the bootstrap returns decides the rest:

| Server | Result |
|---|---|
| `auth.mode: mtls` | A client certificate + key, written `0600` under `~/.shed/creds/<name>/` and referenced by `client_cert_file` / `client_key_file` |
| `auth.mode: open` | The server issues no credential, so the command falls back to the HTTP probe (`--port`, `--https-port`, `--secure`) to find the API endpoint, and writes the entry with `auth_mode: open` |
| `auth.mode: token` (a server older than v0.10.0) | Refused: the server and client versions do not match. This client enrols client certificates only; upgrade the server (v0.10.0 or later, `auth.mode: mtls`) |

A stored entry has two usable states, `auth_mode: mtls` and `auth_mode: open`. An entry with no `auth_mode`, or with any other value (every entry from a server in the removed token mode, and every open entry written before v0.16), is refused with a message that names it and says the server and client versions do not match; nothing is dialled. Remove it and add it again (`shed server remove NAME`, then `shed server add HOST --name NAME`), or, for a server that runs `auth.mode: mtls`, `shed server update NAME --refetch`. Nothing switches an entry's mode on its own: `--refetch` against an mtls server writes `mtls` whatever the entry recorded, and an entry for an open server is removed and added again. See the [v0.15 to v0.16 upgrade guide](../upgrades/v0.15-to-v0.16.md#clients-hold-two-entry-modes-mtls-and-open).

Against an mtls server your SSH key must be one the server accepts (a user's key wherever the server takes its users from: `auth.users`, `auth.ssh.github_users` / `authorized_keys` on a server with no user list, or an account service); a key that is not is a hard error, not a downgrade. ssh cannot say why a server refused every key it offered, so the error names each cause you can act on:

```text
the server refused every SSH key ssh offered for _bootstrap@shed.example.test: none of them is a user's key there,
or the right key has a passphrase and is not in your agent (shed runs ssh with BatchMode=yes: ssh-add it),
or the server's user list is not in force and only its local admins can log in. A key listed for a user moments
ago can be refused once while the server fetches it: try again in a minute. sdk/bootstrap: ...
```

(one line in the terminal). For an entry with its own key (`--identity-file`) it begins `the server refused the entry's SSH key "<path>" (and any other key ssh offered)`. Where a key is listed is the server operator's choice: on a server that takes its users from an account service it is added there, not in `server.yaml`. On a server with users, the entry acts as the user your key belongs to. From then on the CLI renews the credential transparently, near expiry and on a rejection. See [Security › Enrollment over SSH](security.md#enrollment-over-ssh) and [Security › Native pinned TLS](security.md#native-pinned-tls).

The add says who the entry is. Against an mtls server it prints the user the entry is now held to, after the enrol line; check that it is the user you expect:

```text
✓ Added server work (https://shed.example.test:8443, TLS pinned)
  Enrolled a client certificate over SSH (mtls mode)
  User: pat
  Set as default server
```

A server with no user list issues a certificate for its one implicit user, shown as `User: (implicit)`. An `auth.mode: open` server issues no credential, which names no user: it prints no `User:` line. With `--json` the result's `details` carry two members: `user`, the user name the entry records (omitted when it records none), and `user_implicit`, `true` when the entry's stored certificate is the implicit user's. The JSON never carries the text's `(implicit)` or `-`.

#### One SSH key per entry

`--identity-file <path>` names the SSH key the entry uses, so that a second entry for the same server, held to another user, needs no second host name:

```bash
shed server add shed.example.test --name work                                         # your everyday key
shed server add shed.example.test --name work-admin --identity-file ~/.ssh/id_admin   # the backup admin key
```

With `identity_file` set, three things hold, each checked at the points it names, not continuously (see the last limit below):

1. **The entry's API identity is that key and no other, at each check.** The server writes the SSH key that a `_bootstrap` login proved into the certificate it issues. Every enrolment for the entry (at the add, at `--refetch`, at each renewal, and a tunnel daemon's) compares that key with the public key of the identity file, and accepts the certificate only when they are the same. When they differ, nothing is stored or used and the command fails: `the server issued a certificate for SSH key "SHA256:…", but entry "<name>" uses only its identity_file "<path>" … ssh authenticated with a different key than the entry's identity file`. A certificate is also adopted only while the entry still names the identity file the enrolment started from and the key learned from that file is still the one it used: if another `shed` command changed the entry's `identity_file`, or the key file was replaced, while ssh ran, nothing is stored or recorded and the command stops using what it held. The same comparison is made each time a stored certificate is loaded for use: one made for another key (stored before the entry's `identity_file` was set or changed, or by another program) is never presented, and the entry enrols again with its identity file on its next use, under the same rules as any enrolment (the user it is held to included). So `--identity-file` without `--refetch` takes effect at the next command; `--refetch` enrols with the key at once. If the identity file cannot be read at any of these points, whether or not a certificate is stored, the command fails with its `identity_file` message, nothing is presented and nothing is sent; a long-running command (a tunnel) that meets it at a renewal stops using the certificate it held.
2. **The CLI's own ssh for the entry never rides a connection another key opened.** Every ssh the CLI runs for the entry carries `-o ControlMaster=no -o ControlPath=none`: the enrolment, `shed console`, `shed exec`, `shed attach`, `shed sync`. Options on the command line win over your ssh config, so a `ControlMaster auto` there cannot hand this ssh a connection your other key authenticated. The roost transport keeps a shared connection of its own, under its own `ControlPath`, keyed by the identity file and by the key in it (learned at each use), so a key replaced at the same path never reuses a connection the old key opened.
3. **ssh offers that key first, and no key that is only in your agent.** Every ssh for the entry carries `-i <path> -o IdentitiesOnly=yes`.

**Your ssh config's keys:** OpenSSH has no option that makes ssh ignore the `IdentityFile` lines of your own ssh config. A `Host` or `Match` stanza that matches the server's host (or `Host *`) can still add its keys, and ssh offers them after the entry's key. For the API this is caught by item 1: a certificate made for such a key is refused. For shell access (`shed console`, `shed exec`, `shed attach`) the server accepts whichever key it knows, so if the entry must use one key for shell access too, keep no other `IdentityFile` for that host in `~/.ssh/config`.

**Through an alias, by another program:** item 2 is a promise about the ssh the CLI itself runs, whose command-line options win over any ssh config. The stanzas `shed ssh-config` generates, and the `Host` alias `shed attach` writes for roost, carry `IdentityFile "<path>"`, `IdentitiesOnly yes`, `ControlMaster no` and `ControlPath none`, but in an ssh config the first value found for an option wins: a stanza earlier in your own ssh config that sets `ControlMaster` or `ControlPath` for the same host takes precedence over these lines. A program other than the CLI that connects through the alias (plain `ssh`, an editor's remote mode, `rsync`) therefore gets only what your ssh config leaves the stanza to decide. The CLI never edits a stanza it did not write.

**An alias defined through `Include`:** `shed attach` refuses an alias that is declared anywhere in `~/.ssh/config` outside shed's managed block, but it reads that one file only. An alias defined in a file `~/.ssh/config` pulls in with `Include` is not seen by that check.

**Checked at these points, not continuously:** the key is checked when a stored certificate is loaded, when an enrolment is checked, and when an enrolment is adopted. It is not watched in between. A certificate a running process has already loaded stays in use until that process next loads or renews one, and a key file replaced after ssh has read it is caught at the next check, not at that one.

**A key that is away, or slow:** a long-running tunnel whose identity file is absent when it renews its certificate (a key on removable media) stops accepting new connections and must be started again (`shed tunnels stop`, then `shed tunnels start`) once the key is back. The key file is read while the CLI holds its config lock, so a key on a stalled network filesystem stalls the command (and any other `shed` command waiting for that lock).

The path is stored in `config.yaml` as `identity_file`, absolute, with a leading `~` expanded; nothing else about it is rewritten. A value is refused, by the flag and in a hand-edited `config.yaml` alike, when it is not an absolute path, is not valid UTF-8, begins or ends with whitespace (any Unicode whitespace), or contains NUL, CR, LF, `"`, `\`, `#`, `%` or `$` (ssh expands `%` tokens and `${…}` and unescapes `\` in `-i` and `IdentityFile`, and a quote or `#` breaks the config line). Move or link a key whose path has one of those characters. The file is checked when the flag is given and again each time it is used: it must be a readable regular file, and its public key must be learnable without a passphrase, which item 1 needs. That is the case for a key in the OpenSSH format (`-----BEGIN OPENSSH PRIVATE KEY-----`, encrypted or not), for an unencrypted key, and for any key with its `.pub` file beside it; a `.pub` that names another key than the file's own is refused. A public key file is accepted too (ssh then offers the agent's copy of that key). A key that cannot be used fails the command before ssh runs, with `entry "<name>": identity_file "<path>" cannot be used: <reason>`.

`--https-port` names the port **you** reach the server's TLS listener on. It overrides the HTTPS port the bootstrap bundle advertises when the `api_url` is built, which is what makes a port-mapped or externally published deployment addable; the pinned certificate fingerprint always comes from the bundle, and the verification request still has to succeed, so a wrong port fails during the add rather than on your next command. A later `shed server update <name> --refetch` keeps that port while the server answers on it.

#### When the SSH port cannot be scanned

The host-key scan dials `<host>:<ssh-port>` directly. `ssh` does not: the bootstrap runs the real ssh client, which honors `~/.ssh/config` — `HostName`, `Port`, `ProxyJump`, `ProxyCommand`, `IdentityAgent`. A scan that cannot connect therefore proves nothing, and `server add` does not stop there. It warns, pins nothing, and runs the bootstrap anyway:

- **ssh reaches the server.** Host-key verification is ssh's: `StrictHostKeyChecking=yes` against `~/.shed/known_hosts`, with the global `known_hosts` and every `ssh_config`-supplied host-key source disabled. Nothing is trusted that was not already pinned there, so an unpinned host is refused **by ssh**. If you reach a server through `~/.ssh/config`, pin its key yourself first — `ssh-keyscan -p <port> <hostname> >> ~/.shed/known_hosts` — and the add proceeds normally.
- **ssh cannot reach it either.** There is no SSH evidence at all, so the command falls back to the HTTP probe, exactly as it did before first contact moved to SSH. It refuses to write an entry if that probe reports `mtls`: that server issues its credential over SSH and nowhere else, so an entry written here could never authenticate. A mode this client does not know (an older server's token mode, or one newer than this client) is refused as a version mismatch.

**A `Host` alias is not a way to a second key.** The host you give `server add` is also the API address: the entry's `api_url` is built from it. A `Host` alias in `~/.ssh/config` whose `HostName` points elsewhere therefore enrols over SSH (ssh follows the alias) and then fails at the API, which is dialled at the alias's name. To give an entry its own key, add the server under its real name with `--identity-file` (see [One SSH key per entry](#one-ssh-key-per-entry)).

#### A failed add leaves nothing behind

A host key this command pins is un-pinned again if any later step fails, so a retry starts from the state you were in. The config entry and the credential material are written as one transaction: the credential is staged first, and whichever half fails, the other is undone — the config on disk always names credential material that exists and matches the auth mode recorded beside it.

**Example:**

```bash
shed server add localhost --name local                          # auth.mode: open on this machine, added over plain HTTP; writes auth_mode: open
shed server add vps.example.com --name vps --fingerprint SHA256:HtYK...j4Y
shed server add shed.example.com --name work                    # mtls: everything comes from the SSH bootstrap
shed server add build-box --ssh-port 12222 --name build-dev     # a server on a non-default SSH port
```

### shed server update

Rotates the pinned TLS certificate fingerprint for a server (after the server
regenerates its cert).

```bash
shed server update <name> --tls-fingerprint sha256:<new>   # pin a new value out-of-band
shed server update <name> --refetch                        # re-read the pin over SSH and re-pin
shed server update <name> --identity-file ~/.ssh/id_work   # set the SSH key the entry uses
shed server update <name> --identity-file ~/.ssh/id_work --refetch   # ...and re-enrol with it
shed server update <name> --identity-file ""               # clear it
```

`--identity-file` sets the entry's `identity_file` (see
[One SSH key per entry](#one-ssh-key-per-entry)); the value is checked as
`shed server add` checks it, and only whitespace is refused rather than read as
"clear". On its own it changes only that field, on any entry, plain HTTP
included, and the entry re-enrols with this key on its next use: a stored
certificate made for another key is never presented.
With `--refetch` the re-enrolment offers the new key, the new certificate must
have been made for it, and the key is saved together with the certificate: if
the refetch fails or is refused, nothing is saved, the key included. An entry
whose stored `identity_file` cannot be used is refused by `--refetch` until the
key is fixed (or replaced with `--identity-file`). A `--refetch` running in another `shed`
process while the key changes is refused with nothing saved
(`entry "<name>" changed while this command ran`), and so is one racing an
`--allow-user-change`.

The ssh config stanzas `shed ssh-config --install` wrote for the entry's sheds,
and the `Host` alias `shed attach` wrote, are not rewritten by
`server update`: until they are written again, a program that connects through
them (plain `ssh`, roost) offers the key they name. After the key is changed,
run `shed ssh-config --install` again, and `shed attach` rewrites its alias at
its next run. After it is cleared, both keep the old key's lines (a stanza for
an entry without an identity file is compared by name only, so neither rewrites
it): run `shed ssh-config --uninstall`, then `shed ssh-config --install`, and
`shed attach` once more for each shed you attach to.

`--refetch` follows the same SSH-first path as `shed server add`: it re-verifies
the pinned host key, re-bootstraps, and takes the new TLS pin from the bundle —
which is the only way to re-pin an `auth.mode: mtls` server, whose HTTPS
listener will not complete a handshake with an unenrolled client. It re-enrolls
the entry's certificate as a side effect, and writes `auth_mode: mtls` whatever
the entry recorded: an entry refused for its mode (no `auth_mode`, or `token`)
is repaired, and an `open` entry whose server now runs mtls moves to it. An
`auth.mode: open` server (no bundle) has its certificate read directly off
the entry's https `api_url`, and no mode is written: an entry refused for its
mode stays refused, and is removed and added again.

An entry whose `api_url` is `https` with a port (for example one added with
`--https-port`) keeps that endpoint across a `--refetch` while the server
answers there with the new pin and credential. Only when it cannot be reached
there (a refused connection, a timeout, or a TLS handshake the pin does not
pass) is the HTTPS port the server reports tried; if that one answers, the entry
moves to it and the refetch prints
`  HTTPS port changed from 18443 to 8443: … did not answer, and the server reports …`
(with `--json`, `previous_api_url` beside `api_url`). An answer from the entry's
own endpoint (a 401, a 403, a redirect, a 5xx, a body that does not decode, a TLS
refusal of the certificate) is not a moved port: the refetch fails, naming that
endpoint and what it answered, and saves nothing. If neither endpoint answers,
the refetch fails, naming both, and saves nothing.

No request the CLI makes to a server's API follows a redirect: a 3xx is reported
as an error naming the status, and nothing is sent to the URL it names.

Rotating an existing pin in a non-interactive session requires
`--trust-on-first-use`.

An mtls entry is held to the user its certificates name (`user` in
`config.yaml`). `--refetch` prints that user (`  User: pat`, or
`  User: (implicit)` from a server with no user list, as the add prints them)
and records it when the entry has none yet. When the server issues a certificate for another user
(for example because `ssh` offered a key that belongs to someone else), the
refetch fails before its network check and writes nothing; add
`--allow-user-change` to make the entry that user, which prints
`  User changed from "pat" to "admin"`. With `--json` the result carries
`user` and, after a change, `previous_user`.

After changing an entry's user, restart long-running `shed` commands and
tunnel daemons (`shed tunnels stop <shed>`, then `shed tunnels start <shed>`).
A process already running keeps the certificate it holds until its next
re-enrolment or until that certificate ends, whichever is first, so until
then it continues as the previous user for at most the certificate's life.
At its next re-enrolment it reads the entry again and stops, because the
entry now names another user. A tunnel daemon never takes up a user the
entry does not record: if the entry records none and the server issues a
named certificate, the daemon stops and asks for
`shed server update <name> --refetch` and a restart.

```bash
shed server update <name> --refetch --allow-user-change    # make the entry the user the server now issues for
```

| Flag | Description |
|------|-------------|
| `--tls-fingerprint <sha256:...>` | Pin this TLS certificate fingerprint, verified out-of-band |
| `--refetch` | Re-pin and re-enrol over the SSH-first path |
| `--trust-on-first-use` | With `--refetch`, trust the re-fetched TLS certificate without prompting |
| `--allow-user-change` | With `--refetch`, let the entry change to the user of the new certificate. Without `--refetch` it is a usage error |
| `--identity-file <path>` | Set the SSH key the entry uses (`""` clears it); with `--refetch`, the re-enrolment uses it |

`--refetch` is also the way back for an entry the CLI refuses. Every other
command refuses an entry, before it sends any request or runs `ssh`, when its
stored certificate names no user (a shed-server older than 0.10.0 issued it) or
names a user the entry does not record (an older CLI saved the entry, it was
edited by hand, or an enrolment was interrupted or overlapped another `shed`
process):

```text
entry "shed" cannot be used: its certificate names no user (issued by a shed-server older than 0.10.0); no request was sent. Enrol it again: shed server update shed --refetch
```

A command also fails, with nothing saved, when a re-enrolment is issued a
certificate for another user than the entry's, or one that names no user (the
server is older than 0.10.0: upgrade it first). `shed server remove <name>`
works on a refused entry too.

### shed server list

Lists configured servers.

```bash
shed server list
```

**Output:**

```
NAME     ENDPOINT                           SSH                        SECURITY  USER        STATUS   DEFAULT
local    http://127.0.0.1:8080              127.0.0.1:2222             open      -           online   *
work     https://shed.example.test:8443     shed.example.test:2222     secure    pat         offline
build-1  https://build-1.example.test:8443  build-1.example.test:2222  secure    (implicit)  online
```

The `ENDPOINT` is the control-plane URL the CLI actually uses (`https://…` for a pinned-TLS secure server, `http://…` otherwise). `SECURITY` is `secure` (pinned TLS), `open` (plain HTTP), or `unpinned` (an `https` endpoint with no pinned cert — misconfigured).

`USER` is who the entry is, worked out from local files with no request and writing nothing, after `STATUS` is probed (a re-enrolment during the probe can record the entry's first user, and the row is read again from `config.yaml` for it):

| `USER` | Meaning |
|---|---|
| a name (`pat`) | The user the entry records (`user` in `config.yaml`), whatever its stored certificate says: the only user the CLI acts as for it. An entry whose server cannot issue a certificate for now keeps the user it recorded, and shows it: a certificate the server issues later must name that user |
| `(implicit)` | The entry records no user, and its stored certificate is for the implicit user of a server with no user list |
| `-` | No user to show. For an `auth_mode: open` entry: it holds no credential, so it names no user. For an mtls entry: no certificate on file yet, one that cannot be read, or one the CLI refuses. Also for a `user` in `config.yaml` that is not a valid user name (a hand edit; it is never printed), and for an entry whose row could not be read again |

It never shows a name the entry does not record: an entry that records no user but holds a certificate for a named user shows `-`, with `STATUS` `refused`.

`STATUS` is `online`, `offline`, or `refused`: the CLI refuses the entry (see [`shed server update`](#shed-server-update)), either for its stored certificate, which is known without sending a request, or because the server rejected its certificate and the re-enrolment was issued another user's. The refusal's message is printed once to stderr.

Add `--json` for the full record, including `https_port`, `tls_pinned`, the pinned fingerprint, `identity_file` (the entry's key, as `server add` and `server update` report it; omitted when it has none), and who the entry is as two members: `user`, the user name the entry records (omitted when it records none, or none that is a valid user name), and `user_implicit`, `true` when the entry's stored certificate is the implicit user's (it can be `true` beside a `user`: a named entry whose server dropped its user list). The JSON never carries the text's `(implicit)` or `-`.

### shed server remove

Removes a server from configuration.

```bash
shed server remove <name>
```

### shed server set-default

Sets the default server.

```bash
shed server set-default <name>
```

## Shed Lifecycle

### shed create

Creates a new shed.

```bash
shed create <name> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--repo` | `-r` | None | Repository to clone into `~/<reponame>` (`owner/repo` shorthand or full URL). The shorthand expands to `git@github.com:owner/repo.git` (SSH), and on a `gated` shed to `https://github.com/owner/repo.git`; a full URL is used as given. The login lands in the cloned repo directory. Mutually exclusive with `--local-dir`/`--add-dir`. |
| `--server` | `-s` | Default server | Target server |
| `--image` | `-i` | Server default | Image [variant name](images.md) to use. On a server with users, a user who is not an admin may use only the server default or an `image_aliases` name. |
| `--backend` | | Server default | Backend to use: `firecracker`, `vz` or `remote`. Must match the server's backend. |
| `--cpus` | | Server default | Number of vCPUs. On a [remote](remote-backend.md) server, the smallest configured size with at least this many. |
| `--memory` | | Server default | Memory in MB. On a remote server, the smallest configured size with at least this much. |
| `--upper-size` | | Server default (`5G`) | Logical size of the per-shed writable overlay upper layer (e.g. `1G`, `5G`, `10G`, `100G`). Validated range: 1–100 GiB. The overlay grows copy-on-write, so this is the maximum, not the on-disk physical bytes. |
| `--local-dir` | | None | Mount a local host directory into the guest at `~/<basename>`. The login lands there. Mutually exclusive with `--repo`. Admin only on a server with users. |
| `--add-dir` | | None | Mount an additional local host directory at `~/<basename>` as a reference sibling. Repeatable. Requires `--local-dir`. Admin only on a server with users. |
| `--mounts` | | `all` | Which server mounts (the server config's `mounts:`) the shed gets: `all`, `none`, or a comma-separated list of mount names (`claude,gh`). Stored with the shed and applied on every start. `none` and a list need a server that advertises `mount_selection`; the CLI refuses them before creating anything otherwise. On a server with users, server mounts are for admins: for a user who is not an admin `all` gives none, and a named mount is refused. A `gated` shed gets no server mounts unless they are named: `all` (or the flag omitted) means none for an admin, also when the server's default mode is gated and `--network` is not given, and `--network gated --mounts all` is refused (name the mounts). |
| `--network` | | Server default (`open`) | [Network mode](network.md): `open` (no restrictions), `isolated` (the internet only: no host, LAN, tailnet or other sheds), `gated` (only the hosts in its rule sets; Firecracker and VZ on Apple Silicon) or `none` (no network at all; Firecracker and VZ on Apple Silicon). Fixed for the shed's life. `isolated` needs a server that advertises `network_profiles` (Firecracker, VZ on Apple Silicon, or a [remote](remote-backend.md) server) and `gated` and `none` one that advertises `network_modes`; the CLI refuses them before creating anything otherwise. A backend that does not enforce the mode answers `422 NETWORK_PROFILE_UNSUPPORTED`. See [Network](network.md). |
| `--rules` | | Server's `network.default_rules` (a person on a server with [published rules](network.md#rules-published-by-the-account-service): the organization's `default_rule_sets`; when it gives none and `published_rule_sets_only` is false, the server's `network.default_rules` apply, and with `published_rule_sets_only` true, none) | Rule sets a `gated` shed gets, comma-separated (`github,packages`); see `shed network rules` for the names. Goes only with `--network gated` (or a server whose default mode is `gated`), and needs a server that advertises `network_rules`; the CLI refuses it before creating anything otherwise. With no `--rules` and no server default, a gated create is refused (`NETWORK_RULES_REQUIRED`). Fixed for the shed's life |
| `--no-provision` | | `false` | Skip the install hook (recorded as skipped, so `shed provision` does not run it later). [Credential delivery](delivery.md) still runs. |
| `--sync-profile` | | `default` | Profile to sync after creation |
| `--no-sync` | | `false` | Skip syncing default profile |
| `--timeout` | | `10m` | Timeout for create operation (e.g., `30s`, `5m`, `2h`) |

**Examples:**

```bash
shed create scratch
shed create codelens --repo charliek/codelens
shed create stbot --repo charliek/stbot --server cloud-vps
shed create myproj --sync-profile full
shed create myproj --no-sync
shed create bigproj --repo org/large-repo --timeout 30m

# Mount a local directory; the login lands in ~/myproj inside the shed
shed create myproj --local-dir ~/projects/myproj

# Mount additional reference directories alongside the primary one
shed create myproj --local-dir ~/projects/myproj --add-dir ~/projects/shared-lib

# A hardened shed: no server mounts, internet only (Firecracker)
shed create untrusted --repo https://github.com/someone/tool.git --mounts none --network isolated

# Only the Claude Code and GitHub CLI mounts
shed create agent --mounts claude,gh

# Reaches only the hosts in two rule sets (Firecracker); the clone is over HTTPS
shed create bot --repo owner/repo --network gated --rules github,packages
```

!!! note "Local directory mounts"
    When using `--local-dir`, the specified host directory is mounted into the guest at `~/<basename>` (i.e. `/home/shed/<basename>`), and an interactive login lands there. No volume is created and `--repo` cannot be used. VZ uses VirtioFS; Firecracker uses 9P over TCP.

    `--add-dir` mounts each additional host directory at `~/<basename>` as a reference sibling. It is repeatable and valid only together with `--local-dir`. No two mounted directories may share a basename, and dotfile-style basenames (leading `.`) are rejected.

    Host-mounted directories live outside the writable upper layer, so their contents are **not** captured by `shed snapshot create`. The cloned repo from `--repo` lives in the upper layer and **is** captured.

On a server with [users](configuration.md#users) the shed belongs to the user
your key belongs to. Shed names are unique across users: a name someone else
holds answers `409 SHED_ALREADY_EXISTS`, and the name `git` is reserved. A user
who is not an admin is refused `--local-dir`, `--add-dir`, named `--mounts` and
an `--image` other than the default or an alias (`403 FORBIDDEN`, `admin only:
<field>`). See [Security › Ownership](security.md#ownership).

### shed list

Lists sheds.

```bash
shed list [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--server` | `-s` | Default | List from specific server |
| `--all` | `-a` | false | List from all servers |

The list holds the sheds you may see: on a server with users, your own, or
every shed for an admin.

**Output (default):**

```text
NAME          BACKEND    STATUS     SSH                              CREATED
codelens      vz         running    codelens@mini-desktop:2222       2026-01-20 10:30
mcp-test      vz         stopped    -                                2026-01-17 14:00
```

A `DELIVERY` column (before `CREATED`) appears only when some listed shed has a [credential delivery](delivery.md) to report: its state (`delivered`, `partial`, `not_delivered`, `not_applicable`), or `-` for a shed with none. A person who never bound a source, and every shed from before delivery, sees the listing as it was. `shed list -vv` adds a `Delivery:` line, with the owed steps and expired items.

A `USER` column (before `CREATED`) appears only when the listed sheds belong to
more than one user, which on a server with users means an admin's list.

Two columns (before `CREATED`) appear only when a listed shed is a [cloud
shed](remote-backend.md), and are `-` for any other shed in the same list:

| Column | Values |
|--------|--------|
| `SIZE` | The name of the machine's size in the account service's catalog (`standard`). |
| `LEASE` | The time left before the account service deletes the machine, running or stopped: `5h 10m`, `1d 2h`, `20m`. A lease with less than its warning time left is marked `!` (`1h 20m !`); `0m !` means it has ended. `-` when the lease is not known yet (a create the service has not answered). |

```text
NAME      BACKEND  STATUS   SSH                   SIZE      LEASE      CREATED
ada-dev   remote   running  ada-dev@my-server:..  standard  5h 10m     2026-11-26 09:00
ada-old   remote   stopped  -                     standard  1h 20m !   2026-11-25 16:00
```

The warning time is the account service's (`warn_s`; 2 hours when it names
none, never when it is 0). `shed extend` moves the lease.

After the table, `shed list` prints one line for each server in the listing
that lists a cloud shed, with the machines you hold against the account
service's limits and the organization's:

```text
Cloud: 3 of 4 machines (2 running, 1 stopped) · organization 7 of 10
```

With `--all` the line names its server (`Cloud (my-server): ...`). A caller
who is not a person of the account service (a local admin) gets the
organization's part alone (`Cloud: organization 7 of 10`). A server whose
usage cannot be read (an older server, the account service down) prints no
line, and the listing is not an error. `--json` prints no footer: read
[`GET /api/cloud/usage`](api.md#get-apicloudusage).

**Output with `-v` (expanded):**

```text
NAME          BACKEND      STATUS   SSH                             IP          RESOURCES  SOURCE             OWNER    MOUNTS  NETWORK   UPTIME
codelens      firecracker  running  codelens@mini-desktop:2222      172.30.0.2  2c/4096MB  charliek/codelens  -        all     open      2h30m
nocturn-3f2a  firecracker  running  nocturn-3f2a@mini-desktop:2222  172.30.0.3  4c/8192MB  -                  nocturn  none    isolated  12m
mcp-test      firecracker  stopped  -                               -           -          -                  -        claude  open      -
```

| Column | Values |
|--------|--------|
| `OWNER` | The service client that created the shed, or `-` for a person's shed |
| `USER` | The user the shed belongs to (`-` for none). Shown, after `OWNER`, only when a listed shed has a user. |
| `MOUNTS` | The shed's server-mount selection: `all`, `none`, or the selected names (`claude,gh`); `-` when the server does not report one (an older server) |
| `NETWORK` | `open`, `isolated`, `gated` or `none`; `-` when the server does not report one |
| `STATUS` | `running`, `stopped`, `starting`, `stopping` or `error`, followed by the reason in brackets when the server gives one (`stopped (external)`). See [Remote backend › Statuses](remote-backend.md#statuses). |
| `ID` | The shed's permanent ID. Shown only when a listed shed has one (remote sheds do). |
| `IMAGE` | Cloud sheds only, after `LEASE`: the image the machine was made from. |
| `UPTIME` | For a running cloud shed, the time since its machine's last start, as the account service reports it. |

With `-vv`, each shed is displayed as a grouped key-value detail view with network, resources, and runtime sections, plus `Owner:`, `User:` (when it has one), `Server Mounts:` and `Network:` lines. A gated shed also gets a `Rule Sets:` line (its sets; on a server linked to an account service the names it published are marked `(organization)`: `github, acme (organization)`), and a `Warning:` line when the server no longer has one of them (those names give the shed nothing; see [Network](network.md#a-rule-set-the-server-no-longer-has)). A shed outside the organization's settings for people (any mode) gets `Warning:        outside the organization's settings for people: recreate it` ([Network](network.md#what-a-person-is-held-to)). A cloud shed also gets a `Cloud:` block:

```text
Cloud:
  Provider:     cloud-a
  Size:         standard (2 vCPU, 8192 MB)
  Disk:         50 GB
  Image:        shed-full-v1-0-0-20261120-120000
  Created:      2026-11-26 09:00 UTC
  Running for:  3h 5m
  Deleted at:   2026-11-26 21:00 UTC (in 8h 55m)
  Cap:          2026-11-29 09:00 UTC
  Extendable:   yes (+6h, +12h, +24h)
```

A line is left out when its value is not known; `Lease: not known yet` replaces the lease lines before the account service has answered for the machine. `--json list` carries the same data as `owner`, `user`, `mounts` and `network_profile` (see [API › GET /api/sheds](api.md#get-apisheds)), and, as `--json create` does, the record's `isolation` and `arch` when the server sends them (each omitted otherwise). On a server whose backend stores them (the [remote backend](remote-backend.md)), it also carries the shed's `id` and, when the status has one, `status_reason`. A cloud shed's `cloud` object is passed through as the server sent it (see [API › The `cloud` object](api.md#the-cloud-object)); it has the same members as the `Cloud:` block, plus the lease's `presets_h` and `warn_s`.

### shed start

Starts a stopped shed.

```bash
shed start <name> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--timeout` | | `10m` | Timeout for start operation (e.g., `30s`, `5m`, `2h`) |

A start contacts no credential source. If a delivered item has expired, `shed start` prints one warning per item on stderr: `Warning: delivered item <name> has expired. Run: shed provision <name>`.

On a [remote](remote-backend.md) server the start answers at once with status `starting`. The CLI then polls the shed every 2 s for up to 180 s, printing progress on stderr, and prints "Started" only once the shed is running. If the start is refused (for example `stopped (capacity)`), the command fails and names the reason. CLIs released before this change print "Started" as soon as the server answers.

### shed provision

Delivers a shed's credentials again and finishes the steps its create left owed.

```bash
shed provision <name> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--status` | | `false` | Print the shed's delivery record instead of provisioning: its state, each step, the last delivery and the delivered items (names, targets and fingerprints, never values). With `--json`, the record. |
| `--timeout` | | `10m` | Timeout for the provision |

The shed must be running, and only its own user may provision it (an admin may not provision another user's shed; script keys and service clients are refused). It asks your credential source for a bundle: on a server with an account service, for a user who is not a local admin, the account service, unless that person has bound a machine of theirs with [`shed source use`](#shed-source); otherwise the machine bound with [`shed source use`](#shed-source). Then it runs stage 1, the clone, stage 2 and the install hook in that order, each only if it is owed or failed; the delivered files are written again whenever your source answers. On a shed whose create finished, this is a re-delivery and nothing else. An existing project directory is never removed. A failure prints `Credentials were not delivered (<reason>). Run: shed provision <name>`. Nothing is written when no answer is accepted (the source was offline or timed out, or the answer was refused), but a write failure can leave the items before the failed one written. A shed whose image is too old to take a delivery prints `Credentials were not delivered (image_too_old). Recreate the shed from a current image.` instead: its stages are skipped, so its clone and install hook still run. Run `shed provision <name> --status` to see what the shed holds and what is owed; its `Last:` line says who answered, `from <machine>` or `from the account service`. A delivery to a shed whose user's name has moved between the local admins and the account service since the shed was made is refused with `SHED_ORIGIN_CHANGED` (and a shed with no recorded origin with `SHED_ORIGIN_UNKNOWN`); create a new shed. See [Credential delivery](delivery.md#where-a-sheds-user-came-from). See [Credential delivery](delivery.md).

On a Firecracker or VZ shed created before delivery existed with `--no-provision`, `shed provision` runs the install hook: the server kept no record of that flag for such a shed (the remote backend did). See [Sheds created before delivery](delivery.md#sheds-created-before-delivery).

After a delivery that was accepted (delivered, or partial), and after `shed create`, a shed that is not `gated` gets one line per [gate credential](../guides/credentials-at-the-gate.md#a-shed-that-is-not-gated) it holds only as a placeholder:

```text
Credential github is a placeholder only in this open shed: its value is held only by a gated shed.
```

The line names the credential and the shed's mode. Nothing prints for a gated shed, or when the server's network route cannot be read.

```bash
shed provision codelens
shed provision codelens --status
```

### shed stop

Stops a running shed.

```bash
shed stop <name>
```

On a remote server the stop answers with status `stopping`, and the CLI waits until the shed is `stopped` in the same way. `shed attach`, `shed console`, `shed sync` and `shed tunnels` wait for a starting or stopping shed before they start it.

### shed delete

Deletes a shed. This is a **destroy** operation (like `docker rm -f`): a running
shed is terminated immediately (SIGKILL — the guest `hooks.shutdown` is **not**
run) and its writable volume is always discarded. Use [`shed stop`](#shed-stop)
for a graceful shutdown that keeps the shed restartable. Directories mounted with
`--local-dir`/`--add-dir` are host data and are preserved (their unsynced guest
writes are flushed before the shed is killed).

```bash
shed delete <name> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--force` | `-f` | `false` | Skip confirmation. Without a terminal, a prompt that gets no answer fails with exit 1; pass `--force`. |

**Note:** When using `--json`, the `--force` flag is required (interactive confirmation is not supported in JSON mode).

On a server with users, an admin may stop and delete any shed, but may not
start, enter or snapshot another user's.

On a [cloud shed](remote-backend.md) the confirmation reads `This deletes the machine and its disk.` instead of the data-volume wording: the account service deletes the machine and its boot disk, and nothing is kept. The delete is final, and the same one the lease's end performs.

### shed extend

Moves a cloud shed's lease later, so its machine is deleted later.

```bash
shed extend <name> (--hours N | --by DURATION)
```

| Flag | Default | Description |
|------|---------|-------------|
| `--hours` | | Hours to move the lease's end by, 1 to 720 |
| `--by` | | The same as a duration of whole hours (`6h`, `48h`); `--hours` and `--by` are exclusive, and one is required |

A cloud shed's machine is deleted, running or stopped, at its lease's end;
nothing else deletes it. An extend adds the hours to the lease's current end
and is refused past the lease's cap (the longest the account service lets a
machine live). The shed's own user or an admin (a local admin included) may
extend; a service client's shed has a fixed lease and cannot be extended, and
a script key is refused.

The CLI makes one request id per invocation and sends the request again (up to
three sends, 2 s apart) when no answer came or the server could not decide, so
a lost reply moves the lease once, not twice. On success it prints the new
end and the cap:

```text
$ shed extend ada-dev --hours 6
✓ Extended shed ada-dev: it is deleted at 2026-11-27 03:00 UTC (in 14h 5m); the cap is 2026-11-29 09:00 UTC
```

With `--json` the output is `{"status":"ok","action":"extended","name":...,"details":<the shed>}`. The refusals are the account service's, in fixed words:

| Code | Meaning |
|------|---------|
| `EXTEND_NOT_ALLOWED` | The lease cannot be extended (a service client's shed, or the account service's policy). |
| `LEASE_AT_CAP` | The extend would take the lease past its cap, and nothing changed. Extend by fewer hours. |
| `LEASE_ENDED` | The lease has ended; the machine is being deleted. |
| `PERSON_INACTIVE` | The shed's person is no longer active at the account service. |
| `COMPUTE_DELETING` | The account service is deleting the machine. |
| `COMPUTE_UNAVAILABLE` | The account service could not be reached; try again. |

A shed on a server whose sheds have no lease answers `shed <name> on <server> has no lease to extend`. See [API › POST /api/sheds/{name}/extend](api.md#post-apishedsnameextend).

### shed assign

Gives a shed that has no user to one of the server's users (`auth.users`).
Admin only.

```bash
shed assign <shed> <user>
```

Sheds made before a server had a user list have no user. On a server with
exactly one user they become that user's at its first start with the list; on
a server with several, only an admin sees, stops and deletes them, and nobody
enters them, until an admin assigns each one. Only a shed with no user and no
service client can be assigned: a shed is never moved between users. A shed
that mounts host directories (`--local-dir`, `--add-dir`) or server mounts is
refused (`409 SHED_HOST_RESOURCES`), because the user would get those too;
recreate it with `--mounts none` and no host directories instead. A shed that
already has a user or a client answers `409 SHED_ALREADY_ASSIGNED`. A [cloud shed](remote-backend.md) cannot be assigned (`501 FEATURE_UNSUPPORTED`): its user is its machine's, fixed by the account service at create.

Without `-s/--server` the command looks for the shed on your servers and sends
the assignment only to a server that shows it; with `-s` it asks that server
directly and prints its answer. See the [Multi-user server
guide](../guides/multi-user-server.md#sheds-with-no-user).

```bash
shed assign old-box alice
# Shed old-box on my-server now belongs to user alice.
```

## Users

### shed users refresh

Makes the server fetch the SSH keys of every GitHub login it follows now,
instead of at its next scheduled refresh, and prints what changed. Admin only.

```bash
shed users refresh [-s <server>] [--json]
```

```text
USER   GITHUB    ACCOUNT ID  STATUS     KEYS  ADDED  REMOVED
alice  alice-gh  1234567     ok         2     1      0
bob    bob-gh    7654321     mismatch   0     0      1

alice-gh: added SHA256:...
bob-gh: removed SHA256:...
bob-gh: pinned to account 7654321 but now names account 1111111; its keys are dropped
```

Each login is checked against the GitHub account id the server pinned it to:
a login that now names another account, or none, has its keys dropped
(`mismatch`). When GitHub cannot be reached the last known keys stay and no new
key is accepted (`unreachable`). `USER` is `-` on a server with no user list.
The statuses are listed under [API › POST
/api/users/refresh](api.md#post-apiusersrefresh).

On a server whose users come from an account service
([`auth.directory`](configuration.md#users-from-an-account-service)), it pulls
the service's list now, even while the service's `Retry-After` is pending, and
prints the pull's row first:

```text
Directory pull: good: version 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0, 3 users (1 skipped)
```

A failed pull prints why, then the list in force after it, and **the command
exits 1**:

```text
Directory pull: failed: directory: unavailable (HTTP 503) "UNAVAILABLE": "try later"
The list held stays: version 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0, 1 user (0 skipped)
Error: refresh users on work: the directory pull failed; the list in force is unchanged
```

When no list is in force after the pull, the second line is `No list held:
only the local admins can log in.`, `The list held is past its trust time:
only the local admins can log in.` or `The list held is withdrawn: only the
local admins can log in.`, and the error ends `the directory pull failed; only
the local admins are admitted`. The counts are the list's users the server
admits and the entries it skips; local admins are not counted.

### shed users status

Shows where the server's users come from and who they are (name, admin flag
and source; never a key), and on a directory server the state of its list.
Admin only; refused to a [script key](security.md#expired-keys-and-script-keys).

```bash
shed users status [-s <server>] [--json]
```

```text
Source: directory (an account service's list, beside the local admins)
Account service:  https://accounts.example.test
Organization:     example
Client id:        srv_0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a
State:            trusted
Last good pull:   2026-11-17T09:00:00Z
Version:          0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0
Trusted until:    2026-11-20T09:00:00Z (about 2d 22h 30m left, by this machine's clock)
Last attempt:     2026-11-17T10:00:00Z, failed
Last error:       directory: unavailable (HTTP 503) "UNAVAILABLE": "try later"
Next attempt:     2026-11-17T10:15:00Z
Kept copy:        kept
Rules:            revision 7 in force (accepted 7), 3 sets; this server states version 1

Users:
  USER   ADMIN  SOURCE
  "ada"  yes    directory
  "bob"  no     directory
  ops    yes    local

Skipped entries (1):
  "ops": its name is a local admin's (the local admin is a separate, local-only identity)
```

| Line | Meaning |
|------|---------|
| `Source` | `directory`, `config (auth.users)`, or `none` (no user list: every accepted key is the implicit user, an admin; nothing else is printed) |
| `State` | `trusted`, `expired` (the list's trust time ended), `no-copy` (enrolled, no list yet), `not-enrolled` or `enrolment-unusable`, with the reason in brackets |
| `Trusted until` | The end of the list's trust time; while it is trusted, about how long is left by this machine's clock (the server's state is what counts) |
| `Last attempt`, `Last error`, `Next attempt` | The last pull, why it failed, and when the next is due (`due now` when none is scheduled) |
| `Kept copy` | `kept`, `none`, `unused` (the copy found at start failed a check), `not-written` (the last good pull's copy could not be written; the old one was removed) or `stale-on-disk` (a copy that must not be used could not be removed, or an old copy kept as the only record of the published rules accepted), with why in brackets |
| `Rules` | The [published rules](network.md#rules-published-by-the-account-service) this server holds, in one of the forms below |
| `Users` | `SOURCE` is `local` for a local admin, `directory` for a list user, `config` on a server with `auth.users`. A name from the service is quoted |
| `Skipped entries` | The list's entries the server does not answer for, each quoted with its reason |

`Rules` is one of:

| Line | Meaning |
|------|---------|
| `none published` | No rules are held, and the server has received none |
| `revision 7 in force (accepted 7), 3 sets; this server states version 1` | The trusted list holds revision 7, and every backend has applied it. Before that, `revision 7 accepted, not yet in force` |
| `not trusted: people's sheds do not launch` | Rules were received and the list is no longer trusted |
| `refused (rules_refused:entry); revision 7 kept and enforced` | The last pull's `rules` was refused (the code after the colon is the contract's: `json`, `member`, `version`, `revision`, `set_name`, `set_count`, `entry_count`, `entry`, `mode`, `default_mode`, `default_rule_sets`) and the kept rules go on being enforced |
| `refused (rules_refused:entry), no rules kept: people's sheds do not launch (rules-refused.json)` | A first document was refused: people's creates, starts and assigns are `503` until a good pull |
| `trust ended at revision 7: people's sheds do not launch until a good pull` | The list's trust time ended while rules were held |
| `revision 7 accepted but its kept copy was not written: people's sheds do not launch until a good pull` | The copy could not be written; a restart forgets the revision |
| `its refusal marker (rules-refused.json) cannot be read: people's sheds do not launch` | The marker exists but cannot be read, so the server behaves as if it records a refusal |

A warning line follows the table when every key of every local admin has
expired. Text that came from the account service is quoted, and control
characters the server sends are shown escaped, in `--json` too. A server older
than this command answers `<server>: this server has no status route (it is
older than 'shed users status')`.

## Credential Sources

### shed source

A server sends your sheds' credential requests to one of your machines only:
your **credential source** on that server (on a server that takes its users from an account
service, the exception is below). For a local user the first of your machines to connect becomes it; the others are
refused, keep retrying and name the source. See [Security › One machine
answers for each user](security.md#one-machine-answers-for-each-user).

```bash
shed source status           # which machine is the source, and is it connected
shed source ls               # every machine that has presented itself for you
shed source use <machine>    # make another of your machines the source
shed source unbind           # clear the source (a local user: the next machine to connect becomes it)
```

| Flag | Description |
|------|-------------|
| `--user <name>` | Another user's credential source (admin) |
| `--json` | Structured output |
| `-s`, `--server` | The server (default: the default server) |

`shed source use` takes a machine's full id, a prefix of its id of at least 8
hex digits, or its exact name, as `shed source ls` shows them. An argument
that matches more than one machine in any of those ways changes nothing and
lists them. Put `--` before a name that begins with `-`. The old machine stops
answering at once; the new one starts when its desktop app
next connects, within about 30 s (at once from the desktop app's "Answer from here"). Nothing fails over on its own.

`shed source unbind` clears your source on the server. For a local user
(for a user of the account service, see below) the server forgets the
source and every machine it remembers for you, and closes your machines'
streams. Until a machine is the source again, a create asks no machine and
runs its install hook as with no delivery. The first of your machines to
connect next becomes the source: a desktop app that is still running
reconnects within about 30 s, and its machine is bound again, so quit the app
on every machine of yours first to leave none, or use `shed source use` to pick another. With `--user`, an admin
clears another user's source; that user's running apps take it back the same
way unless they quit them. With no source
it changes nothing and says so. It needs shed-server v0.11.0 or newer.

```text
$ shed source ls
MACHINE  ID        KEY         BOUND  CONNECTED  FIRST SEEN
laptop   01234567  SHA256:...  yes    yes        2 days ago
desktop  fedcba98  SHA256:...  no     no         1 hour ago

$ shed source use desktop
Machine "desktop" (fedcba98) is now the credential source for you on my-server.
Machine "laptop" (01234567) no longer answers. The new source answers once its desktop app next connects, within about 30 s.

$ shed source status
Credential source for you on my-server: "desktop" (fedcba98), connected.
Bound 1 min ago by user alice with key "laptop" (SHA256:...).

$ shed source unbind
Cleared the credential source for you on my-server (it was machine "desktop" (fedcba98)).
Forgot 2 machines; each is listed again when it next connects.
The first of your machines to connect next becomes the source: a desktop app that is still running reconnects within about 30 s, and its machine becomes the source again.
```

For a user of the account service (a directory user on a server with `auth.directory`), what the commands do depends on the server's backend.

**On a Firecracker or VZ server** the account service answers until you bind a machine of yours, and connecting never binds one. `shed source status` and `ls` say so and how to choose a machine, then list the machines the server remembers for you (a machine is listed once its desktop app has connected to that server):

```text
$ shed source status
Credential source for you on my-server: the account service (https://accounts.example.test). A machine of yours can answer here instead: shed source use <machine>.

MACHINE  ID        KEY         BOUND  CONNECTED  FIRST SEEN
laptop   01234567  SHA256:...  no     no         1 hour ago
```

With no machine listed the second part reads `No machine of yours has connected to this server yet: open the desktop app signed in to it.` An admin's `--user` names the person in place of "you". `shed source use <machine>` binds the machine, which answers in place of the service. Status then shows the machine and how to go back:

```text
$ shed source status
Credential source for you on my-server: "laptop" (01234567), connected.
Bound 1 min ago by user ada with key "laptop" (SHA256:...).
Unbind it and the account service (https://accounts.example.test) answers again.
```

When the service is not delivering to this server, that line adds ` It is not delivering to this server now.` `shed source unbind` clears the binding and keeps your machines listed, and ends `Machine "laptop" (01234567) no longer answers: the account service answers for you on my-server again.` With no machine bound it prints `No machine answers for you on my-server: the account service does; nothing changed.` While a machine is bound, the account service is not asked, even if the machine is offline.

**On a remote-backend server** only the account service answers for a person (a local user or local admin there keeps their machine source). `shed source status` says `the account service (<url>); no machine answers here.`, `shed source ls` lists no machines, and `shed source use` and `unbind` exit non-zero, print the server's fixed message (`the account service is this user's credential source on this server: no machine answers here`) with the service's URL, and change nothing. The API answers `POST /api/sources/use` and `POST /api/sources/unbind` with `409 SOURCE_IS_SERVICE`.

In both cases, while the account service answers, `status` and `ls` add a line only while the server remembers that the service does not deliver to it: `The account service is not delivering credentials to this server: deliveries are not applicable (asked again after five minutes, or after 'shed users refresh').` With a machine bound in its place, the shorter ` It is not delivering to this server now.` suffix above is all that is shown.

`--json` for `status` adds `machine_source` (`allowed` or `refused`, for a user of the account service) and, when a machine answers in the service's place, `fallback` (`{"url": ..., "delivering": ...}`); its `service` member keeps meaning "the service answers now", and `source` is `null` while it does. `ls --json` and `use --json` print the sources document, which carries `machine_source` and `fallback` as in [the API](api.md#get-apisources). An older server sends neither member, which the CLI reads as refused. See [Credentials from the account service](../guides/credentials-from-the-account-service.md).

`shed source status` lists in parentheses the bus namespaces the source holds,
when it holds any (`connected (ssh-agent)`); a source connected by its
delivery stream only prints `connected.`.

A script key cannot use these commands. Machine names come from the machines,
so every output is escaped for the terminal. Against a server older than
v0.10.0 the commands say the server does not support credential sources.
`shed source status` reads the server; it does not say whether the machine you
run it on is the source (the desktop app's Credentials view does; the `source.status` IPC op remains for the test harness).

## Snapshots

A snapshot captures a stopped shed's rootfs as a named, immutable artifact.
New sheds spawned from a snapshot get a fresh identity (machine-id, SSH host
keys, hostname) and their own runtime mounts. See [Snapshots](snapshots.md)
for the full overview.

### shed snapshot create

```bash
shed snapshot create <shed-name> <snapshot-name> [--comment "..."]
```

Captures the source shed's rootfs into a new immutable snapshot. The source
shed must be stopped.

### shed snapshot list

```bash
shed snapshot list
```

Lists snapshots on the current server.

### shed snapshot info

```bash
shed snapshot info <snapshot-name>
```

Shows snapshot metadata, including provenance and size. The output includes a
`Lower digest: sha256:... (cached)` line — the digest of the lower image the
snapshot was captured against. If that blob is no longer in the local image
store, the status reads `(MISSING — pull or rebuild the image before
spawning)` and a warning block points at the original image tag. See
[Snapshots → Missing lower digest](snapshots.md#missing-lower-digest).

### shed snapshot delete

```bash
shed snapshot delete <snapshot-name> [-f]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--force` | `-f` | `false` | Skip confirmation prompt. Without a terminal, a prompt that gets no answer fails with exit 1; pass `--force`. Required with `--json`. |

Removes a snapshot. Spawned sheds remain independent (each has its own
rootfs copy).

### shed create --from-snapshot

```bash
shed create <new-name> --from-snapshot <snapshot-name> [--local-dir ...]
```

Spawns a new shed from a snapshot. `--from-snapshot` is mutually exclusive
with `--image` and `--repo` (the snapshot rootfs is the source of truth).
`--local-dir`, `--cpus`, and `--memory` remain valid since they describe
runtime configuration, not rootfs source.

If the snapshot's pinned `lower_digest` is no longer cached, the command
fails fast with `BACKEND_ERROR: snapshot ... references lower digest
sha256:... which is no longer cached; pull the original image (<tag>)
first`. See [Snapshots → Missing lower digest](snapshots.md#missing-lower-digest).

## Reset

### shed reset

Wipes and recreates a stopped shed's per-shed writable upper layer.

```bash
shed reset <name> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--force` | `-f` | `false` | Skip confirmation prompt. Without a terminal, a prompt that gets no answer fails with exit 1; pass `--force`. |

The writable upper holds the shed user's home directory (`/home/shed`),
including any repo cloned via `--repo` — `shed reset` deletes it and re-creates
it empty. The shared, read-only lower image is untouched, and host-mounted
directories from `--local-dir`/`--add-dir` survive (they live outside the
overlay). This is the equivalent of "throw away anything I wrote inside the VM
and start fresh from the same image." Delivered credentials go with it: reset clears the delivered items, marks the clone, the install hook and both delivery stages owed, asks no source, and prints `After starting the shed, run: shed provision <name>`.

The shed must be stopped. Otherwise the API returns `SHED_NOT_STOPPED` (HTTP
409). When using `--json`, `--force` is required.

Common uses:

- Recovering from the upper-corruption panic (`shed-initramfs PANIC: ... no
  ext4 magic at offset 1080 ...`) emitted by the in-guest initramfs.
- Throwing away accumulated experiment state without losing host-mounted `--local-dir`/`--add-dir` contents.

**Example:**

```bash
shed reset my-broken-shed --force
```

## Network

These commands read what a server offers and what a shed's network is doing. None of them changes a shed's network: the mode and the rule-set names are fixed when the shed is created. They need a server that advertises the `network_rules` [feature](api.md#get-apiinfo); against an older one they refuse before sending anything. See [Network](network.md).

### shed network rules

Lists the rule sets the server offers, the sets a gated create gets by default, and whether audit is on.

```bash
shed network rules [--json]
```

```text
Default rule sets: github, packages

SET       SOURCE                                    HOST                       PORTS
github    built in                                  github.com                 80, 443
                                                    github.com                 22
packages  built in                                  registry.npmjs.org         80, 443
staging   this server                               api.staging.example.test   80, 443
                                                    db.staging.example.test    5432
```

An entry with `paths` or `methods` shows them in the `PORTS` column after `443`:

```text
SET      SOURCE       HOST             PORTS
widgets  this server  api.example.test  443; paths /v1/widgets/*, /v1/status; methods GET, POST
```

`SOURCE` is `built in`, `this server`, or `this server (replaces the built-in set)`. With audit on, an `Audit:` line says so.

On a server linked to an account service, `SOURCE` also has `published by the account service`, an `ORIGIN` column follows it (`organization`, `operator` or `built_in`), and when rules are published a `People` block precedes the table:

```text
Default rule sets: ops
People (published rules, revision 4):
  Modes:               gated, isolated
  Default mode:        gated
  Default rule sets:   acme
  Rule sets:           published ones only

SET     SOURCE                            ORIGIN        HOST               PORTS
acme    published by the account service  organization  acme.example.test  80, 443
github  built in                          built_in      github.com         80, 443
ops     this server                       operator      ops.example.test   8443
```

`Modes` says `any the server enforces` when the organization named none, and a line is left out when its setting is absent. Any other server prints none of this: the output is as above. `--json` prints the [`GET /api/network/rules`](api.md#get-apinetworkrules) document.

### shed network show

Prints a shed's network mode, the fence's state for a running shed that is not open, and for a gated shed its rule sets, any missing ones, what it can reach, the gate's state for it and its [gate credentials](../guides/credentials-at-the-gate.md#shed-network-show).

```bash
shed network show <shed> [--json]
```

```text
Shed:       bot (created 2026-12-03 10:15:02)
Mode:       gated: only the hosts in its rule sets
Fence:      open
Rule sets:  github (built in), staging (this server)
Reaches:    only the hosts in its rule sets
Gate:       loaded
Credential: github (github.com, api.github.com): held
            deploy-token (git.example.test, api.example.test): held; host not allowed: api.example.test
            anthropic-api-key (api.anthropic.com): missing (source offline)

SET      HOST                       PORTS
github   github.com                 80, 443
...
```

A gate credential's `Credential:` line can also say why its value is missing. Two of the reasons come from the source's answer at a start or a refresh, and the words are exactly:

```text
missing (not in the source's last answer, or the answer said nothing for this person; restore it there, then shed provision)
missing (the source binds it to other hosts or headers than the shed has; shed provision takes the new binding)
```

The first is the reason `not_in_answer`, the second `binding_changed` (in `--json`, the credential's `reason`). All the states are in [Credentials at the gate](../guides/credentials-at-the-gate.md#shed-network-show).

`Fence:` (a running shed that is not open) is `open`, or `closed` with its reason in words (the server sends a code: `rules_held`, `tap_down`, `tables_claimed`, `fence_unverified`, `rules_not_applied`): the host's rules keep the shed with no network for now, whatever the gate holds. `Gate:` is `loaded`, `refused` or `down`; for the last two the shed is closed and a reason follows. `Reaches:` says `nothing for now` when the fence has closed the shed, `nothing` when the gate has closed it, when its rule sets cannot be used, or when none resolves, and `every public host` under audit. `Credential:` has one line per gate credential: its name, its hosts and its state, never a value. The states are `held`, `missing` with a reason in parentheses (`source offline`, `the source answered, but the gate did not take the values`, `withheld from the gate: the shed's user could not be checked against the user list`, or `not asked for` after a start by a script key or a service client), `placeholder only (the shed is not gated: nothing swaps it)`, `host not allowed` (the shed's rule sets allow none of its hosts on 443) and `CA not installed`; where some hosts are allowed and others are not, the line ends with `host not allowed:` and the others. See [Credentials at the gate](../guides/credentials-at-the-gate.md#shed-network-show). A shed that is not gated shows its mode, while it runs the fence, and any gate credential (as `placeholder only`). `--json` prints the [`GET /api/sheds/{name}/network`](api.md#get-apishedsnamenetwork) document.

On a server linked to an account service, each set in `Rule sets:` names who gave it (`acme (published by the account service)`, `ops (this server)`), and two lines can appear:

```text
Shed:       box (created 2026-11-14 09:00:00)
Mode:       gated: only the hosts in its rule sets
Settings:   outside the organization's settings for people (it runs as launched): recreate it
Rule sets:  acme (published by the account service), ops (this server)
Reaches:    only the hosts in its rule sets
Gate:       loaded
CA:         missing: a host its rules now terminate has no CA, so it is refused: restart the shed
```

`Settings:` says the shed is outside the organization's [settings for people](network.md#what-a-person-is-held-to); it keeps running as launched, and recreating it is the way in. `CA:` says a host the published rules now terminate has no CA in this running shed ([Network](network.md#a-change-reaches-running-sheds)). A closed fence whose reason is `rules_not_applied` reads `the organization's published rules are not applied to it yet`.

### shed network log

Shows what the gate allowed and refused for a gated shed: one line per connection, HTTP request and DNS query, and one when a connection closes. The newest lines are printed last, and only those of the shed that has the name now.

```bash
shed network log <shed> [--limit N] [--denied] [--since T] [-f] [--json]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--limit` | | `100` | How many of the newest lines to show; at most `1000` (a larger value is taken as it) |
| `--denied` | | `false` | Only what the gate refused and, with audit on, what it would have refused (`deny` and `would_deny`) |
| `--since` | | none | Only lines from this time on: a duration back from now (`10m`, `2h`) or an RFC 3339 time |
| `--follow` | `-f` | `false` | Keep printing new lines as the gate writes them, until Ctrl-C or the shed is deleted. Starts with the newest `--limit` lines |

```bash
shed network log bot --denied --limit 20
shed network log bot --since 10m -f
```

```text
TIME                 VERDICT     PROTO  DESTINATION                 REASON         DETAIL
2026-12-03 10:21:07  deny        tls    registry.example.test:443   not_in_rules
2026-12-03 10:21:09  allow       tls    github.com:443              in_rules       set github 140.82.112.3
2026-12-03 10:21:11  closed      tls    github.com:443              closed         sent 1204 B, received 53210 B, 1.8s
```

A request to a [terminated host](network.md#terminated-hosts) also shows, in `DETAIL`, the method, the `paths` rule that allowed it and the name of any credential swapped into it, and a refusal by a path or method rule has the reason `path_refused` or `method_refused`:

```text
2026-12-06 10:22:01  allow       tls    api.example.test:443        in_rules       GET rule /v1/widgets/* set example-api credential example-key
2026-12-06 10:22:03  deny        tls    api.example.test:443        path_refused   GET
```

An allow line a rule decided also shows `set <names>` in `DETAIL`: the rule sets whose entries allowed it, comma separated (`set github,staging`). With `--json` it is the line's `rule_set` member. It comes after `rule` and before `credential`; refusals and close lines have none. See [Network](network.md#the-audit-log-and-shed-network-log).

```text
2026-12-06 10:22:05  allow       tls    api.example.test:443        in_rules       POST rule /hooks/* set github,staging credential example-key
```

The `REASON` values are listed under [Network](network.md#the-audit-log-and-shed-network-log). A shed that is not gated has no log: the command says so and prints nothing else. With `--json`, a read prints the [`GET /api/sheds/{name}/network/log`](api.md#get-apishedsnamenetworklog) document, and `-f` prints one JSON line per log line.

**The gap note.** A follow that falls behind what one read of the log reaches, or whose file rotated past its place, prints `… some lines were skipped (the follow fell behind the gate's log)` (with `--json`, the line `{"gap":true}`) and goes on from the newest line. The lines between were not sent; read them with `shed network log` and `--since`. A read whose scan stopped before the start of the log says `Note: the log is long; older lines were not read.` on stderr.

If the server is at its bound of concurrent log reads or follows, the command fails with `NETWORK_LOG_BUSY`; try again shortly.

## Image Management

### shed image build

Builds an OCI image from a Dockerfile and installs it into the local
image store. The target platform is auto-detected from the host OS
(`linux/amd64` for Firecracker, `linux/arm64` for VZ).

```bash
shed image build [flags] [context]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--file` | `-f` | `./Dockerfile.shed` or `./Dockerfile` | Dockerfile path |
| `--name` | `-n` | *required* | Tag to advance after install |
| `--target` | | | Build target stage |
| `--from-oci-archive` | | | Skip `docker buildx` and ingest a pre-built OCI image-layout tar (e.g. produced by `podman build --output type=oci,dest=...` or `buildah bud --output oci-archive,...`). Mutually exclusive with `--file`/`--target`/`--platform`/`--force`. |
| `--initramfs` | | | Pre-built shed-overlay initramfs (produced by `scripts/build-initramfs.sh`). Required for images that need shed's overlayfs assembly at boot — i.e. anything you intend to `shed create` against. |
| `--output-dir` | | `images_dir` from server config | Override the OCI store root |
| `--force` | | `false` | Skip base-image validation warning |

```bash
# Build the shed-overlay initramfs once.
./scripts/build-initramfs.sh --backend vz --platform linux/arm64 --output /tmp/shed-initrd.img

# Then drive the OCI conversion (Dockerfile path; runs docker buildx).
shed image build \
    --target shed-vz-full \
    -n my-image \
    --initramfs /tmp/shed-initrd.img \
    -f vz/Dockerfile vz/

# Or, ingest an OCI archive built externally (no Docker required):
podman build --platform linux/arm64 \
    --output type=oci,dest=my-image.tar \
    -f Dockerfile.shed .
shed image build \
    --from-oci-archive my-image.tar \
    -n my-image \
    --initramfs /tmp/shed-initrd.img
```

The `scripts/build-{vz,firecracker}-rootfs.sh` helpers wrap the
Dockerfile flow for the standard variants — use them if you don't
need a custom target. See [Build your own image § 2a](../tutorials/build-your-own-image.md#2a-alternative-building-without-docker)
for the daemon-free workflow.

To convert an existing registry image into the local store, use
[`shed image pull`](#shed-image-pull) — `shed image build --from` was
removed in the OCI rollout.

### shed image ls

Lists installed images with their resolved Docker ref in the `IMAGE`
column. The `SOURCE` column is `config` (the ref is the configured
`default_image` or an `image_aliases` value), `user` (pulled or labeled
ad-hoc), or `dangling` (an untagged, unconfigured leftover). `shed image
list` is a deprecated alias.

```bash
shed image ls
```

**Output:**

```text
IMAGE                                       DIGEST          SOURCE    SIZE     IN USE
ghcr.io/charliek/shed-vz-base:v0.6.0        sha256:abc123…  config    2.1 GB   yes
ghcr.io/charliek/shed-vz-full:v0.6.0        sha256:def456…  config    3.8 GB   no
ghcr.io/test/legacy:v1                      sha256:ff8800…  dangling  2.0 GB   no
```

### shed image history

Lists the layers of an image, top-down (latest layer first).

```bash
shed image history <tag-or-digest>
```

| Column | Description |
|------|---------|
| `LAYER` | Layer ordinal — `1` is the bottom-most overlay lower, `N` is just below the writable upper |
| `DIGEST` | Layer blob digest |
| `SIZE` | Layer size in the OCI manifest |
| `CREATED` | Relative timestamp from the image config history |
| `CREATED BY` | Matching history entry (typically the Dockerfile line that produced the layer) |

**Example:**

```bash
shed image history shed-vz-full
```

```text
LAYER  DIGEST                                                                   SIZE      CREATED         CREATED BY
9      sha256:6214c050b2d46d711a9878da53f2ae1f1c2cc2644d1d30f9116d346c59d06ab2   493.4 MB  2 hours ago     RUN runuser -l shed -c '… mise use -g node@lts; uv python install 3.13; …'
8      sha256:4f4fb700ef54461cfa02571ae0db9a0dc1e0cdb5577484a6d75e68dc38e8acc1     32 B    2 hours ago     ENV CLAUDE_CONFIG_DIR=/home/shed/.claude
7      sha256:5c61939d1edf11daa570fcfe8ea24b56a60a89403f5ce91c4354cd400cad2591   6.92 MB   2 hours ago     RUN --mount=type=bind,target=/ctx … (install staged extension binaries)
…
2      sha256:a3e89a578b079f684c28e09084737b3ff22914ab234c60ae0064c6f4d218be54   1.18 GB   2 hours ago     RUN apt-get install systemd docker-ce …
1      sha256:818154cda96df8bbb276b4f4339124da55756620a1037af15570bc95312850fa     28 MB   2 hours ago     ubuntu:24.04 base
```

The big shared layers — `ubuntu:24.04` (ordinal 1) and `apt-get install`
(ordinal 2) — appear with the same digest in `base` and
`full`, so on disk they cost once across both variants.

### shed image inspect

Shows full details (manifest + annotations + cached path + in-use status)
for a tag or a digest. Accepts either a tag name (`full`) or a
`sha256:...` digest (full or truncated).

```bash
shed image inspect <tag-or-digest>
```

### shed image tag

Points a new tag at the digest currently held by another tag (or by a specified digest). Equivalent to `docker tag`.

```bash
shed image tag <src-tag-or-digest> <new-tag>
```

### shed image pull

Pulls an OCI reference registry-direct (no Docker daemon needed),
installs every blob into the local store, and advances a tag.

```bash
shed image pull <ref> [-t <tag>] [--platform <os/arch>] [--with-layers]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--tag` | `-t` | derived from the ref | Tag to advance |
| `--platform` | | host (`linux/arm64` on VZ, `linux/amd64` on Firecracker) | Override the manifest selection for multi-arch indexes (e.g. `linux/amd64`, `linux/arm64`) |
| `--with-layers` | | off | Pull the full image including layer tarballs (see below) |

If `--tag` is omitted, the tag is derived from the last path segment of
the ref minus the `shed-{vz,fc}-` prefix and the version suffix (e.g.
`ghcr.io/charliek/shed-vz-full:v0.11.0` → `full`).

#### Boot-only by default

A shed host **boots from the prebuilt rootfs erofs blob and never reads
the OCI layer tarballs**. So `pull` (and the implicit pull during
`shed create`) is **boot-only** by default: it fetches the config,
kernel, initrd, erofs, and manifest, but **skips the layer tarballs** —
roughly half the bytes of a typical image. The image boots normally;
`shed image ls` shows it under `LAYERS` as `boot-only`.

The layers are only needed to **re-push a *pulled* image** byte-perfect
(`shed image push`). That's rare — building and pushing your *own* image
is unaffected, because `shed image build` produces its layers locally
(see [Build Your Own Image](../tutorials/build-your-own-image.md)). When
you do need to push a pulled image:

```bash
shed image pull <ref> --with-layers   # full pull (or hydrate a boot-only image)
shed image push <ref> <dst>
```

`--with-layers` on an already-boot-only image fetches just the missing
layer blobs (everything already present is a content-addressed no-op).
Pre-v0.5.2 images (no erofs annotation) can't be pulled boot-only and
require `--with-layers`.

`pull` writes the image's blobs into `blobs/sha256/` and records the
ref→digest mapping in the ref-index.

### shed image push

Pushes a local tag or manifest digest to an OCI registry. The upload is
byte-perfect — the manifest digest at the destination equals the local
manifest digest.

```bash
shed image push <src> <dst>
```

| Argument | Description |
|------|---------|
| `<src>` | Local tag (`full`) or `sha256:...` manifest digest |
| `<dst>` | Destination OCI reference (e.g. `ghcr.io/myorg/my-shed-image:v1`) |

| Flag | Default | Description |
|------|---------|-------------|
| `--local` | `false` | Read the OCI store directly instead of routing through a running shed-server's HTTP API. Implied when `-c <config>` is passed without `-s <server>`. Useful for CI publish flows. |

```bash
# Push against a running shed-server:
shed image push full ghcr.io/myorg/shed-vz-full:v0.5.1

# Local mode (no shed-server needed):
shed image push --local --output-dir ./store full ghcr.io/myorg/shed-vz-full:v0.5.1
shed -c ./publish-server.yaml image push full ghcr.io/myorg/shed-vz-full:v0.5.1
```

A byte-perfect push streams the layer tarballs from disk, so they must
be present. An image that was **pulled boot-only** has none — push fails
the layer preflight with an actionable error; re-pull it with
`shed image pull <ref> --with-layers` first. Images you **built**
locally (`shed image build`) already have their layers, so building and
pushing your own image needs no extra step.

Authentication uses the standard Docker credential resolution chain
(`~/.docker/config.json` and any installed credential helpers — `docker
login ghcr.io` works).

### shed image save

Writes a tag and every layer it references to a single OCI archive,
suitable for air-gap transport or backups.

```bash
shed image save <tag-or-digest> -o <file>
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--output` | `-o` | *required* | Output archive path |

The archive is a standard OCI image layout — `crane manifest
--from-archive`, `skopeo copy oci-archive:`, and similar tools work on
it unmodified.

```bash
shed image save shed-vz-full -o shed-vz-full.tar
crane manifest --from-archive shed-vz-full.tar
```

### shed image load

Loads an OCI archive into the local store. Inverse of `shed image save`.

```bash
shed image load -i <file>
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--input` | `-i` | *required* | OCI archive path |

```bash
shed image load -i shed-vz-full.tar
```

Layers already present locally are skipped (deduplicated by blob
digest). Tag pointers in the archive are advanced on the local side.

### shed image rm

Removes a tag from the image store. `shed image delete` is a deprecated alias.

```bash
shed image rm <name> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--force` | | `false` | Skip confirmation prompt. Without a terminal, a prompt that gets no answer fails with exit 1; pass `--force`. |

Accepts a Docker ref, a digest, or a cosmetic tag label. Following the Docker model, this drops the image's addressability (tags + ref-index entry) but leaves the underlying blob for `shed image prune` to garbage-collect once nothing references it. Removal is hard-blocked only when a live shed or snapshot still pins the manifest (matching `docker rmi`); removing an image referenced by server config (`default_image` / `image_aliases`) prompts for confirmation and means the next `shed create` for it re-pulls.

**Note:** When using `--json`, the `--force` flag is required.

**Examples:**

```bash
shed image rm myimage
shed image rm myimage --force
```

### shed image prune

Removes blobs that have no protective tag, shed, snapshot, or in-flight create reference.

```bash
shed image prune [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--force` | | `false` | Skip confirmation prompt. Without a terminal, a prompt that gets no answer fails with exit 1; pass `--force`. |
| `--dry-run` | | `false` | List candidates without deleting |

A blob is preserved if its digest is referenced by a tag, an existing shed's `metadata.json` (`lower_digest`), or a snapshot's `snapshot.json` (`lower_digest`). To delete a tagged blob the workflow is `shed image rm <tag>` first, then `shed image prune` (Docker model — `docker rmi` then `docker image prune`).

**Upgrade note:** pre-v0.5.8 tags were informational and did NOT protect blobs, so `shed image pull <tag> && shed image prune` would delete the manifest just pulled. The v0.5.8 fix makes tags protective. After bumping image refs in server config and re-running `shed-server pull-images`, drop any stale tag with `shed image rm` before `shed image prune` to actually reclaim the previous digest.

**Fail-closed on malformed metadata:** `image prune` aborts (returns an error naming the broken shed and its directory) if any instance's `metadata.json` cannot be parsed for `lower_digest` — pruning while a refcount source is unreadable could orphan a digest still in use. Fix or `rm -rf` the broken instance directory before re-running. Lenient read paths (`shed list`, `shed image ls`, `shed system df`) warn-and-skip on the same fault.

**Note:** When using `--json`, the `--force` flag is required.

**Examples:**

```bash
shed image prune --dry-run       # Preview what would be removed
shed image prune                 # Interactive confirmation
shed image prune --force         # No confirmation
```

## System (Disk Usage)

### shed system df

Shows disk usage for shed servers: image cache, per-instance rootfs copies, kernel/initrd, and orphan sidecar files.

```bash
shed system df [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--all` | | `false` | Query every configured server (client-side fan-out) |
| `--server` | `-s` | (default server) | Target a specific server (global flag) |
| `--verbose` | `-v` | | Show per-image, per-shed, kernel, and orphan rows (global flag) |
| `--json` | | `false` | Emit machine-readable JSON (global flag) |

The rollup view groups files into four categories — images (including kernel and initrd), sheds (per-instance rootfs + console logs), orphans (stale `.lock`/`.tmp`/`.source` files), and totals. `-v` breaks each category into per-file rows.

Both **logical** (apparent) and **physical** (allocated) bytes are reported. Physical bytes come from `stat.Blocks * 512`. On filesystems that support extent sharing (APFS clonefile, ext4/xfs reflink, hardlinks), the same bytes may be attributed to multiple files — so summed physical totals may overcount actual on-disk usage. A note on every report calls this out.

**Multi-server (`--all`):** runs concurrently across every configured server. Offline or older servers (returning errors or 404) are reported inline without aborting; the command exits 0. In `--json` mode the response is `{servers: [{server_name, usage?, error?}, ...]}`.

**Examples:**

```bash
shed system df                 # Rollup for the active server
shed system df -v              # Per-image and per-shed detail
shed system df --json | jq     # Pipe the raw wire type to jq
shed system df --all           # Fan out across all configured servers
shed system df -s mini2 --json # Query one specific server in JSON
```

### shed system prune

Reclaims disk space by deleting unused images, stopped instances past an age threshold, and orphaned sidecar files. Optionally truncates VZ `console.log` files.

```bash
shed system prune [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--images` | `false` | Prune unreferenced cached images |
| `--instances` | `false` | Prune stopped instances older than `--until` |
| `--logs` | `false` | Truncate VZ `console.log` files (opt-in; no-op on Firecracker) |
| `--orphans` | `false` | Remove `.tmp`/`.source` sidecars whose parent rootfs is gone |
| `--dry-run` | `false` | Show candidates without mutating |
| `--force` | `false` | Skip confirmation prompt; required with `--json` for the execute path. Without a terminal, a prompt that gets no answer fails with exit 1; pass `--force`. |
| `--until` | `72h` | Stopped-instance age threshold via `mtime(metadata.json)`. `0s` = any age |
| `--log-tail-bytes` | `0` | Console log truncation target (`0` = server default, 5 MiB) |
| `--all` | `false` | Prune on every configured server (client-side fan-out) |
| `--server` (`-s`) | (default server) | Target a specific server (global flag) |
| `--json` | `false` | Emit machine-readable JSON (global flag) |

**Scope semantics:** flags are additive. If none of `--images/--instances/--logs/--orphans` is set, the server applies its default scope: images + instances + orphans (NOT logs, which is always opt-in).

**Dry-run-first UX:** the command always previews candidates before mutating. Without `--force` the CLI prints the candidate table and prompts for confirmation. With `--force` it executes immediately. With `--dry-run` it previews and exits.

**Age filtering:** stopped instances are pruned only when `mtime(metadata.json) < now - --until`. The mtime snapshot is captured before the staleness re-check that `shed list` would otherwise trigger, so transient running→stopped transitions don't reset the clock. `--until 0s` disables the age gate.

**Orphan safety:** a sidecar (`.tmp`, `.source`, or `.lock`) is treated as an orphan only when its parent `{name}-rootfs.ext4` is absent **and** a non-blocking `flock()` on `{name}-rootfs.ext4.lock` succeeds (i.e., no conversion is in flight). `.tmp` files younger than 1 hour are skipped unconditionally. The canonical `.lock` file is never removed even when abandoned, to avoid the inode-reuse race documented in `shed image prune`.

**Console log truncation (VZ only):** when `--logs` is set, each surviving VZ shed's `console.log` is truncated to its last `--log-tail-bytes` in place (preserves inode so `vfkit`'s `O_APPEND` file descriptor keeps writing past the new EOF). Firecracker does not produce a per-instance console log, so `--logs` is a silent no-op for FC sheds.

**Freed bytes caveat:** reported `physical_bytes` come from `stat.Blocks * 512` and are attributed to each file — they reflect how much the filesystem said each file occupied, not how much disk is actually reclaimed. Files that share extents via clonefile/FICLONE clones or hardlinks may report bytes that won't be reclaimed until the last reference is removed. Compare `shed system df` before and after for true reclamation.

**JSON + destructive:** `--json` without `--force` blocks the execute path. `--dry-run --json` is always allowed.

**Examples:**

```bash
shed system prune --dry-run            # Preview default scope
shed system prune                      # Preview + interactive confirm
shed system prune --force              # Execute without prompt
shed system prune --instances --until 1h --force
shed system prune --logs --log-tail-bytes 1048576 --force
shed system prune --all --force        # Prune every configured server
shed system prune --json --dry-run     # Machine-readable preview
```

## Interactive Access

### The lease banner

When a cloud shed's lease has less than its warning time left, entering the
shed prints one line on stderr:

```text
shed: this cloud shed is deleted at 14:30 UTC (in 1h 20m); extend with: shed extend ada-dev --hours N
```

The time carries its date (`2026-11-27 14:30 UTC`) when it is not today, and
the `extend with` part is left out when the lease cannot be extended (a service
client's shed, or one at its cap). The warning time is the account service's
`warn_s` (2 hours when it names none; the banner is off when it is 0). A shed
whose lease is not known yet shows none.

| Where | Who prints it |
|-------|---------------|
| A session that asked for a terminal: `shed console`, `shed attach`, an interactive `shed exec`, a raw `ssh <shed>@<server>` login, the desktop app's terminal | The server, once per session |
| `shed exec` with a command and no terminal on the shed's side, and `shed attach` into a roost tab | The CLI, only when its stderr is a terminal and `--json` is off |
| A command over SSH that asked for no terminal (`ssh <shed>@<server> 'cmd'`, `rsync`) | Nobody: its output is data |

The CLI keeps the server's line out of a session whose stderr nobody reads
(`--json`, or a redirected stderr) by sending the SSH environment request
`SHED_LEASE_BANNER=0`; a raw `ssh -o SetEnv=SHED_LEASE_BANNER=0
<shed>@<server>` opts out the same way.

### shed console

Opens an interactive shell in a shed.

```bash
shed console <name>
```

Opens `/bin/bash` in the shed, landing in the shed's landing directory — the shed user's home (`/home/shed`) by default, or the project directory when the shed was created with `--repo` (`~/<reponame>`) or `--local-dir` (`~/<basename>`). If the shed is stopped, it will be started automatically.

### shed exec

Executes a command in a shed, over SSH. (A program that wants to run commands
without an SSH client can use the server's HTTPS endpoint,
[`POST /api/sheds/{name}/exec`](api.md#post-apishedsnameexec), instead.)

```bash
shed exec <name> <command...>
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--session` | `-S` | None | Run in tmux session context |

**Working directory.** Commands run in the shed's landing directory — the shed user's home (`/home/shed`) by default, or the project directory when the shed was created with `--repo` (`~/<reponame>`) or `--local-dir` (`~/<basename>`).

**Environment.** Sessions (`shed exec` and interactive logins) export `SHED_NAME` (the shed name), `SHED_WORKSPACE` (the landing/project directory), and — when the shed was created with `--add-dir` — `SHED_ADD_DIRS` (a colon-separated list of the additional mount paths, e.g. `/home/shed/lib-a:/home/shed/lib-b`). These mirror the variables provisioning hooks receive.

**Execution model.** `shed exec` ships argv literally. The CLI single-quote-wraps each argv element before transmission so nested quotes, spaces, and shell metacharacters in *your* data survive the SSH wire intact and reach the guest as argv, not as shell code. The server-side SSH command channel does run those quoted tokens through `bash -lc` (so login PATH adjustments — `/etc/profile.d/*.sh`, `~/.profile`, mise, nvm, rustup — are in effect), but bash treats single-quoted text as literal data, so argv stays argv. End result: `shed exec name -- mytool` just works for tools installed via login-shell PATH managers, and `shed exec name -- echo '$HOME'` still prints the literal `$HOME` — no expansion, no command splitting.

This is the same model Docker, devcontainers, Codespaces, and Coder follow on their `exec` path. Pipes, redirects, semicolons, `$VAR` expansion, command substitution, and other shell metacharacters only take effect when *you* explicitly invoke a shell as part of the command (e.g. `bash -c '...'`).

**Raw SSH gets the full shell.** If you connect with raw `ssh shed-name 'cmd | pipe'` (the path Zed Remote-SSH, VS Code Remote-SSH, JetBrains Gateway, and `rsync` take), the SSH server runs your command string through `bash -lc <raw>` — so the pipe runs as a shell pipeline on the shed, exactly like a normal dev VM. The `shed exec` CLI is the path that preserves argv literally; raw SSH is the path that runs a shell.

**stdout, stderr, and PTYs.** On a **non-PTY** channel, the command's stdout and stderr are delivered on **separate** SSH streams (matching OpenSSH), and stdout is an 8-bit-clean binary pipe — so a binary stdout protocol (Zed Remote-SSH's length-prefixed pipe, the SFTP subsystem, `rsync`, `git`) is never corrupted by a PTY's line discipline or by diagnostics written to stderr. On a **PTY** channel, stdout and stderr are **merged** into the single terminal stream and the line discipline rewrites bytes (e.g. `\n`→`\r\n`), exactly as a real terminal does.

`shed exec` picks the channel automatically: it allocates a PTY only when **both** your stdin and stdout are terminals (so interactive tools like `vim`/`top` work), and uses a clean non-PTY channel whenever output is **captured or piped** (`> file`, `| tool`) or stdin isn't a terminal. So `shed exec box -- cat model.bin > model.bin` and `shed exec box -- pg_dump … > dump.sql` are byte-exact, while `shed exec box -- vim` still gets a terminal. (An interactive login and `shed console` always get a PTY.) One consequence: `shed exec box -- ls`/`git log` piped or redirected won't carry color, just like the tool run locally with a non-terminal stdout. To override the automatic choice, connect with raw SSH — `ssh -tt shed-name 'cmd'` forces a PTY, `ssh -T shed-name 'cmd'` forces a clean non-PTY stream. Raw SSH is a workaround rather than an exact substitute: it runs a shell instead of preserving argv literally and skips `shed exec`'s auto-start, `--session`, and quoting (see "Raw SSH gets the full shell" above).

**Disconnect behavior.** When the connection drops (you Ctrl-C the client, the network drops, your laptop sleeps), the command is terminated — the agent sends `SIGHUP` to the command's process group, matching standard SSH/terminal "connection hung up" semantics. To keep a long task running across disconnects, detach it from the session with **`tmux`** (baked into the shed image) or **`nohup`**:

```bash
# Survives a disconnect — runs in a detached tmux session
shed exec codelens -- tmux new-session -d -s build './build.sh'
# …or with nohup
shed exec codelens -- bash -c 'nohup ./build.sh >build.log 2>&1 &'
```

These detach the work into its own session/process group, so the `SIGHUP` to the foreground command never reaches it. Reattach later with `shed attach codelens --session build` (tmux) or just re-read the log.

**Examples:**

```bash
# Direct argv — bash on the server side, but argv stays argv because of
# the single-quote wrap. Tools installed via login PATH (mise, nvm, rustup,
# etc.) just work because `bash -lc` sources profile scripts.
shed exec codelens git status
shed exec codelens ls -la /home/shed
shed exec codelens rustc --version
shed exec codelens mise current

# Explicit shell when YOU want pipes/redirects/multi-statements
shed exec codelens -- bash -c 'echo hello | wc -c'
shed exec codelens -- bash -c 'cd ~/codelens && npm test'
shed exec codelens -- bash -c 'for f in *.go; do gofmt -l $f; done'

# Nested quotes survive intact
shed exec codelens -- bash -c 'bun -e "console.log(1+1)"'

# Variables in argv are LITERAL — no expansion (security gate)
shed exec codelens -- echo '$HOME'      # prints literal '$HOME'
shed exec codelens -- echo 'a;b;c'      # prints literal 'a;b;c'

# Raw SSH from any other client gets the full shell (Zed, VS Code, etc.)
ssh codelens 'echo $HOME'               # prints /home/shed
ssh codelens 'cat file | wc -l'         # pipe runs server-side

# Run in an existing tmux session
shed exec codelens --session default -- git status
```

### shed attach

Attaches to a shed. With a local [roost](https://github.com/charliek/roost) app
running, the shed opens as a roost tab and this terminal is left alone; without
one, this attaches to (or creates) a tmux session in the shed and drops you
into it.

```bash
shed attach <name> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--session` | `-S` | `default` | Roost tab title, or tmux session name |
| `--new` | | `false` | Force create a new tab / session |
| `--tmux` | | `false` | Use the tmux path even with a local roost app running |

**Which path runs.** The test is "is a roost app running on this machine", not
"am I typing inside roost". The tmux path is the floor and is unchanged: it
runs when no local roost app answers, when `--tmux` is passed, or when
`SHED_ATTACH=tmux` is set in the environment. `SHED_ATTACH` is the form to set
once in a shell profile; any other value of it is ignored.

`-S/--session` names the **roost tab** on the roost path and the **tmux
session** on the tmux path. Attaching twice with the same name reuses the same
tab (matched by title and working directory); `--new` opens another one.

**Examples:**

```bash
shed attach codelens                        # Roost tab "default", or the tmux session
shed attach codelens --session debug        # A named tab / tmux session
shed attach codelens --new --session review # Force-create a new tab / session
shed attach codelens --tmux                 # The tmux path, even with roost running
SHED_ATTACH=tmux shed attach codelens       # Same, set once per shell
```

On the roost path the command prints one line (`attached shed-codelens ›
default in roost`) and exits; the tab is focused in roost. On the tmux path,
detach with `Ctrl-B D`.

**What the roost path writes.** The first attach adds a `Host shed-<name>`
entry to `~/.ssh/config` (or `Host shed-<server>-<name>`, if another configured
server also has a shed of that name) and saves a roost host of the same name.
Both are left alone on every later attach.

| Behaviour | Detail |
|---|---|
| `IdentityFile` only from the server entry | The `Host` entry carries the host, port, user and pinned `~/.shed/known_hosts` file, exactly as `shed ssh-config --install` writes it. Without an `identity_file` on the server entry it carries no identity (your default key and ssh agent decide), and an entry already in the file, written by an earlier attach or by hand, is never modified. With one (see [One SSH key per entry](#one-ssh-key-per-entry)) it also carries `IdentityFile "<path>"`, `IdentitiesOnly yes`, `ControlMaster no` and `ControlPath none`; an alias shed wrote earlier (inside its managed block) whose stanza differs, for example one written before the key was set or with another key, is rewritten before it is used (`rewrote Host <alias> …`); and an alias of that name that shed did not write stops the attach with a message naming the alias and the identity file, changing nothing, because shed cannot vouch for what it offers. That is an alias declared anywhere in `~/.ssh/config` outside the managed block (even when the block also holds a copy), or a stanza inside the block that is not entirely shed's: a `Host` line naming other hosts too (or anything else on that line), a line shed does not write (a comment, an `Include`, another option such as `ProxyJump`), an indented `Host` or a `Match` line after it, or a second stanza for the alias. Remove that stanza to let shed write its own. An alias in a file pulled in with `Include` is not seen. A file whose managed-block marker lines do not frame exactly one block is refused, unchanged, with or without an `identity_file`. |
| Renaming the tab defeats reuse | Reuse matches the tab's title and working directory. A tab renamed in roost no longer matches, so the next `shed attach` opens a new one. |
| Concurrent attaches can duplicate a saved host | Two `shed attach` runs racing on a shed that has no saved host yet can each add one, leaving a duplicate. roost offers no compare-and-swap; remove the extra host in roost. |
| Nothing is cleaned up on `shed delete` | The `Host` entry and the saved roost host outlive the shed. Remove them by hand; automatic cleanup is future work. |

**If the shed has no roost session.** When the shed is reachable and its
roost-session is simply not running, `shed attach` starts one itself over the
shed's own SSH connection and then connects — printing `starting roost-session
on shed-<name>…` while it does. The whole recovery is bounded at 60 seconds and
is attempted at most once per attach; a session that comes up speaking a roost
protocol this shed does not is a hard error naming both versions, never a retry.

**Agent hooks after a start.** Once the session it started answers, the attach
also wires shed's agent hooks on that shed — the same five agents the desktop
wires (`claude`, `codex`, `cursor`, `grok`, `opencode`), written by the shed's
own `roost-session` into the configuration of whichever of them is already set
up there, and recorded as `shed-cli` in `~/.config/roost/agent-hooks.json` on
the shed. That is what makes an agent running in the tab show up in roost's
agent rows. It prints one line saying what it wired:

```text
starting roost-session on shed-codelens…
agent hooks on shed-codelens: wired grok; skipped claude (not installed), codex (not installed), cursor (not installed), opencode (not installed)
```

An agent that is not set up on the shed is listed as skipped, and the line reads
`nothing to wire` when the shed has nothing new to report (every agent already
wired and already announced). The hooks never fail an attach: if the call fails
or takes longer than 15 seconds, the line is a `warning: could not wire agent
hooks on shed-<name>: …` and the attach carries on. The hooks follow only a
start the attach performed or accepted (another client may start the session in
the same moment, and the attach then uses that one). An attach that finds the
session **already running** wires nothing, so a hook set someone narrowed by hand
on the shed is not widened again every time you attach.

If the shed has no `roost-session` **installed** at all, nothing changes: the
attach stops and names the remedy — roost's palette row `Connect Host:
shed-<name>`, which installs and starts one with your consent, or connecting to
the shed from the shed desktop app.

## Session Management

### shed sessions

Lists each shed's roost tabs and tmux sessions. With no local roost app — or
with `--tmux` / `SHED_ATTACH=tmux` — lists the tmux sessions alone, exactly as
it always has.

```bash
shed sessions [shed-name] [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--all` | `-a` | `false` | List from all servers |
| `--tmux` | | `false` | List tmux sessions only, even with a local roost app running |

`--all` takes no `shed-name` argument — it lists every shed on every server, so
the two are refused together: `--all lists every shed; drop the argument or
drop --all`.

**Examples:**

```bash
shed sessions                  # All sessions on default server
shed sessions myproj           # Sessions in specific shed
shed sessions --all            # Across all servers
shed sessions --tmux           # tmux rows only
shed sessions --json           # Structured output
```

**Output.** Per shed, the roost tabs come first and the tmux sessions follow,
each under their own header:

```
SHED      TAB      STATE    AGENT    CWD                 CREATED
codelens  default  running  working  /home/shed/codelens  2 hours ago
codelens  review   idle     -        /home/shed/codelens  30 mins ago

SHED      SESSION  STATUS    CREATED      WINDOWS
codelens  default  attached  2 hours ago  1
```

`STATE` is roost's own tab state (`none`, `running`, `needs_input`, `idle`) and
`AGENT` its agent lifecycle (`inactive`, `working`, `waiting`, `finished`,
`failed`); a `-` marks a cell the session did not report. A tab shed did not open
carries no locked title and shows its working directory in the `TAB` column.

A shed that cannot be reached, or that is running no roost session, contributes
its tmux rows and one `Warning:` line on stderr. It is never a failure, and the
command still exits 0.

**JSON.** `--json` stays a flat array. A tmux entry is unchanged and gains
`"source": "tmux"`; a roost tab is an entry whose `name` is the tab title, with
its tab-specific fields under `roost`:

```json
[
  {
    "name": "default",
    "shed_name": "codelens",
    "server_name": "my-server",
    "created_at": "2026-09-21T09:14:00Z",
    "attached": false,
    "source": "roost",
    "roost": {
      "tab_id": "5",
      "state": "running",
      "agent": "working",
      "cwd": "/home/shed/codelens"
    }
  },
  {
    "name": "default",
    "shed_name": "codelens",
    "server_name": "my-server",
    "created_at": "2026-09-21T07:02:00Z",
    "attached": true,
    "window_count": 1,
    "source": "tmux"
  }
]
```

On the tmux path (`--tmux`, `SHED_ATTACH=tmux`, or no local roost app) the
array is exactly what it has always been — the session rows, with no `source`
key.

### shed sessions kill

Closes a roost tab, or kills a tmux session.

```bash
shed sessions kill <shed-name> <session-name> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--tab` | | Close this roost tab id (disambiguates several tabs of one title) |
| `--tmux` | `false` | Kill the tmux session, even with a local roost app running |

One match acts: a single roost tab of that title is closed, and a name no tab
carries falls through to the tmux session. Several tabs of one title (which
`--new` legitimately creates), or a tab **and** a tmux session of one name, is
refused — the message prints the tab ids and names the two disambiguators:

```bash
shed sessions kill codelens debug            # Close the "debug" tab, or kill the session
shed sessions kill codelens debug --tab 7    # Close that one roost tab
shed sessions kill codelens debug --tmux     # Kill the tmux session
```

## Port Forwarding

### shed tunnels start

Starts SSH tunnels for port forwarding.

```bash
shed tunnels start <shed> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--profile` | `-p` | None | Use tunnel profile |
| `--tunnel` | `-t` | None | Port mapping (local:remote) |
| `--background` | `-d` | `false` | Detach and run as a background daemon |
| `--replace` | | `false` | Replace existing tunnel without prompting |

Without `-d`, runs in the foreground (`Ctrl+C` to stop). With `-d`, detaches
into a daemon that outlives the terminal and returns your shell once the tunnels
are listening; manage it with `shed tunnels list` / `shed tunnels stop`. See
[Tunnels › Background Mode](tunnels.md#background-mode) for details.

**Examples:**

```bash
shed tunnels start myproj -t 3000:3000
shed tunnels start myproj -t 3000:3000 -t 5432:5432
shed tunnels start myproj -p webdev -d
shed tunnels start myproj -p webdev --replace
```

### shed tunnels stop

Stops tunnels.

```bash
shed tunnels stop [shed] [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--all` | | `false` | Stop all tunnels |

### shed tunnels list

Lists active tunnels.

```bash
shed tunnels list [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--verbose` | `-v` | `false` | Show detailed info |

### shed tunnels config

Previews tunnel configuration.

```bash
shed tunnels config <shed> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--profile` | `-p` | None | Profile to preview |
| `--tunnel` | `-t` | None | Additional tunnels to include |

## File Sync

### shed sync

Syncs local files to a shed.

```bash
shed sync <name> [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--profile` | `-p` | `default` | Sync profile to use |
| `--feature` | `-f` | None | Sync single feature |
| `--dry-run` | | `false` | Preview without syncing |

**Examples:**

```bash
shed sync myproj
shed sync myproj -p full
shed sync myproj -f devproxy
shed sync myproj --dry-run
```

## IDE Integration

### shed ssh-config

Generates or installs SSH config for IDE integration.

```bash
shed ssh-config [name] [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--all` | | `false` | Generate for all known sheds |
| `--install` | | `false` | Write to `~/.ssh/config` |
| `--dry-run` | | `false` | Show changes without applying |
| `--uninstall` | | `false` | Remove entries |

**Examples:**

```bash
shed ssh-config codelens              # Print config for one shed
shed ssh-config --all --install --dry-run  # Preview changes
shed ssh-config --all --install       # Apply changes
shed ssh-config --uninstall           # Remove managed block
```

A shed on a server entry with an `identity_file` gets `IdentityFile "<path>"`,
`IdentitiesOnly yes`, `ControlMaster no` and `ControlPath none` in its stanza
(see [One SSH key per entry](#one-ssh-key-per-entry)); an identity file that
cannot be used fails the command before anything is printed or written. For
such a shed, `--install` writes the managed block again when a stanza's
identity lines are not exactly these (for example one written before the
entry's key was set) or the block holds the alias twice, and keeps the
qualified roost alias `shed-<server>-<shed>` that `shed attach` may have
written, listing each under "Entries to update" (`changed` in `--json`). A shed
on an entry without an `identity_file` is compared by name only, as before.

The managed block is shed's: whenever it must change (an addition, a removal,
or an update above), `--install` regenerates it whole from the sheds it lists,
so lines edited by hand inside the block are not kept; keep your own lines
outside it. The block is found by its marker lines only, a line that is exactly
`# --- BEGIN SHED MANAGED BLOCK ---` or `# --- END SHED MANAGED BLOCK ---`, so
the same text inside a comment or a quoted value is not a boundary. A file with
more than one of either line, one without the other, or the END line first is
refused, naming the file, and nothing is changed; `shed attach` refuses it the
same way.

A shed's name comes from the server's shed list, and is the stanza's `User`
and part of its `Host` alias. A name that is not a shed name (a line break, a
space, `*`, `%`, a quote: nothing a server that follows the rules sends) is
skipped, with one warning line on standard error naming it escaped
(`warning: skipped shed …`), and the other sheds are printed or written; when
every shed is skipped the command fails and writes nothing. The writer of
`~/.ssh/config` (here and in `shed attach`) refuses any stanza whose alias,
user, host name, port, `UserKnownHostsFile` or `IdentityFile` could end its
line or be read as a pattern or token, and writes nothing then. The server
entry's host, written as `HostName`, must be a literal host name or address: a
DNS name or IPv4 address (ASCII letters, digits, `.`, `-` and `_`, starting
and ending with a letter or digit) or an IPv6 address (hex digits and `:`, with
no zone and no brackets). ssh expands `%` tokens in `HostName`, and a
`ProxyCommand` in your own config can hand it to a shell, so any other value
is refused, naming the field. The `UserKnownHostsFile` path (your
`~/.shed/known_hosts`) is written inside double quotes, as the `IdentityFile`
path is, so a home directory with a space is one file to ssh; a path holding
`%`, `$`, `#`, a quote or a backslash is refused, because ssh would expand or
split it.

## Roost Integration

### shed roost-provider

Implements [roost's](https://github.com/charliek/roost) provider contract so
roost's own command palette can start an agent — `claude` or `opencode` — on a
running shed, opened as a tab in that shed's own `roost-session`. A `machines:`
entry is not listed; an interactive session on one belongs in the `roost` app.
Every other agent is started through craze instead. See
`docs/extensions/roost-provider.md` for the full walkthrough; this is the
reference for the flags and phases.

```bash
shed roost-provider [list|activate] [flags]
```

roost invokes the `list` and `activate` phases itself — through the launcher
`--install` writes — so these are not commands a person types day to day.
`list` prints the top-level menu (running sheds) with
no ssh, staying inside roost's 5-second default provider timeout. `activate`
acts on `$ROOST_SELECTED_ID` (or the same key on roost's stdin JSON): probing
the chosen host, then walking agent selection, workdir selection, and opening
a tab — each step is a fresh `activate` call, since roost re-execs the
provider per drill-down.

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--install` | | `false` | Write the provider launcher script |
| `--dry-run` | | `false` | Preview `--install`/`--uninstall` without writing |
| `--uninstall` | | `false` | Remove the launcher (only if shed wrote it) |

`--install` writes `<dir>/providers/shed`, mode `0755`, where `<dir>` is the
parent directory of a non-empty `$ROOST_CONFIG` (a file path), else
`$HOME/.config/roost` — roost does not consult `$XDG_CONFIG_HOME`, so this
does not either. The launcher pins the running `shed` binary's resolved
absolute path; re-run `--install` whenever that binary moves (a Homebrew
upgrade, a rebuild elsewhere). The write is atomic (a temporary file in the
same directory, renamed into place), so an interrupted install never leaves a
half-written launcher behind.

`--uninstall` only ever removes a launcher carrying shed's own header comment —
a file at that path shed did not write is left alone, and `--install` refuses
to overwrite one for the same reason. Both refuse outright, without reading or
writing anything, if `providers/shed` is a **symlink** or is not a regular
file: shed never writes a symlink there, so one is always somebody else's, and
following it would land the write on whatever it points at. A `$ROOST_CONFIG`
that names a directory, or that sits at the filesystem root, is refused for the
same reason — neither describes a roost config file.

**Timeouts.** Both phases run inside roost's own provider timeout, which
defaults to 5 seconds and which roost enforces by killing the provider, so
shed's internal budget for each phase is 4 seconds — under roost's, with room
to print. If you raised `timeout=` for this provider in roost's config form
(for a slow link, or a far side that takes its time), raise shed's to match
with `SHED_ROOST_PROVIDER_TIMEOUT`, a Go duration:

| Variable | Default | Effect |
|---|---|---|
| `SHED_ROOST_PROVIDER_TIMEOUT` | `4s` | Internal budget for a `list` or `activate` phase. Must stay below roost's own `timeout=` for the provider, or roost kills the phase before it can answer. An unparseable or non-positive value is ignored, with a note on stderr. |

**Examples:**

```bash
shed roost-provider --install              # Write the launcher
shed roost-provider --install --dry-run    # Preview without writing
shed roost-provider --uninstall            # Remove it
```

## Server Commands

These commands are part of `shed-server`, the server daemon binary.

### shed-server serve

Runs the server. The Linux package's systemd unit and the Homebrew service run
it with their `--config`; run it by hand only as the same system user, with
the same `--config`, and with the service stopped.

```bash
shed-server serve [--config <path>] [--abandon-user-upgrade]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--config` | Auto-detect | Path to server config file |
| `--abandon-user-upgrade` | off | Abandon, at this one start, the unfinished [one-time upgrade step](../guides/multi-user-server.md#sheds-with-no-user) after the users in `auth.users` changed. The step gives nothing more away and is recorded as done; the sheds and snapshots it had not reached keep no user (an admin gives one to a user with `shed assign`; one that carries host directories or server mounts can never be assigned). Refused, and the server does not start, when there is no such step: never leave it on a service's command line. |

Without the flag, a server whose one-time upgrade step began for one user and
has not finished does not start once `auth.users` holds any other users (beside
`auth.directory`, the local admins: the account service's list never counts,
whether or not it is in force). It stops before it opens a backend, a store or
a listener, and before it gives anything away or records anything, and says
the user the step began for and the two ways forward: put that user back as
the only one in `auth.users` and start again until the log says the step is
`done and recorded`, or start once with `--abandon-user-upgrade`. A server with
no user list is not refused: it removes the step's marker, as before.

### shed-server setup

Sets up Firecracker infrastructure on a Linux host. Idempotent and safe to re-run.

```bash
sudo shed-server setup
```

| Step | Description |
|------|-------------|
| KVM check | Verifies `/dev/kvm` is available |
| Docker check | Verifies Docker CE is installed |
| Firecracker | Downloads and installs Firecracker and jailer binaries |
| Kernel | Downloads fallback CI kernel if none exists |
| Directories | Creates `/var/lib/shed/firecracker/` and `/var/run/shed/firecracker/` |
| Bridge | Creates `shed-br0` bridge network |
| NAT | Enables IP forwarding and iptables masquerade rules |
| Gate | Creates the gate's system user (`network.gate.user`, default `shed-gate`: a system user with its own group, no home and no login shell) when it does not exist, and adds an `iptables` input accept at the top of `INPUT` for the gate's four ports (`network.gate.ports`): from the bridge only, only for connections the fence redirected there (the rules carry a `shed-gate <name>` comment). Needed on a host whose input policy is drop; harmless elsewhere. It reads the server config for the user and ports (defaults when none is readable, and then skips the accept). `shed-server network teardown` removes the accept |
| Capabilities | Sets `CAP_NET_ADMIN` on `shed-server` and `firecracker` binaries |

Linux only. Not available on macOS.

### shed-server doctor

Runs a one-pass health report against the local shed-server install. Designed as the first diagnostic step when `shed create` or `shed-server pull-images` fail unexpectedly.

```bash
sudo shed-server doctor
```

Each check reports `PASS` / `WARN` / `FAIL`. The command exits non-zero if any `FAIL` fires.

| Check | What it verifies |
|---|---|
| `/dev/kvm` | KVM is readable (hardware virtualization on, nested-virt enabled) |
| `docker` | Present on PATH (used by `shed image build`, not by `shed create`) |
| `firecracker` | `firecracker` binary installed at `/usr/local/bin/firecracker` and reports a version |
| `server.yaml` | Config parses cleanly via `loadConfig` (same parser as `shed-server serve`) |
| `openat2` | The kernel has `openat2` (Linux 5.6 or newer), which host directories and server mounts need. `FAIL` when it is missing: no host directory or server mount is served |
| `open-shed address binding` | Whether `open` sheds' addresses are bound to their ports on the bridge. `PASS` only when `nft` is installed and the live tables hold the binding as this server renders it: every rule, in order, of the bridge table's prerouting and postrouting chains and the `open` sheds' own chains, and of the `inet` table's input and forward chains, each hooked as rendered on the configured bridge; the TAP, MAC and address of each `open` shed recorded as running, in every set that holds it; and the bridge learns no MAC from link-local frames. `FAIL` without `nft` or on a kernel without the bridge's `no_linklocal_learn` option (host directories and server mounts are refused to `open` sheds), when the bridge learns from link-local frames while the server runs, when the table is absent while an `open` shed is recorded as running, and when the tables lack any part of the binding (naming it); `WARN` when the table is not applied and no shed runs (the server is not running or has no shed), when the tables or the sheds cannot be listed (run as root), when a shed's record cannot be read (it may be a running `open` shed's), and when `firecracker.bridge_name` is unset |
| `kernel_path` | The configured kernel exists and is larger than 10 MB (sanity floor against truncated downloads) |
| `bridge` | The bridge interface named in `firecracker.bridge_name` exists and is up |
| `mount <name>` | One line per configured `mounts:` entry whose path has a symbolic link: `FAIL` for the link, `WARN` when the path could not be checked |
| `server mounts` | `PASS` when every configured mount is free of symbolic links (shown only when no `mount <name>` line fired and mounts are configured) |
| `images` | Every installed tag points at a manifest with the v0.5.2+ `io.shed.rootfs.erofs.digest` annotation and the referenced blob exists locally |
| `extensions` | Every extension named in `extensions.enabled` has its manifest under `/etc/shed-extensions.d/` |
| `shed-server.service` | systemd unit is active |

Linux only. Not available on macOS.

### shed-server pull-images

Pre-caches VM images by pulling Docker refs and converting to ext4.

```bash
shed-server pull-images [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--variant` | All | Pre-pull only one selector (`default_image`, or an `image_aliases` name) |
| `--config` | Auto-detect | Path to server config file |

**Examples:**

```bash
sudo shed-server pull-images                  # Pull default_image + all aliases
sudo shed-server pull-images --variant base   # Pull only the "base" alias
```

Works on both macOS (VZ) and Linux (Firecracker). Pre-pulls the `default_image` and every `image_aliases` ref configured in `server.yaml` for the active backend. Refs that resolve to the same content-addressed manifest are pulled once. See [Storage Model](storage-model.md) for the on-disk layout and the [upgrade cookbook](images.md#cookbook-upgrading-image-versions) in the images reference.

### shed-server install

Installs shed-server as a systemd service. Alternative to the deb package for manual binary installs.

```bash
sudo shed-server install
```

Creates a systemd unit file at `/etc/systemd/system/shed-server.service` and enables it. Does not start the service. Run again, it overwrites an existing unit at that path with its current template and enables it, but does not start or restart a running service. The unit reads the optional `/etc/shed/server.env` ([Remote Backend](remote-backend.md#the-variables-on-an-installed-server-deb)).

### shed-server uninstall

Removes the shed-server systemd service.

```bash
sudo shed-server uninstall
```

Stops the service, disables it, and removes the unit file.

### shed-server client issue

Signs a certificate for a [service client](../guides/orchestrated-sheds.md) and
prints its JSON bundle. Run it on the shed host, as the user that runs `serve`,
with the same `--config`: it uses the same state directory (`state_dir`), so the
bundle's CA and TLS pin match the running server.

```bash
sudo shed-server client issue <name> [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--ttl` | the client's `cert_max_ttl` | Certificate lifetime as a Go duration (`720h`); may not exceed `cert_max_ttl` |
| `--out` | stdout | Write the bundle to this new file (mode `0600`; an existing file or a symlink is refused) and print a one-line summary to stderr |
| `--config` | Auto-detect | Path to server config file |

`<name>` must be under `auth.clients`, and the server must run `auth.mode: mtls`.
The bundle is one JSON object:

```json
{
  "client": "nocturn",
  "auth_mode": "mtls",
  "https_port": 8443,
  "tls_cert_fingerprint": "sha256:…",
  "client_cert": "-----BEGIN CERTIFICATE-----\n…",
  "client_key": "-----BEGIN PRIVATE KEY-----\n…",
  "cert_serial": "5f0c…",
  "expires_at": "2027-02-09T03:00:00Z"
}
```

The bundle holds a private key: store it as a secret. Each run signs a new
certificate; earlier ones stay valid until they expire or the client is removed
from `auth.clients` and `serve` is restarted.

### shed-server client list

Lists the configured service clients and their policies.

```bash
shed-server client list [--json] [--config <path>]
```

The table has `NAME`, `PREFIX`, `MAX SHEDS`, `MAX AGE`, `CERT MAX TTL`,
`NETWORK`, `SERVER MOUNTS`, `IMAGES` and `CAPS`; `--json` prints an array.

### shed-server directory enroll

Enrols this server, once, with the account service at `auth.directory.url`
(see [Configuration › Users from an account
service](configuration.md#users-from-an-account-service)). It makes an Ed25519
key pair, sends the public key with a one-time enrolment code, and on the
service's answer writes the key and the enrolment to
`{state_dir}/directory/enrolment.json` (mode `0600`, in a directory of mode
`0700`). Run it on the shed host as the user the server runs as, with the same
`--config`: with `sudo` for the Linux package, whose server runs as root; as
yourself, never with `sudo`, for Homebrew, whose service runs as your user
(see [User directory › Enrol](../guides/user-directory.md#enrol)).

```bash
# Linux package
sudo shed-server --config /etc/shed/server.yaml directory enroll [--name <name>]
# Homebrew
"$(brew --prefix)/opt/shed/bin/shed-server" --config "$(brew --prefix)/etc/shed/server.yaml" directory enroll [--name <name>]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--name` | the host name | The name the account service shows for this server: 1 to 255 printable ASCII characters (required when the host name is not one) |
| `--config` | Auto-detect | Path to server config file |

The code is read from standard input, never from the command line: at a
prompt that does not echo (`Enrolment code (not echoed): `) when standard
input is a terminal, otherwise one line, piped from the command that issued it
or from a file only you can read. It is 1 to 64 bytes. The command never waits
for another enrolment's lock, refuses a server already enrolled (naming its
client id), and refuses a name, or an answer, that contains the code. On
success it prints:

```text
State directory: /etc/shed
Enrolled with the account service at https://accounts.example.test as srv_0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a (organization example, name "build-1").
Wrote /etc/shed/directory/enrolment.json (mode 0600): this server's key for the account service, which never leaves this host.
If the server is already running with this config, it reads the enrolment at its next attempt, at most 15 minutes from now; to use it at once, restart the server or run 'shed users refresh' as a local admin.
```

A server that is not running reads the enrolment when it starts. One already
running found none at its last attempt and reads it at its next, at most 15
minutes later; until then only the local admins can log in.

Every failure exits 1 and says whether anything was written and what to do;
a lost answer says how to recover. The [User Directory
guide](../guides/user-directory.md#enrol) covers each case, enrolling again and
recovery.

### shed-server network teardown

Deletes this server's own nftables tables, `bridge shed_<name>` and
`inet shed_<name>` (from the config's `name:`, with every character outside
`[A-Za-z0-9_]` replaced by `_`), which enforce the `isolated`, `gated` and `none` network modes, stops this server's gate, and removes the gate's input accept.

```bash
sudo shed-server network teardown [--config <path>] [--force]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--force` | `false` | Delete the tables even when another server on this host owns them (their owner file names another state directory). That server's guarded sheds lose their fence: use it only once its VMs are gone |

Nothing else is touched: not the bridge, not the NAT or `FORWARD` rules, not any
other table, not another server's gate. The command stops the `shed-gate` process this server's record names (and any other `shed-gate` started with this server's control socket), and deletes the gate's input accept that `shed-server setup` added. A missing table, gate or rule, or a missing `nft` or `iptables`, counts as success. The
command lists the `isolated`, `gated` and `none` sheds found in this server's metadata, because they
lose their fence until `shed-server serve` starts again and reinstalls the
tables. Stop `serve` first: a running server puts the tables back at its next check (every 30 s, or every second while a `gated` or `none` shed exists).
Tables another server on this host owns are refused without `--force` (see
[Two servers on one host](fc-operations.md#two-servers-on-one-host)). A process
the gate record names that answers on the gate's control socket, but not as the
recorded gate, is not signalled: the command refuses and names its pid. One
that does not answer there at all is stopped when its start time, user and
command line (naming this server's control socket) match the record.
`make dev-server-down-fc` runs it for the parallel dev server.

## Utility

### shed version

Shows version information.

```bash
shed version [flags]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--verbose` | `-v` | `false` | Show full version info including dependencies |
