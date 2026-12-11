# Rules from the account service

On a server that takes its users from an [account service](user-directory.md), the service can also be where the **network rules** for those users' sheds come from. The organization publishes its rule sets and its settings for people once, at the service, and every linked server enforces them for the people the service lists: which network modes a person may choose, which rule sets a gated shed gets, and whether a person may name any other.

This page is for the admin of such a server and for the operator of the account service. The wire format is in the [directory contract](../reference/directory-contract.md#rules-version-1); what a server does with the rules, row by row, is in [Network › Rules published by the account service](../reference/network.md#rules-published-by-the-account-service).

## What it does and does not do

| It does | It does not |
|---|---|
| Holds a person's `create`, `start` and `assign` to the organization's settings for people on Firecracker and VZ servers | Apply the settings for people to a local admin's or a service client's sheds. A server with no `auth.directory` is unchanged |
| Lets a published set win its name over an operator or built-in set of the same name, for a local admin's sheds too | Let a service client name a published set: its sets stay as the server's config gives them |
| Pushes a change to running **gated** sheds (people's and any shed that names a published set) without a restart | Stop or restart a running shed that is outside the new settings: it keeps running as launched, and its record says so |
| Replaces a built-in or operator rule set of the same name with the published one (above) | Create rule sets on cloud machines: a remote shed cannot be `gated`, so published sets are held and shown there, never used |
| Turns the operator's [audit mode](../reference/network.md#audit-mode) off for people's gated sheds | Edit anything from the desktop or the CLI: the rules are changed at the account service only |

## What the organization publishes

One document, in the account service's own tools. Its shape is the contract's `rules` member without `version` and `revision`, which the service adds, plus an optional `servers` object:

```json
{
  "rule_sets": {
    "acme-git": {"allow": [
      {"host": "git.example.test", "paths": ["/acme/*"], "methods": ["GET", "POST"]},
      {"host": "api.git.example.test", "ports": [443]}]},
    "packages": {"allow": [{"host": "packages.example.test"}, {"host": "*.files.example.test"}]}
  },
  "people": {
    "modes": ["gated", "none"],
    "default_mode": "gated",
    "default_rule_sets": ["acme-git"],
    "published_rule_sets_only": true
  },
  "servers": {
    "build-box": {"modes": ["gated", "isolated", "none"], "default_mode": "isolated"}
  }
}
```

| Member | Meaning |
|---|---|
| `rule_sets` | Named sets, each `{"allow": [...]}` with up to 256 entries, in the format of [`network.rule_sets`](../reference/network.md#format). At most 64 sets |
| `people.modes` | The modes a person may choose: any of `open`, `isolated`, `gated`, `none`. Absent: any mode the server enforces |
| `people.default_mode` | The mode of a person who names none. Required when `modes` is given, and one of them. Absent: the server's `network.default_profile` |
| `people.default_rule_sets` | The sets of a gated shed that names none. Up to 1,024 resolved entries |
| `people.published_rule_sets_only` | `true`: a person may name only published sets, never an operator or built-in one. Default `false` |
| `servers.<name>` | The `people` object for one server, by the name the account service knows it by. It replaces `people` **whole** for that server |

Every value is read strictly: an unknown member, a repeated one or a `null` makes the account service refuse the document before it stores it, and a server that receives a member it cannot accept whole refuses the pull ([below](#when-a-pull-is-refused)). The service keeps one document and a **revision** that only rises. Clearing the rules stores an empty document under a higher revision; it never goes back to "never published".

## Roll it out in this order

A server that does not yet know about rules (shed before 0.16) is **withheld** the people while a document is published: its list has no people, so their SSH sessions close, their gate credentials are cleared, and only local admins sign in. Their running sheds keep running with the network they have. So upgrade first and publish after.

1. **Upgrade every server** to 0.16 or later. The servers say nothing new and enforce nothing until rules are published ([Upgrading](../upgrades/v0.15-to-v0.16.md#rules-from-the-account-service)).
2. **Check that every live server states version 1** at the account service (its operator's tool lists each server's stated version and revisions). Publishing with a live server that does not state 1 is refused unless the operator confirms.
3. **Publish the document.**
4. **Run `shed users refresh` on each server**, or wait for its next pull. Advise a shorter [`auth.directory.refresh`](../reference/configuration.md#users-from-an-account-service) (15 minutes) on a server whose organization publishes: nothing is pushed to a server faster than its pull.
5. **Check each server**:

   ```bash
   shed users status -s my-server     # Rules: revision 7 in force (accepted 7), 3 sets; this server states version 1
   shed network rules -s my-server    # the sets with their origin, and the People block
   ```

6. **Drain.** A shed that was running before the settings arrived is not stopped, even when its mode is now not allowed. List what is outside:

   ```bash
   shed list -vv -s my-server         # Warning: outside the organization's settings for people: recreate it
   ```

   Stop or recreate each with its owner. A stopped shed stays: it cannot start until it is inside the settings. The rollout is done when no **running** shed is outside.

To take the rules back, clear them at the service (an empty document under a higher revision), then `shed users refresh` on each server. Never remove the document so the service answers "never published": a server that holds rules does not go below them.

## What a person sees

| They do | Result |
|---|---|
| `shed create` with a mode the settings do not allow | `403 NETWORK_MODE_NOT_ALLOWED` |
| `shed create --rules x` with a set the organization did not publish, under `published_rule_sets_only` | `403 NETWORK_RULES_NOT_ALLOWED` |
| `shed create --network gated` with no `--rules` | The organization's `default_rule_sets`; with none and published-only on, `400 NETWORK_RULES_REQUIRED` |
| `shed start` on a shed that is outside the settings | `409 NETWORK_OUTSIDE_SETTINGS`: recreate it |
| `shed create` or `shed start` while the server is unsure | `503 NETWORK_SETTINGS_UNKNOWN` ([below](#when-a-server-is-unsure)) |

The order a create is checked in is [in the reference](../reference/network.md#the-create-order). A person's gated shed has **no audit mode** on a server that has received rules, whatever `network.gate.audit` says. The desktop shows the origin of each set and a warning for a shed outside the settings; see [Network section](../desktop/network.md).

## When a server is unsure

A server that has received published rules does not guess when it cannot tell what they are now. A person's create, start and assign answer `503 NETWORK_SETTINGS_UNKNOWN` when:

- its list of people is not trusted (it has never pulled, or [its trust time ended](user-directory.md#when-the-service-cannot-be-reached)), or
- the last pull's `rules` member was refused and the server has no rules kept: a first document is refused and `rules-refused.json` is written beside the kept copy, so a restart remembers it.

A pull that is refused while the server holds rules changes nothing: the server goes on enforcing the kept rules, as if the pull were late. `shed users status` says which of these it is, and a good pull ends it.

## When a pull is refused

The server refuses the whole `rules` member, never part of it, with a code that `shed users status` shows as `refused (rules_refused:<code>)`. The codes are the contract's: `json`, `member`, `version`, `revision`, `set_name`, `set_count`, `entry_count`, `entry`, `mode`, `default_mode`, `default_rule_sets`. The extra one is `revision`, for a pull whose rules are version 0, absent or at a revision below the one the server accepted: the kept rules stay. A service that publishes only documents its own validator accepted never produces the others.

## If the account service is rolled back

Each server reports on every pull the revision it accepted and the revision every backend has applied. A server whose accepted revision is above the service's stored one gets `503 RULES_SERVER_AHEAD` from the service, keeps its rules for its trust time and shows `refused`. The service's operator lists such servers as "ahead of the service", and republishing the current document stores it under a revision above every live server's. Then run `shed users refresh` on each server. Nothing is done on a server.

The one exception is a revision at the largest the contract allows (2^53-1), which only a broken service can send, so the server can never accept a higher one. This is a recovery step, not routine: **stop the server**, remove `<state_dir>/directory/users.json` (and `rules-refused.json` if present), **start it**, and run `shed users refresh`. The server holds the accepted revision in memory while it runs and reads the files only at start, so removing them under a running server changes nothing.

## Try it with the reference server

The [reference server](../reference/directory-contract.md#the-reference-server) serves a document from `rules.json` in its control directory, checked by the contract's own rules. With the trial set up in [User Directory › Try it with the reference server](user-directory.md#try-it-with-the-reference-server):

```bash
cat > ~/directory-trial/control/rules.json <<'JSON'
{"revision": 1,
 "document": {
   "rule_sets": {"acme": {"allow": [{"host": "acme.example.test"}]}},
   "people": {"modes": ["gated"], "default_mode": "gated",
              "default_rule_sets": ["acme"], "published_rule_sets_only": true}}}
JSON
shed users refresh
shed users status          # Rules: revision 1 in force (accepted 1), 1 set; ...
shed network rules         # acme, origin organization, and the People block
```

Delete the file to see the other side: a server that holds revision 1 refuses a pull with no rules (`refused (rules_refused:revision); revision 1 kept and enforced`).

## Limits

- **Nothing is faster than a pull.** A revoked set or a tightened setting reaches a running shed at the server's next pull, plus the time to re-push. `shed users refresh` pulls now.
- **Firecracker and VZ only.** A cloud shed holds the settings for its mode and nothing else; a cloud gate comes later ([Roadmap](../ROADMAP.md#gated-cloud-sheds)).
- **A re-push can leave a shed closed.** If a gate does not acknowledge, or a Firecracker server's state is too large for the gate, the affected gated sheds are closed (no network) until it does or the set shrinks. A VZ shed whose helper cannot take the new state is put in none's state and retried.
- **A shed-server that is down does not stop its gates.** The gate (Firecracker) and the helpers (VZ) outlive the server and keep enforcing the last state they were given, with no bound on how long.
- **A server whose kept copy cannot be written** installs the list as usual and writes `rules-refused.json` (reason `copy_not_written`) with the revision, so a restart keeps it. If that cannot be written either, an old kept copy that holds published rules is not removed (`Kept copy: stale-on-disk`): a restart keeps its older revision, and brings back its list for what remains of its trust time.
