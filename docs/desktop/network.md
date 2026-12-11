# Network section

Every shed's **details** panel on the Sheds pane has a **Network** section. It shows what the shed can reach and, for a gated shed, what the [gate](../reference/network.md#gated-sheds) refused. It is **read-only**: nothing in it changes a shed's mode or rule sets, which are fixed when the shed is created (`shed create --network gated --rules …`). There is no editor for the rules an account service publishes; they are set at the service ([Rules from the account service](../guides/rules-from-the-account-service.md)). For allowed requests and the full history, use [`shed network log`](../reference/cli.md#shed-network-log).

Every word is decided once in the shared Rust core (`shed-desktop-core`'s `network.rs`) and drawn by the app, so the Linux and macOS apps show the same text. Text a server sends (a host name, a rule-set name, a gate's reason) is cleaned for display: control and format characters are removed, and long values are cut.

## What it shows

| Part | Shown for | Content |
|---|---|---|
| Mode | Every shed, on every backend | The mode (`open`, `isolated`, `gated`, `none`) and one line saying what it means: `No restrictions`; `Internet only: cannot reach the host, the local network or other sheds`; `Only the hosts in its rule sets`; `No outbound network` |
| Rule sets | Gated sheds | Each set by name, marked `built in`, `defined on the server`, `defined on the server, in place of the built-in set`, or `published by the account service`, with its entries: the host, and its ports where it names any (`port 22`, `ports 22, 443`). An empty set says `No entries: it allows nothing.` |
| Warnings | Running sheds that are not open | A closed fence, first: `This shed has no network for now`, with the server's reason code in words (the server's rules are held and this shed's are not vouched for; its link is down until the gate holds its rules; another server on the host holds the network tables' name; the server's rules are not applied and verified yet; the account service's published rules are not applied to this shed yet). An unknown code shows as it is. A stored mode the server does not know: it reaches nothing |
| Warnings | Any shed on a server linked to an account service | `This shed is outside the organisation's settings now in force: recreate it.` The shed runs as launched; the [settings](../reference/network.md#what-a-person-is-held-to) are the account service's, and recreating it is the way in |
| Warnings | Gated sheds | A rule set the server no longer has (it gives the shed nothing); a shed whose sets cannot be used (it reaches nothing); `A host in this shed's rule sets needs the gate to inspect its traffic and the shed has no certificate authority yet: that host is refused until the shed restarts.` (the CA is missing, [Network](../reference/network.md#a-change-reaches-running-sheds)); `Audit is on: every public host is allowed and recorded.`; and the gate's state when it is not `loaded`: the shed is closed, with the reason |
| Recent refusals | Gated sheds | What the gate refused for this shed, newest first |

A VZ or cloud shed shows its mode, since only a Firecracker shed can be gated. A shed whose record has no creation time yet shows `This shed's creation time is not known yet, so its network is not read.`

## Recent refusals

Each row is one destination, port and reason:

| Column | Meaning |
|---|---|
| Time | When it was last refused |
| Target | The host asked for, or the address when the decision names no host. A decision that named neither (a TLS connection with no server name) shows `no name given` |
| Port | The port, or `DNS lookup` for a name lookup |
| Reason | Plain words: `not in a rule set`, `private address`, `no server name`, `not a valid host name`, `address not looked up for an allowed host`, `could not reach the destination`, `too many connections`, and so on, one per [gate reason](../reference/network.md#the-audit-log-and-shed-network-log). A reason a newer gate adds shows as `other reason (code)` |
| Count | How many times the same host, port and reason were refused among the lines read. Repeats are folded into one row with the latest time |

At most the newest 50 refusals are read, and a list that reached the limit says `The newest 50 refusals.` An empty list says `Nothing refused`; when the server's read stopped before the start of its log, it says `No refusals in what was read` and notes that older refusals were not read. With audit on, the rows are what **would have been** refused (the shed was allowed), and each is labelled `would have been refused`.

## When it refreshes

The section reads when it opens. For a gated shed it reads again **every five seconds while it is on screen** and the window is shown, status first (so a gate that went down, or audit turned on, shows at the next refresh) and then the refusals; a shed that starts or stops is read at once. No stream is held open, one refresh runs at a time, and nothing is read after the shed is gone. A refusal made in a live gated shed shows within about ten seconds.

Both reads are pinned to the shed's incarnation (its creation time), so a shed deleted and created again under the same name starts with none of the old one's refusals, and a read of a shed that is gone says `This shed is gone.` If the server is at its bound for log reads, the section keeps what it shows and asks again at the next refresh.

## Published rules

On a server linked to an account service that publishes rules, the section shows each set with where it came from, so a set the organization published reads `published by the account service`. A shed outside the organization's settings and a running shed whose rules now need a CA it does not have show the warnings above. A server that sends none of these members (an older one, or one with nothing published) shows the section as before.

## An older server

A server that does not advertise the `network_rules` [feature](../reference/api.md#get-apiinfo) has neither network route. The section then shows the **mode only**, taken from the shed's record, with no rule sets, warnings or refusals.

## IPC

The section is read through two IPC ops, [`network.show` and `network.refusals`](ipc.md#source-and-delivery-ops), and its rendered state through the debug-only `shed_network.dump`, which the harness uses to assert the window rather than the backend's view. See [Test automation](test-automation.md).
