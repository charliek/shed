# The provision contract

The provision contract is what shed-server and a person's credential source promise each other: the request the server sends, the answer a source returns, the rules every item must meet, the transport, and the record the server keeps. It is a versioned folder in this repository, and that folder is the **source of truth**: `tests/provision-contract/v2/` for a machine source that marks nothing, and `tests/provision-contract/v3/` beside it for the hosted source and every machine source that marks a [gate credential](delivery.md#gate-credentials). This page is a pointer and a summary, not a copy.

| File | Holds |
|---|---|
| `CONTRACT.md` | the conventions, the documents, the rules, the transport and the record |
| `MANIFEST.sha256` | a checksum of every file in the folder |
| fixtures | answers (accept and refuse), requests, records, stream transcripts, and the hosted source's exchanges and replies |

## Rules for changing it

- A file changes only by a reviewed pull request. A changed fixture is a contract change.
- A breaking change is a new version: version 2 replaced version 1. Version 3 does not replace version 2 here: the two sit side by side, so a mixed fleet keeps working. The contract has no optional growth within a version: an unknown member refuses a document.
- `UPDATE_CONTRACT=1 go test ./internal/delivery/ -run Manifest` rewrites the manifest after an intended change.

## A second implementation

A source or a server written elsewhere copies `v2/` (and `v3/` if it speaks it) whole from a shed commit and holds itself to every fixture. The Go tests in `internal/delivery` and the Rust test in `shed-provision` read the same folder, which is how the two sides stay in step. `make provision-ref` builds the in-tree reference source into `bin/test/` (in no release): it connects as a machine, holds the request stream and answers from canned items, and can stay silent, answer late or twice, or send any refuse fixture.

## Version 2 at a glance

Every request and answer carries `"version": 2`. Version 2 adds the hosted source, the reasons `create`, `provision`, `start` and `refresh` (shed-server sends the first two; on a [v3](#version-3) stream it also sends the other two, for gate credentials' values only), the problem codes `timed_out` and `expired`, and a `kind` in the record's `last.source`. The contract's text is the authority; this table is the part a reader usually wants, the failure reasons a record may hold and what each means on the two transports:

| Reason | Machine source | Hosted source |
|---|---|---|
| `source_offline` | the bound machine was not connected | the service could not be reached, or answered `429` or `5xx` |
| `source_timeout` | no answer by the deadline | the same, and `410 DEADLINE_PASSED` |
| `source_disconnected` | the stream ended before an answer | the reply ended before it was complete |
| `source_refused` | never | the service refused the server or its request (section 3b) |
| `answer_refused` | the answer broke a rule | the same; also a `200` whose body is not an answer, is over 6 MiB (`body_too_large`), or contains the token or assertion the server presented (rule `echoes_credential`) |

`last.source` is `{kind, machine_id, machine_name}`. `kind` is `machine` or `service` and is always present; the two machine members are present exactly when `kind` is `machine`. A record may name a `service` source on `source_refused`; `not_applicable` also covers a service with no source for this person on this server, and a service that does not let this server ask. A version 2 server reads a record written by v0.11 (no `kind`) as a machine source.

## Version 3

Version 3 is version 2 with one addition and a few rules. The hosted source speaks v3 (section 3b of v3: its `create`, `provision`, `start` and `refresh` requests), and a v2 machine source keeps working, with no gate credentials. Every v3 request and answer carries `"version": 3`.

| Change | What it is |
|---|---|
| The `gate` member | An answer may carry a top-level `gate`: a list of at most 64 `{name, value, rules}`, each rule `{host, header, scheme, username?}`. See [Gate credentials](delivery.md#gate-credentials) |
| New refusal rules | The `gate_` family, all `422`: `gate_too_many_credentials`, `gate_bad_name`, `gate_value_invalid`, `gate_no_rules`, `gate_too_many_rules`, `gate_bad_host`, `gate_bad_header`, `gate_refused_header`, `gate_bad_scheme`, `gate_bad_username`, `gate_duplicate_name`, `gate_duplicate_value`, `gate_nested_value` and `gate_value_in_item` |
| Substitution | The server replaces each gate value in an item with the credential's placeholder in one pass, then refuses the whole answer if the value is left anywhere but in the gate credential's `value` (`gate_value_in_item`). The size rules are checked again after the substitution |
| The reasons `start` and `refresh` | Sent by the server on a v3 stream, for the values of gate credentials only: the answer's items and problems are dropped unwritten |
| Negotiation | The stream's `GET` carries `X-Shed-Delivery-Versions: 2,3`; the `200` of a v3 stream carries `X-Shed-Delivery-Version: 3` |
| The record | Unchanged in shape. Its `last.failure.rule` may name a `gate_` rule (the rule vocabulary grows, nothing else) |

**Checks, in order.** On a v2 request, `gate` is an unknown member. `unsupported_version` is judged against the **request's** version, so an answer that claims 3 to a v2 request is refused, and so is one that claims 2 to a v3 request. At the top level `gate_too_many_credentials` comes after the counts of items and problems. After the items, the rules across items and the problems come the `gate_` rules, credential by credential (name, value, the count of rules, then each rule's `host`, `header`, `scheme` and `username`), then across credentials, each a full pass (`gate_duplicate_name`, then `gate_duplicate_value`, then `gate_nested_value`), then the substitution and v2's size rules again (`file_too_large`, `value_too_long`, `total_too_large`, `env_too_large`), and the leftover rule, `gate_value_in_item`, last. A refusal names the rule and the place, never a value. A record of a refused answer holds the rule in `last.failure.rule`, so a reader that checks rule names strictly must know the `gate_` family.

**Substitution.** The server reads each file's decoded content and each env item's value once, left to right. Where a gate value starts, it writes that credential's placeholder and reads on after the value; every other byte stays. Occurrences that share a byte with another are refused (two values overlapping, or one overlapping itself), and so are two values starting at the same byte (`gate_nested_value`), so the result never depends on the order of the credentials. A placeholder is `shedgate_` and 32 characters of `[a-z2-7]`.

**The leftover rule.** After the substitution the answer is refused (`gate_value_in_item`) if any value is still in it. A value counts as present when it occurs, in any of its forms, in any view of a place:

| | |
|---|---|
| Views | the text as it is; with `%XX` escapes undone once; with JSON `\uXXXX` and `\/` escapes undone once |
| Forms | as written; standard and URL-safe base64 without padding at the three alignments (whole 3-byte groups starting at its byte 0, 1 or 2); hex in lower case and in upper case |
| Places, in order | the answer's `id`; each item's and problem's members in the order given (a file's `content` both as its decoded bytes and as the text the answer carried); then each gate credential's `name` and each rule's `host`, `header`, `scheme` and `username` |

A placeholder is read as `shedgate_` followed by one byte that is in no value, so neither its random characters nor its fixed part can hide a value: a value completed by the fixed `shedgate_` is refused. A substituted text also holds a value when an occurrence shared a byte with another occurrence (the substitution would leave the rest of one). The leftover rule is a guard against copies a cooperative source makes by mistake, not a proof and not a defence against a source that wants a value in the guest; see [Limits](../guides/credentials-at-the-gate.md#limits).

**The gate member is the shed's whole set.** An accepted `create` or `provision` answer replaces the shed's gate credentials: one missing from it is gone, and an answer with none (or a v2 answer) leaves the shed none. A `start` or `refresh` answer changes no name and no placeholder: it only gives values to the names the shed has.

**The stream header.** Exactly one `X-Shed-Delivery-Versions` header whose value is a comma list of numbers (1 to 3 digits, no leading zero, no spaces, none repeated, at most 16, at most 64 bytes) that includes `3` makes the stream v3. Anything else, including no header, an empty, malformed or repeated one, and a list without `3`, is v2, and the response then carries only the three headers of v2. A source treats a stream as v3 only when the `200` carries `X-Shed-Delivery-Version: 3`, and answers each request in the version the request body states, which is the authority.

**A v2 request.** A source that speaks v3 and receives a v2 request (an older server) must leave out every item and problem that holds a value it would have marked for the gate, in any view or form the leftover rule names, and report a `missing_input` problem in its place. It never sends such a value on v2.

**The fixtures.** `v3/fixtures/` has `answers/` (accept and refuse), `requests/`, `records/` and `stream/` (transcripts, with the negotiation and the version of each request). `hosted/` has the hosted source's exchanges and replies. An answer fixture may carry `placeholders`, the placeholders the shed already has; its verdict never depends on which.

## The two transports

| | Machine source | Hosted source |
|---|---|---|
| What it is | a program on the person's machine | the account service |
| How the server reaches it | the source holds a stream open to the server | the server makes one HTTPS call per request |
| Section | 3a | 3b |
| Credentials | the machine's certificate and id | a bearer token for the scope `deliveries:request`, obtained as the [directory contract](directory-contract.md) describes, by a separate token request |
| Call | `GET /api/delivery/requests`, `POST /api/delivery/requests/{id}` | `POST <issuer>/v1/deliveries` |
| Deadline | the request's `deadline` | the same, covering the token request, one retry after a `401`, the call and reading the reply |

The server compares only the `code` of a hosted error. The text of an error, a token error description, a redirect target or an unparseable body is classified and dropped: it reaches no log, record, audit row or API response.

## Transport summary

A source is a **machine source**, a program on one of the person's machines that holds a stream open to the server (below), or a **hosted source**, the account service, which the server calls once per request (the contract's section 3b).

| Route | Purpose |
|---|---|
| `GET /api/delivery/requests` | The source's server-sent event stream. The `200` carries `X-Shed-Delivery-Stream`. Each `request` event is one request. A keepalive comment arrives every 15 s. |
| `POST /api/delivery/requests/{id}` | The answer, with the stream's id in `X-Shed-Delivery-Stream`. `204` when accepted. |

These two routes are the machine source's. Both need the credentials scope and the machine headers `X-Shed-Machine-Id` and `X-Shed-Machine-Name`, and both are refused for service clients and script keys. Only the user's bound machine is served. A request is bound to the user, the binding, the machine, the certificate, the one stream and the shed's id; an answer from anything else is `not_stream_owner`.

The contract's own error codes are lower case: `unknown_request`, `already_answered`, `deadline_passed`, `not_stream_owner` and `answer_refused` (with the broken `rule`). When a stream ends, its pending requests fail at once with `source_disconnected` and are not replayed.

See [Credential delivery](delivery.md) for what the server does with an accepted answer, and [Security](security.md) for the trade this makes.
