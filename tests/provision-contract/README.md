# The provision contract

What a shed-server and a person's credential source promise each other
when a shed is created or provisioned: the request the server sends, the
answer the source returns and the rules it must meet, the two transports
(a machine source's stream, and one HTTPS call to a hosted source: the
account service), and the per-shed record of what was delivered. Versioned,
public, and tested from both sides. One version is in force: version 3
(gate credentials; the hosted source in section 3b and
`v3/fixtures/hosted/`, and a machine source's stream, which names version 3
or is refused). **This folder is the source of truth.**
Any implementation of either side copies it from here.

```
v3/CONTRACT.md                  the document (complete by itself, but for the directory contract's token)
v3/MANIFEST.sha256              every file of v3/ but itself, with its SHA-256
v3/fixtures/answers/accept/     answers a server accepts
v3/fixtures/answers/refuse/     answers a server refuses, one rule each
v3/fixtures/requests/           requests, as a server sends them
v3/fixtures/records/accept/     per-shed records, one per main outcome and kind of source
v3/fixtures/records/refuse/     documents that are not records, one rule each
v3/fixtures/stream/             delivery streams, for a machine source to be tested against
v3/fixtures/hosted/exchanges/   what a hosted source answers (in the directory contract's world)
v3/fixtures/hosted/replies/     token and call replies a server must classify
```

## Rules for this folder

- **Files change only by a reviewed pull request.** A changed fixture is a
  contract change: say so in the pull request and read its diff in review.
- **A version is a folder.** Version 3 replaced versions 1 and 2 (both
  gone, with the code that spoke them). A new version goes in a folder
  beside `v3/`, and `v3/` stays byte for byte as it was.
- **Public.** Nothing here names a host but `*.example.test` and
  `127.0.0.1`, or an address but `@example.test`. Every key, token and value
  is made up for these fixtures and is not a credential.
- Each version's `MANIFEST.sha256` lists every file of its folder but
  itself, sorted by path.
  A file it does not list is not part of the contract and must not be
  there.

## How shed holds itself to it

These are Go tests, not a pytest suite:

- `go test ./internal/delivery/` checks the manifest against the files (an
  added, removed or changed file without its manifest line fails), runs
  every answer fixture through the server's validation against the request
  it names and checks the rule each refuse fixture is refused by, decodes
  every request, record and stream fixture, refuses every record refuse
  fixture under its rule, checks that the lists `CONTRACT.md` gives (rule
  names, record rule names, problem codes, error codes, states, reasons,
  outcomes, item results) are the ones the code knows, and checks that
  this folder names no host or address outside `example.test` and
  `127.0.0.1`.
- `go test ./internal/delivery/refsource/` drives the reference source
  against a fake server built from the stream transcripts.
- `go test ./internal/delivery/` also holds the `hosted/`
  fixtures to their language, and `go test ./internal/directory/` plays
  every reply of `v3/fixtures/hosted/replies/` at the server's hosted
  client and classifies it.
- `go test ./internal/directory/refserver/` runs every hosted exchange of
  `v3/` against the reference account service (`make directory-ref`), which
  can also be told to send every call reply of `hosted/replies/` (its
  control file `deliveries.json`). It takes requests of version 3 and answers
  in version 3.
- `cargo test -p shed-provision` (in `crates/`) holds the Rust side to the
  same fixtures, rule for rule.
- `UPDATE_CONTRACT=1 go test ./internal/delivery/ -run 'Manifest|Corpus'`
  rewrites the manifests. Read the diff.

The reference source, `shed-provision-ref` (`make provision-ref`, built into
`bin/test/`, in no release), is a machine source that answers from canned
items (and, on version 3, canned gate credentials) or sends any refuse
fixture, in version 3 (or, told to, another version number in the answer); the transport tests and the integration
suite use it as the fake machine.

## Copying it into another implementation

1. Copy `v3/` whole, from a shed commit, without changing a byte:

   ```bash
   git -C <shed checkout> rev-parse HEAD     # the commit you copy from
   rm -rf <dest>/v3
   cp -R <shed checkout>/tests/provision-contract/v3 <dest>/v3
   ```

2. Check the copy is whole: `cd <dest>/v3 && sha256sum -c MANIFEST.sha256`
   must print `OK` for every file. Make your own test suite run the same
   check, so an edited fixture fails it.
3. Record beside it the shed commit and the date, and that the files are
   not edited there: a change is a pull request here first, then copied
   again.
4. Copy again whenever the folder changes here (the manifest's diff shows what
   moved). A hosted source also copies the directory contract's `v1/`,
   whose world and test keys the hosted exchanges run in.

A server implementation runs every answer fixture through its validation
and compares the result and, for a refusal, the rule and the status. A
machine source reads every request fixture, reads every stream transcript
as a stream, and builds only answers the accept fixtures' rules allow. A
hosted source runs every exchange of `hosted/exchanges/`; a server
classifies every reply of `hosted/replies/`.
