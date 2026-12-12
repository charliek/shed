/* The Credentials view's view-model (`src/lib/credentials.ts`, plan 040 §3.9), on
 * node's own test runner — the `sources.test.mjs` arrangement. The forms are drawn from
 * `fixtures/describe.json`, which a Tauri crate test holds equal to `delivery.describe`. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  CHECK_PLAN_READING,
  doneBusy,
  isBusy,
  baseStored,
  checkBackendFor,
  RECENT_POLL_MS,
  serverBackend,
  MAX_REPO_NAME_BYTES,
  MAX_URL_BYTES,
  readCheckPlan,
  requestRepo,
  samePlan,
  stripUserinfo,
  COMMAND_KEPT,
  EMPTY_CHECK,
  checkErrorText,
  configErrorText,
  checkAt,
  checkNote,
  checkNotRun,
  checkRequest,
  checkRuns,
  checkRunRevisions,
  formStillCurrent,
  formable,
  own,
  rustTrim,
  shownDescriptors,
  anyPending,
  choiceOptions,
  onlyMatches,
  pluginsUnsafeText,
  PLUGINS_UNSAFE,
  repoOwnerName,
  selectOptions,
  setRevision,
  sameRuns,
  stopConfirmedAs,
  stopFoundMachine,
  stopOutcome,
  stopUnverifiedText,
  checkResult,
  configFromDraft,
  draftFromConfig,
  edit,
  entryLabel,
  entryOptions,
  fieldControl,
  formatSize,
  machineFields,
  missing,
  onlyOf,
  outcomeText,
  pausedErrorText,
  readDescriptors,
  recentRows,
  redactedConfig,
  refusalCode,
  refusalText,
  rowErrorText,
  saveLabel,
  scopeOf,
  scopeWords,
  serverTicks,
  switched,
  whatView,
  whenText,
  whereRowOf,
  whereRowOfMove,
  whereStatusOf,
  whereView,
  streamText,
  VERSION_UNSUPPORTED_ELSEWHERE,
  VERSION_UNSUPPORTED_TEXT,
} from "../dist-test/credentials.js";

const DESCS = readDescriptors(JSON.parse(readFileSync(new URL("./fixtures/describe.json", import.meta.url), "utf8")));
const D = Object.fromEntries(DESCS.map((d) => [d.name, d]));
const ME = { id: "0".repeat(32), name: "laptop" };
const DESK = { id: "f".repeat(32), name: "desk" };

/* ---- 1. Where ---------------------------------------------------------------- */

const listRow = (server, kind, extra = {}) => ({
  server, kind, machine: null, connected: false, url: null, state: null, stream: null,
  paused: false, busy: false, unreachable: false, error: null, error_message: null, ...extra,
});

test("every kind of sources.list row reads, and says who answers", () => {
  const st = whereStatusOf({
    servers: [
      listRow("here", "this_machine", { machine: ME, connected: true, stream: { state: "connected" } }),
      listRow("desk", "other_machine", { machine: { id: DESK.id, name: "desk‮\u0007x" } }),
      listRow("account", "service", { url: "https://accounts.example.test" }),
      listRow("paused", "service", { url: "https://accounts.example.test", state: "not_delivering" }),
      listRow("fresh", "nobody"),
      listRow("stopped", "nobody", { paused: true }),
      listRow("old", "unsupported"),
      listRow("locked", "unknown", { error: "forbidden", error_message: "SERVER TEXT" }),
      { kind: "nobody" },
    ],
    this_machine: ME,
    this_machine_error: null,
    paused_error: null,
  });
  assert.equal(st.rows.length, 8, "a row with no server is dropped");
  const v = Object.fromEntries(st.rows.map((r) => [r.host, whereView(r, { moving: false, canUse: !r.this_machine, refusal: null })]));
  assert.equal(v.here.who, "This machine answers here");
  assert.equal(v.here.detail, "connected");
  assert.deepEqual(v.here.actions[0], { id: "unbind", label: "Stop answering from here", enabled: true });
  assert.equal(v.desk.who, "Another machine answers here:");
  assert.equal(v.desk.name, "deskx", "a name from elsewhere is cleaned");
  assert.deepEqual(v.desk.actions[0], { id: "use", label: "Answer from here", enabled: true });
  assert.equal(v.account.who, "The account service answers here");
  assert.equal(v.account.url, "https://accounts.example.test");
  assert.deepEqual(v.account.actions, [], "no action where the account service answers");
  assert.equal(v.account.notDelivering, false);
  assert.equal(v.paused.notDelivering, true);
  assert.equal(v.paused.detail, "It is not delivering to this server.");
  assert.equal(v.fresh.who, "Nobody answers here");
  assert.equal(v.stopped.detail, "This machine stopped answering here.");
  assert.deepEqual(v.old.actions, []);
  assert.equal(v.locked.kind, "unknown");
  assert.equal(v.locked.error, "The server does not let this client see who answers.");
  assert.equal(JSON.stringify(v).includes("SERVER TEXT"), false, "never the server's words");
});

test("a row kept while the server cannot say, and a move or stop in flight", () => {
  const r = whereRowOf(listRow("a", "other_machine", { machine: DESK }));
  const gone = whereView({ ...r, unreachable: true }, { moving: false, canUse: true, refusal: null });
  assert.equal(gone.detail, "not connected · cannot reach the server");
  assert.equal(gone.name, "desk");
  const busy = whereView({ ...r, busy: true }, { moving: false, canUse: true, refusal: null });
  assert.equal(busy.retrying, true);
  const moving = whereView({ ...r, kind: "this_machine", this_machine: true }, { moving: true, canUse: false, refusal: null });
  assert.deepEqual(moving.actions[0], { id: "unbind", label: "Switching…", enabled: false });
  const stopping = whereView({ ...r, kind: "nobody", this_machine: false, source: null, paused: true },
    { moving: true, canUse: false, refusal: null });
  assert.deepEqual(stopping.actions[0], { id: "use", label: "Stopping…", enabled: false });
  const noIdentity = whereView(r, { moving: false, canUse: false, refusal: null });
  assert.equal(noIdentity.actions[0].enabled, false);
  const refused = whereView(r, { moving: false, canUse: true, refusal: "no" });
  assert.equal(refused.error, "no");
});

test("a stream with no delivery version in common says which side to upgrade", () => {
  const row = whereRowOf(listRow("old", "this_machine", {
    machine: ME, stream: { state: "offline", last_error: "version_unsupported" },
  }));
  const v = whereView(row, { moving: false, canUse: false, refusal: null });
  assert.equal(v.detail, VERSION_UNSUPPORTED_TEXT);
  assert.match(v.detail, /upgrade the shed server if it is older than v0\.15/);
  assert.match(v.detail, /otherwise upgrade this app/);
  assert.notEqual(v.detail, streamText("offline", "bad_status"), "not the generic offline words");
  assert.equal(streamText("offline", "bad_status"), "not connected (bad status)");
});

test("the version words show on every kind of row, not only this machine's", () => {
  const view = (kind, extra, stream) => whereView(
    whereRowOf(listRow("s", kind, { stream, ...extra })),
    { moving: false, canUse: true, refusal: null });
  const refused = { state: "offline", last_error: "version_unsupported" };
  const Elsewhere = VERSION_UNSUPPORTED_ELSEWHERE[0].toUpperCase() + VERSION_UNSUPPORTED_ELSEWHERE.slice(1);
  // Sol [4]: a 426 before any binding; the row is nobody's, and must not promise that
  // this machine answers once it connects.
  const nobody = view("nobody", {}, refused);
  assert.equal(nobody.who, "Nobody answers here");
  assert.equal(nobody.detail, Elsewhere);
  assert.match(nobody.detail, /upgrade the shed server if it is older than v0\.15; otherwise upgrade this app/);
  // A 426 while being presented settles the stream in `service`: still said.
  const service = view("service", { url: "https://accounts.example.test" },
    { state: "service", last_error: "version_unsupported" });
  assert.equal(service.detail, Elsewhere);
  const notDelivering = view("service", { url: "https://accounts.example.test", state: "not_delivering" },
    { state: "service", last_error: "version_unsupported" });
  assert.equal(notDelivering.detail, `It is not delivering to this server. · ${VERSION_UNSUPPORTED_ELSEWHERE}`);
  // Another machine answers: its state stays, this machine's is added.
  const other = view("other_machine", { machine: DESK, connected: true }, refused);
  assert.equal(other.detail, `connected · ${VERSION_UNSUPPORTED_ELSEWHERE}`);
  // A server older than sources (and older than v0.15): the upgrade is the server's.
  assert.equal(view("unsupported", {}, refused).detail, Elsewhere);
  // This machine's own row, settled in `service` by the 426, says it too.
  const mine = view("this_machine", { machine: ME },
    { state: "service", last_error: "version_unsupported" });
  assert.equal(mine.detail, VERSION_UNSUPPORTED_TEXT);
  // Not once connected, nor while stopped, nor for another error.
  assert.equal(view("nobody", {}, { state: "connected", last_error: "version_unsupported" }).detail,
    "The first of your machines to connect answers.");
  assert.equal(view("other_machine", { machine: DESK, connected: true },
    { state: "stopped", last_error: "version_unsupported" }).detail, "connected");
  assert.equal(view("nobody", {}, { state: "offline", last_error: "bad_status" }).detail,
    "The first of your machines to connect answers.");
});

test("a pause shows on every kind of row, and an unreachable server has its own", () => {
  const other = whereRowOf(listRow("a", "other_machine", { machine: DESK, connected: true, paused: true }));
  const v = whereView(other, { moving: false, canUse: true, refusal: null });
  assert.equal(v.paused, true);
  assert.equal(v.detail, "connected · this machine stopped answering here");
  const svc = whereView(whereRowOf(listRow("s", "service", { url: "https://x.example.test", paused: true })),
    { moving: false, canUse: true, refusal: null });
  assert.equal(svc.detail, "This machine stopped answering here.");
  const nobody = whereView(whereRowOf(listRow("n", "nobody", { paused: true })), { moving: false, canUse: true, refusal: null });
  assert.equal(nobody.detail, "This machine stopped answering here.", "said once");
  const off = whereRowOf(listRow("o", "unknown", { unreachable: true, error: "unreachable" }));
  const u = whereView(off, { moving: false, canUse: true, refusal: null });
  assert.equal(u.who, "This server cannot be reached");
  assert.equal(u.detail, "Nothing is known of it yet.");
  assert.deepEqual(serverTicks([off], null), ["o"], "its scope tick is offered");
});

test("an uncertain stop can be undone from the view; an unreachable server offers nothing", () => {
  const bound = whereRowOf(listRow("a", "this_machine", { machine: ME, paused: true }));
  const v = whereView(bound, { moving: false, canUse: true, refusal: null });
  assert.deepEqual(v.actions.map((a) => [a.id, a.label, a.enabled]),
    [["use", "Answer from here", true], ["unbind", "Stop answering from here", true]]);
  // Another machine answers, this one not stopped there: Answer from here, and a
  // stop that only pauses this machine; once paused, only Answer from here.
  const desk = whereRowOf(listRow("d", "other_machine", { machine: DESK }));
  assert.deepEqual(whereView(desk, { moving: false, canUse: true, refusal: null }).actions.map((a) => a.id),
    ["use", "unbind"]);
  assert.deepEqual(whereView({ ...desk, paused: true }, { moving: false, canUse: true, refusal: null })
    .actions.map((a) => a.id), ["use"]);
  // Negative control: answering here, not paused, offers only the stop.
  const live = whereView(whereRowOf(listRow("a", "this_machine", { machine: ME })), { moving: false, canUse: false, refusal: null });
  assert.deepEqual(live.actions.map((a) => a.id), ["unbind"]);
  const gone = whereView({ ...whereRowOf(listRow("d", "other_machine", { machine: DESK })), unreachable: true },
    { moving: false, canUse: true, refusal: null });
  assert.deepEqual(gone.actions, []);
});

test("a shed config that cannot be read keeps the rows it last listed, and says so", () => {
  const st = whereStatusOf({ servers: [listRow("a", "nobody")], this_machine: ME, config_error: "unreadable" });
  assert.equal(st.config_error, "unreadable");
  assert.equal(st.rows.length, 1, "the last servers, never dropped");
  assert.match(configErrorText(st.config_error), /cannot be read, so these are the servers it last listed/);
  assert.match(refusalText("config_unreadable", "a", "use"), /cannot be read/);
  // Negative control: a config read fine says nothing.
  assert.equal(configErrorText(whereStatusOf({ servers: [], this_machine: ME }).config_error), null);
});

test("a pause file that cannot be written is not one that cannot be read", () => {
  assert.equal(pausedErrorText(null), null);
  const write = pausedErrorText("write_failed");
  assert.match(write, /could not be saved/);
  assert.match(write, /answers wherever it has not stopped/);
  assert.doesNotMatch(write, /answers on none/);
  // Negative control: a load failure still says every server is paused.
  for (const e of ["unreadable", "unparseable", "unknown_version"]) {
    assert.match(pausedErrorText(e), /answers on none of them/, e);
  }
});

test("an unconfirmed stop is fixed words, and says whether the unbind was sent", () => {
  assert.equal(stopUnverifiedText("mock"),
    "mock's answer could not be confirmed, so nothing was sent; this machine stays stopped there. Try again.");
  assert.equal(stopUnverifiedText("mock", true),
    "The stop was sent to mock, but its binding could not be read back; this machine stays stopped there. Try again.");
  // What each answer of `source.unbind` says happened.
  assert.equal(stopOutcome({ unbound: true, verified: true }), "confirmed");
  assert.equal(stopOutcome({ unbound: false, verified: true }), "confirmed", "nobody was bound");
  assert.equal(stopOutcome({ unbound: true, verified: false }), "sent_unconfirmed", "sent, not read back");
  assert.equal(stopOutcome({ unbound: false, verified: false, unverified: true }), "unsent");
  assert.equal(stopOutcome({ unbound: false, verified: false, another_machine_answers: true }), "another_machine");
});

test("the view offers Stop wherever an unconfirmed stop can be tried again", () => {
  // Every row kind a machine can answer on, paused after an unconfirmed stop.
  for (const [kind, extra] of [["other_machine", { machine: DESK }], ["nobody", {}], ["unknown", {}],
    ["this_machine", { machine: ME }]]) {
    const r = { ...whereRowOf(listRow("x", kind, extra)), paused: true };
    const ids = whereView(r, { moving: false, canUse: true, refusal: null, stopUnverified: true }).actions.map((a) => a.id);
    assert.ok(ids.includes("unbind"), kind);
  }
  // Not where nothing can be done.
  for (const [kind, extra] of [["service", { url: "https://x.example.test" }], ["unsupported", {}]]) {
    const r = whereRowOf(listRow("x", kind, extra));
    assert.deepEqual(whereView(r, { moving: false, canUse: true, refusal: null, stopUnverified: true }).actions, [], kind);
  }
});

test("an unconfirmed stop of another machine's row offers Stop again", () => {
  const desk = { ...whereRowOf(listRow("d", "other_machine", { machine: DESK })), paused: true };
  const ids = (o) => whereView(desk, { moving: false, canUse: true, refusal: null, ...o }).actions.map((a) => a.id);
  assert.deepEqual(ids({ stopUnverified: true }), ["use", "unbind"]);
  assert.deepEqual(ids({}), ["use"], "a confirmed pause hides it");
});

test("a move's answer is this machine's row", () => {
  const row = whereRowOfMove({ host: "a", supported: true, source: ME, this_machine: true, connected: false }, "a");
  assert.equal(row.kind, "this_machine");
  assert.equal(whereView(row, { moving: false, canUse: false, refusal: null }).detail, "not connected yet");
});

test("refusals are fixed words by code, never the server's", () => {
  assert.equal(refusalCode({ code: "forbidden", message: "SERVER TEXT" }), "forbidden");
  assert.equal(refusalCode("a string"), "action_failed");
  assert.equal(refusalText("forbidden", "mock", "use"), "mock does not let this client change its credential source.");
  assert.match(refusalText("source_is_service", "mock", "unbind"), /account service answers for you on mock/);
  assert.match(refusalText("rebound", "mock", "unbind"), /stays stopped here/);
  assert.match(refusalText("source_moved", "mock", "unbind"), /Another machine took over .* on mock; nothing was cleared/);
  assert.match(refusalText("moved_after_unbind", "mock", "unbind"), /cleared this machine, then another machine took over/);
  assert.doesNotMatch(refusalText("moved_after_unbind", "mock", "unbind"), /nothing was cleared/);
  assert.match(refusalText("anything else", "mock", "use"), /could not confirm the move/);
  assert.match(refusalText("anything else", "mock", "unbind"), /could not confirm the stop/);
  for (const c of ["unreachable", "busy", "unauthorized", "forbidden", "source_is_service", "refused", "x"]) {
    assert.ok(rowErrorText(c).length > 0, c);
  }
});

/* ---- 2. What ----------------------------------------------------------------- */

test("the descriptors read, and each machine field has its control", () => {
  assert.deepEqual(DESCS.map((d) => d.name), ["ssh-key", "github", "api-keys", "envsecrets-login", "files"]);
  const ctl = (p) => Object.fromEntries(machineFields(D[p]).map((f) => [f.key, fieldControl(f)]));
  assert.deepEqual(ctl("ssh-key"), { key_file: "text", sign_commits: "switch" });
  assert.deepEqual(ctl("envsecrets-login"), { passphrase_file: "text", passphrase_command: "command" });
  assert.deepEqual(ctl("github"), { gh: "text", at_gate: "switch" });
  assert.deepEqual(ctl("api-keys"), { craze_providers: "switch", env_files: "list", gate: "entries" });
  assert.deepEqual(ctl("files"), { file: "entries" });
});

// Every config a valid delivery.toml can hold, as `delivery.settings` shows it, saved
// back unchanged.
const ROUND_TRIPS = [
  ["ssh-key", { enabled: true, key_file: "~/.ssh/id_ed25519", sign_commits: false,
    only: { servers: ["mock"], repos: ["example/*"] } }],
  ["ssh-key", { enabled: false, key_file: " ~/.ssh/with space ", sign_commits: true }],
  ["github", { enabled: true, gh: "/opt/gh, the program", at_gate: false }],
  ["github", { enabled: true, at_gate: true }],
  ["api-keys", { enabled: false, craze_providers: true,
    env_files: ["~/keys,work.env", "~/a b.env", "~/x\ny.env"], gate: [] }],
  ["api-keys", { enabled: true, craze_providers: false, env_files: ["~/k.env"], gate: [
    { variable: "ANTHROPIC_API_KEY" },
    { variable: "EXAMPLE_API_KEY", host: "api.example.test", header: "Authorization", scheme: "basic" },
  ] }],
  ["envsecrets-login", { enabled: true, passphrase_file: "~/p", passphrase_command: COMMAND_KEPT }],
  ["files", { enabled: true, file: [
    { from: "~/.npmrc", to: ".npmrc", base: "home" },
    { from: "~/w,1.env", to: ".env", base: "project", mode: "0400",
      only: { servers: ["b"], backends: ["vz"], repos: ["example/w"] } },
  ], only: { backends: ["vz", "remote"] } }],
];

test("an unchanged draft saves back exactly what it was read from", () => {
  for (const [p, cfg] of ROUND_TRIPS) {
    assert.deepEqual(configFromDraft(D[p], draftFromConfig(D[p], cfg), cfg.enabled), cfg, p);
  }
});

test("scope: every server writes no servers, the ticks write exactly the ticked", () => {
  const ticks = ["mock", "mock2", "lab"];
  let d = draftFromConfig(D.github, { enabled: true, gh: "gh" });
  assert.equal(d.scope.every, true);
  assert.equal("only" in configFromDraft(D.github, d, true, ticks), false, "every server: no only");
  d = edit.server(d, null, "lab", true);
  d = edit.server(d, null, "mock", true);
  assert.deepEqual(configFromDraft(D.github, d, true, ticks).only, { servers: ["mock", "lab"] }, "in tick order");
  d = edit.server(d, null, "mock", false);
  assert.deepEqual(configFromDraft(D.github, d, true, ticks).only, { servers: ["lab"] });
  // Back to every server: the ticks are kept in the form, and nothing is written.
  d = edit.every(d, null, true);
  assert.equal("only" in configFromDraft(D.github, d, true, ticks), false);
  // Only these, with nothing ticked, cannot be saved.
  d = edit.every(edit.server(d, null, "lab", false), null, false);
  assert.deepEqual(missing(D.github, d), ["Tick at least one server, or choose every server."]);
  // Backends as three ticks, written in their fixed order; none ticked is every backend.
  d = edit.every(d, null, true);
  d = edit.backend(d, null, "remote", true);
  d = edit.backend(d, null, "vz", true);
  d = edit.backend(d, null, "docker", true);
  assert.deepEqual(configFromDraft(D.github, d, true, ticks).only, { backends: ["vz", "remote"] });
  // Repos as patterns, each exactly as typed (a blank one is the set's to refuse).
  d = edit.add(d, "only.repos");
  d = edit.entry(d, "only.repos", 0, "example/*");
  d = edit.add(d, "only.repos");
  assert.deepEqual(configFromDraft(D.github, d, true, ticks).only.repos, ["example/*", ""]);
  assert.deepEqual(onlyOf(scopeOf({ servers: [] })), { servers: [] }, "an empty list is kept, never every server");
});

test("scope in words, and the servers it can be ticked for", () => {
  // Each reads as a phrase of its own, with no prefix before it.
  assert.equal(scopeWords(null), "On every server");
  assert.equal(scopeWords({ servers: ["mini3"] }), "Only on mini3");
  assert.equal(scopeWords({ servers: ["a", "b"], backends: ["vz", "remote"], repos: ["x/*"] }),
    "Only on a and b · VZ and Cloud sheds only · repos matching x/*");
  assert.equal(scopeWords({ servers: [] }), "On no server");
  assert.equal(scopeWords({ repos: ["a/*", "b/c"] }), "On every server · repos matching a/* and b/c");
  const rows = [
    whereRowOf(listRow("a", "this_machine", { machine: ME })),
    whereRowOf(listRow("acct", "service", { url: "https://x.example.test" })),
    whereRowOf(listRow("b", "nobody")),
    whereRowOf(listRow("old", "unsupported")),
  ];
  assert.deepEqual(serverTicks(rows, null), ["a", "b"]);
  assert.deepEqual(serverTicks(rows, scopeOf({ servers: ["gone"] })), ["a", "b", "gone"], "a named server is never dropped unseen");
});

test("a provider cannot be turned on with a required field empty", () => {
  const none = draftFromConfig(D["ssh-key"], null);
  assert.deepEqual(missing(D["ssh-key"], none), ["Key file is required."]);
  assert.deepEqual(missing(D["ssh-key"], edit.text(none, "key_file", "~/.ssh/id_ed25519")), []);
  assert.deepEqual(missing(D.github, draftFromConfig(D.github, null)), [], "gh has a default");
  assert.deepEqual(missing(D["envsecrets-login"], draftFromConfig(D["envsecrets-login"], null)),
    ["A passphrase file or a passphrase command is required."]);
  assert.deepEqual(missing(D["envsecrets-login"], draftFromConfig(D["envsecrets-login"], { passphrase_command: COMMAND_KEPT })), []);
  const api = edit.bool(draftFromConfig(D["api-keys"], null), "craze_providers", false);
  assert.deepEqual(missing(D["api-keys"], api), ["craze's providers.toml or an env file is required."]);
  let files = draftFromConfig(D.files, null);
  assert.deepEqual(missing(D.files, files), ["At least one file is required."]);
  files = edit.add(files, "file", D.files);
  assert.deepEqual(missing(D.files, files), ["Entry 1 of Files: From is required.", "Entry 1 of Files: To is required."]);
  files = edit.entryValue(edit.entryValue(files, 0, "from", "~/a"), 0, "to", "a");
  files = edit.every(files, 0, false);
  assert.deepEqual(missing(D.files, files), ["Entry 1 of Files: tick at least one server, or choose every server."]);
  // Another list of entries may be empty, and its entries are named by its title.
  let keys = draftFromConfig(D["api-keys"], { enabled: true, craze_providers: true });
  assert.equal(keys.entriesKey, "gate");
  assert.deepEqual(missing(D["api-keys"], keys), [], "no key at the gate is needed");
  keys = edit.add(keys, "gate", D["api-keys"]);
  const gate = D["api-keys"].fields.find((f) => f.key === "gate");
  assert.deepEqual(missing(D["api-keys"], keys), [`${entryLabel(gate, 0)}: Variable is required.`]);
  assert.match(entryLabel(gate, 0), /^Entry 1 of /);
  keys = edit.entryValue(keys, 0, "variable", "ANTHROPIC_API_KEY");
  assert.deepEqual(missing(D["api-keys"], keys), []);
  assert.deepEqual(configFromDraft(D["api-keys"], keys, true).gate, [{ variable: "ANTHROPIC_API_KEY" }]);
  // The settings walk's rule: host, header and scheme together, or none for a preset.
  let other = edit.entryValue(keys, 0, "variable", "EXAMPLE_API_KEY");
  assert.deepEqual(missing(D["api-keys"], other),
    [`${entryLabel(gate, 0)}: this variable has no preset, so host, header and scheme are required.`]);
  other = edit.entryValue(other, 0, "host", "api.example.test");
  assert.deepEqual(missing(D["api-keys"], other), [`${entryLabel(gate, 0)}: host, header and scheme go together.`]);
  other = edit.entryValue(edit.entryValue(other, 0, "header", "Authorization"), 0, "scheme", "bearer");
  assert.deepEqual(missing(D["api-keys"], other), []);
  assert.deepEqual(missing(D["api-keys"], edit.entryValue(keys, 0, "host", "api.example.test")),
    [`${entryLabel(gate, 0)}: host, header and scheme go together.`], "a preset with part of a rule");
});

test("an entry's choice: a gate key's scheme can be unset (a preset), a file's base cannot", () => {
  const gate = D["api-keys"].fields.find((f) => f.key === "gate");
  const scheme = gate.entry.find((f) => f.key === "scheme");
  assert.deepEqual(entryOptions(scheme).map((o) => o.value), ["", "bearer", "basic", "raw"]);
  assert.equal(entryOptions(scheme)[0].label, "Not set");
  const file = D.files.fields.find((f) => f.key === "file");
  assert.deepEqual(entryOptions(file.entry.find((f) => f.key === "base")).map((o) => o.value), ["home", "project"]);
  assert.deepEqual(entryOptions(file.entry.find((f) => f.key === "mode")).map((o) => o.value), ["", "0600", "0400"]);
});

test("each provider row says its state, scope, where it lands and its actions", () => {
  const set = (name, config, enabled = true) => ({ name, configured: config !== null, enabled, only: config?.only ?? null, config });
  let v = whatView(D["ssh-key"], set("ssh-key", null));
  assert.equal(v.state, "not_set_up");
  assert.deepEqual(v.actions, ["setup"]);
  assert.equal(v.scope, null);
  v = whatView(D["ssh-key"], set("ssh-key", { enabled: true, key_file: "~/k", only: { backends: ["vz"] } }));
  assert.deepEqual(v.actions, ["edit", "turn_off", "remove"]);
  assert.equal(v.scope, "On every server · VZ sheds only");
  v = whatView(D["ssh-key"], set("ssh-key", { enabled: false, key_file: "~/k" }, false));
  assert.deepEqual(v.actions, ["turn_on", "edit", "remove"]);
  v = whatView(D["ssh-key"], set("ssh-key", { enabled: false }, false));
  assert.deepEqual(v.actions, ["setup", "remove"], "an incomplete provider is set up through its form");
  assert.equal(v.stateText, "Off · not complete");
  v = whatView(D.files, set("files", { enabled: true, file: [{ from: "~/a", to: ".npmrc", base: "home" },
    { from: "~/b", to: ".env", base: "project" }] }));
  assert.equal(v.lands, "~/.npmrc, the project's .env");
  assert.equal(saveLabel("setup", set("ssh-key", null, false)), "Save and turn on");
  assert.equal(saveLabel("edit", set("ssh-key", { enabled: false }, false)), "Save");
  assert.deepEqual(switched(set("github", { enabled: true, gh: "gh" }), false), { enabled: false, gh: "gh" });
});

test("each list entry is edited alone, its string kept exactly", () => {
  let d = draftFromConfig(D["api-keys"], { enabled: true, env_files: ["~/a,b.env"] });
  d = edit.add(d, "env_files");
  d = edit.entry(d, "env_files", 1, " ~/two\nlines.env ");
  assert.deepEqual(configFromDraft(D["api-keys"], d, true).env_files, ["~/a,b.env", " ~/two\nlines.env "]);
  d = edit.remove(d, "env_files", 0);
  assert.deepEqual(d.lists.env_files, [" ~/two\nlines.env "]);
  d = edit.add(d, "env_files");
  assert.deepEqual(configFromDraft(D["api-keys"], d, true).env_files, [" ~/two\nlines.env "], "a blank entry is left out");
  assert.equal(edit.entry(d, "only.users", 0, "x"), d, "an unknown list changes nothing");
  assert.equal(edit.entry(d, "env_files", 5, "x"), d, "an entry out of range changes nothing");
});

test("the files form round-trips mode and a per-file scope", () => {
  let d = draftFromConfig(D.files, { enabled: true, file: [{ from: "~/.npmrc", to: ".npmrc", base: "home" }] });
  d = edit.add(d, "file", D.files);
  assert.deepEqual(d.entries[1].values, { from: "", to: "", base: "home", mode: "" });
  d = edit.entryValue(d, 1, "from", "~/notes, todo.md");
  d = edit.entryValue(d, 1, "to", "notes.md");
  d = edit.entryValue(d, 1, "base", "project");
  d = edit.entryValue(d, 1, "mode", "0400");
  d = edit.server(d, 1, "mock", true);
  d = edit.backend(d, 1, "vz", true);
  d = edit.add(d, "file.1.only.repos");
  d = edit.entry(d, "file.1.only.repos", 0, "example/widgets");
  const cfg = configFromDraft(D.files, d, true, ["mock"]);
  assert.deepEqual(cfg.file[1], { from: "~/notes, todo.md", to: "notes.md", base: "project", mode: "0400",
    only: { servers: ["mock"], backends: ["vz"], repos: ["example/widgets"] } });
  assert.deepEqual(cfg.file[0], { from: "~/.npmrc", to: ".npmrc", base: "home" }, "the other entry is as it was");
  // Read back, it is the same draft; the default mode is no mode.
  assert.deepEqual(configFromDraft(D.files, draftFromConfig(D.files, cfg), true, ["mock"]), cfg);
  d = edit.entryValue(d, 1, "mode", "");
  assert.equal("mode" in configFromDraft(D.files, d, true).file[1], false);
  d = edit.remove(d, "file", 0);
  assert.equal(d.entries.length, 1);
  assert.equal(edit.entryValue(d, 4, "to", "x"), d);
});

test("a stored command is kept unseen, replaced exactly, or cleared", () => {
  const P = D["envsecrets-login"];
  const d = draftFromConfig(P, { enabled: true, passphrase_command: COMMAND_KEPT });
  assert.deepEqual(d.command, { keep: true });
  const kept = edit.text(d, "passphrase_file", "~/p");
  assert.equal(configFromDraft(P, kept, true).passphrase_command, COMMAND_KEPT);
  let r = edit.replaceCommand(d);
  r = edit.entry(r, "passphrase_command", 0, "printf");
  r = edit.add(r, "passphrase_command");
  r = edit.add(r, "passphrase_command");
  r = edit.entry(r, "passphrase_command", 2, "SENTINEL a,b\nc");
  assert.deepEqual(configFromDraft(P, r, true).passphrase_command, ["printf", "", "SENTINEL a,b\nc"]);
  assert.equal(redactedConfig(P, r, true).passphrase_command, "replaced (3 arguments)");
  assert.equal(JSON.stringify(redactedConfig(P, r, true)).includes("SENTINEL"), false);
  assert.equal(configFromDraft(P, edit.keepCommand(r), true).passphrase_command, COMMAND_KEPT);
  assert.equal("passphrase_command" in configFromDraft(P, edit.clearCommand(d), true), false);
  const none = draftFromConfig(P, { enabled: true });
  assert.deepEqual(none.command, { keep: false, args: [] });
  assert.equal(edit.keepCommand(none), none);
  assert.deepEqual(draftFromConfig(P, { passphrase_command: ["SENTINEL"] }).command, { keep: false, args: [] },
    "anything but the marker is never shown back");
});

/* ---- 3. Check ---------------------------------------------------------------- */

test("what a Check sends, or why it cannot run", () => {
  assert.deepEqual(checkRequest({ ...EMPTY_CHECK, shed: "mock/widgets" }), { server: "mock", shed: "widgets" });
  assert.deepEqual(checkRequest(EMPTY_CHECK), { error: "Pick a shed." });
  const t = { ...EMPTY_CHECK, by: "target", server: "mock", backend: "remote", repo: " example/widgets " };
  assert.deepEqual(checkRequest(t), { server: "mock", backend: "remote", repo: "example/widgets" });
  assert.deepEqual(checkRequest({ ...t, repo: "" }), { server: "mock", backend: "remote", repo: null });
  assert.deepEqual(checkRequest({ ...t, repo: "widgets" }), { error: "A repo is owner/name." });
  assert.deepEqual(checkRequest({ ...t, backend: "docker" }), { error: "Pick a backend." });
  assert.deepEqual(checkRequest({ ...t, server: "" }), { error: "Pick a server." });
});

test("Check says before it runs which commands it runs", () => {
  const p = (name, config, enabled = true) => ({ name, configured: true, enabled, only: null, config });
  const both = [p("github", { gh: "gh" }), p("envsecrets-login", { passphrase_command: COMMAND_KEPT })];
  // The same names `delivery.preview` holds a Check to (`settings_file::commands_run`).
  assert.deepEqual(checkRuns(both), ["gh", "passphrase_command"]);
  assert.match(checkNote(checkRuns(both)), /^Check runs gh and your passphrase command on this machine/);
  const gh = [p("github", { gh: "gh" }), p("envsecrets-login", { passphrase_file: "~/p" })];
  assert.deepEqual(checkRuns(gh), ["gh"]);
  assert.match(checkNote(checkRuns(gh)), /^Check runs gh on/);
  assert.deepEqual(checkRuns([p("github", { gh: "gh" }, false)]), []);
  assert.match(checkNote([]), /runs no command/);
  assert.equal(sameRuns(["gh"], ["gh"]), true);
  assert.equal(sameRuns([], ["gh"]), false, "turned on since the warning: not the same");
});

test("a Check that could not run is fixed words by code, never the server's", () => {
  assert.equal(checkErrorText("not_found", "mock"), "mock has no shed by that name.");
  assert.match(checkErrorText("settings_changed", "mock"), /settings changed/);
  for (const code of ["server_refused", "action_failed", "bad_shed", "settings_unreadable", "key_unavailable",
    "bad_request", "SERVER SENTINEL"]) {
    const t = checkErrorText(code, "mock");
    assert.ok(t.length > 0 && !t.includes("SENTINEL"), code);
  }
  assert.equal(checkErrorText(refusalCode({ code: "not_found", message: "SERVER SENTINEL" }), "mock"),
    "mock has no shed by that name.");
});

test("a Check's result in words, details behind it", () => {
  const r = checkResult({
    server: "mock", shed: null, request: { backend: "vz", repo: "example/widgets" },
    preview: {
      items: [
        { name: "ssh-key", provider: "ssh-key", kind: "file", stage: 1, base: "home", target: ".ssh/id_ed25519",
          mode: "0600", size: 411, fingerprint: "f".repeat(24) },
        { name: "files..env", provider: "files", kind: "file", stage: 2, base: "project", target: ".env", size: 2048, fingerprint: "a" },
        { name: "k", provider: "api-keys", kind: "env", stage: 1, target: "EXAMPLE_API_KEY", size: 20, fingerprint: "b" },
      ],
      problems: [{ provider: "github", code: "unreadable", message: "gh is not installed" }],
      providers: [{ provider: "envsecrets-login", ran: false }, { provider: "ssh-key", ran: true }],
    },
  }, DESCS);
  assert.equal(r.about, "A new VZ shed on mock with example/widgets");
  assert.deepEqual(r.items.map((i) => i.words), ["SSH key: ~/.ssh/id_ed25519", "Files: the project's .env", "API keys: $EXAMPLE_API_KEY"]);
  assert.deepEqual(r.items[0].details, { target: ".ssh/id_ed25519", kind: "file", stage: "1", mode: "0600", size: "411 B", fingerprint: "f".repeat(24) });
  assert.deepEqual(r.problems, ["GitHub: gh is not installed (unreadable)"]);
  assert.deepEqual(r.leftOut, ["envsecrets login"]);
  // Nothing held at the gate: nothing listed.
  assert.deepEqual(r.held, []);
  // F10: what is held at the gate is listed apart from what is delivered, by name and
  // hosts, and never carries a value.
  const g = checkResult({
    server: "mock", version: 3,
    preview: { items: [], gate: [
      { name: "tokens", rules: [{ host: "a.example.test", header: "authorization", scheme: "basic" },
        { host: "b.example.test", header: "authorization", scheme: "bearer" }, { host: "a.example.test", header: "x", scheme: "raw" }] },
      { name: "anthropic-api-key", rules: [{ host: "api.anthropic.com", header: "x-api-key", scheme: "raw" }] },
    ] },
  }, DESCS);
  assert.deepEqual(g.held, ["tokens: on a.example.test, b.example.test", "anthropic-api-key: on api.anthropic.com"]);
  assert.equal(g.items.length, 0);
  assert.equal(checkResult({ server: "mock", shed: "widgets", request: { backend: "firecracker", repo: null }, preview: {} }, DESCS).about,
    "widgets on mock · Firecracker");
  // What the Check's version means: a Check of everything has none.
  assert.equal(r.version, "");
  assert.match(checkResult({ server: "mock", version: 3, preview: {} }, DESCS).version, /delivery v3/);
  assert.equal(checkResult({ server: "mock", version: 2, preview: {} }, DESCS).version, "");
});

test("sizes", () => {
  assert.equal(formatSize(0), "0 B");
  assert.equal(formatSize(1023), "1023 B");
  assert.equal(formatSize(1536), "1.5 KB");
  assert.equal(formatSize(20 * 1024 * 1024), "20 MB");
  assert.equal(formatSize(-1), "");
});

/* ---- 4. Recent deliveries ----------------------------------------------------- */

test("recent deliveries in words, with no value", () => {
  const rows = recentRows({ recent: [
    { request: "r2", server: "mock", shed: "second", reason: "create", at: "2026-11-25T10:00:01Z",
      items: [{ name: "ssh-key", target: ".ssh/id_ed25519", size: 1, fingerprint: "x" }],
      problems: [{ provider: "github", code: "unreadable", message: "SOME TEXT" }],
      outcome: { outcome: "accepted" } },
    { request: "r1", server: "mock", shed: "first", reason: "provision", at: "bad", items: [], problems: [],
      outcome: { outcome: "refused", status: 409, code: "answer_refused", rule: "x" } },
  ] });
  assert.deepEqual(rows[0], { key: "r2", when: "2026-11-25 10:00:01 UTC", server: "mock", shed: "second",
    reason: "create", items: "1 item: ssh-key", problems: ["github: unreadable"], outcome: "delivered" });
  assert.equal(rows[1].when, "bad");
  assert.equal(rows[1].items, "no items");
  assert.equal(rows[1].outcome, "refused (answer_refused)");
  assert.equal(JSON.stringify(rows).includes("SOME TEXT"), false, "a problem's message is not listed");
  assert.equal(outcomeText({ outcome: "failed", class: "transport" }), "not sent (transport)");
  assert.equal(outcomeText({ outcome: "pending" }), "waiting for the server");
  assert.equal(outcomeText(null), "unknown");
  assert.equal(whenText("2026-11-25T10:00:01.5Z"), "2026-11-25 10:00:01 UTC");
  assert.deepEqual(recentRows(null), []);
});

/* ---- plan 042 §3.7: a person's rows ------------------------------------------ */

test("a service row where a machine may answer offers Answer from here, with its line", () => {
  const allowed = whereRowOf(listRow("work", "service", { url: "https://accounts.example.test", can_use: true }));
  assert.equal(allowed.can_use, true);
  const v = whereView(allowed, { moving: false, canUse: true, refusal: null });
  assert.equal(v.who, "The account service answers here");
  assert.deepEqual(v.actions, [{ id: "use", label: "Answer from here", enabled: true }]);
  assert.equal(v.note, "This machine would answer here instead of the account service.");
  assert.equal(v.url, "https://accounts.example.test");
  // Pressed: in flight, the button says so and cannot be pressed again.
  const moving = whereView(allowed, { moving: true, canUse: false, refusal: null });
  assert.deepEqual(moving.actions.map((a) => a.enabled), [false]);
  // Refused (`can_use` false, or absent on a service row): today's row, no action.
  for (const extra of [{ can_use: false }, {}]) {
    const refused = whereRowOf(listRow("cloud", "service", { url: "https://accounts.example.test", ...extra }));
    assert.equal(refused.can_use, false);
    const rv = whereView(refused, { moving: false, canUse: false, refusal: null });
    assert.deepEqual(rv.actions, []);
    assert.equal(rv.note, null);
  }
});

test("a machine over the service offers Stop on this machine's row only, with its line", () => {
  const mine = whereRowOf(listRow("work", "this_machine", { machine: ME, connected: true, fallback: "service", can_use: true }));
  assert.equal(mine.fallback, "service");
  const v = whereView(mine, { moving: false, canUse: false, refusal: null });
  assert.equal(v.who, "This machine answers here");
  assert.deepEqual(v.actions, [{ id: "unbind", label: "Stop answering from here", enabled: true }]);
  assert.equal(v.note, "The account service answers here if you stop.");
  assert.equal(v.url, null, "the service is not who answers now");
  // Another of your machines answers over the service: Answer from here, no stop.
  const other = whereRowOf(listRow("work", "other_machine", { machine: DESK, fallback: "service", can_use: true }));
  const ov = whereView(other, { moving: false, canUse: true, refusal: null });
  assert.deepEqual(ov.actions.map((a) => a.id), ["use"]);
  assert.equal(ov.note, null);
  // A local user's rows carry no fallback, whatever an odd row says.
  assert.equal(whereRowOf(listRow("x", "nobody", { fallback: "service" })).fallback, null);
  assert.equal(whereView(whereRowOf(listRow("h", "this_machine", { machine: ME })),
    { moving: false, canUse: false, refusal: null }).note, null);
  // A move's answer (a person's document) keeps the fallback.
  const moved = whereRowOfMove({ host: "work", supported: true, source: ME, this_machine: true, connected: false,
    machine_source: "allowed", fallback: { url: "https://accounts.example.test", state: null } }, "work");
  assert.equal(moved.fallback, "service");
  assert.equal(whereRowOfMove({ source: ME, this_machine: true }, "h").fallback, null);
});

test("the scope ticks offer a server where a machine may answer instead of the service", () => {
  const rows = [
    whereRowOf(listRow("work", "service", { url: "https://accounts.example.test", can_use: true })),
    whereRowOf(listRow("cloud", "service", { url: "https://accounts.example.test", can_use: false })),
    whereRowOf(listRow("bound", "this_machine", { machine: ME, fallback: "service", can_use: true })),
    whereRowOf(listRow("old", "unsupported")),
  ];
  assert.deepEqual(serverTicks(rows, null), ["work", "bound"]);
});

test("the refusals of a person's move and stop are fixed words", () => {
  assert.equal(refusalText("machine_not_introduced", "work", "use"),
    "This machine could not be introduced to work, so it cannot answer there yet. Check that its stream to work connects, then try again.");
  assert.equal(refusalText("service_source_moved", "work", "unbind"),
    "Another machine took over as your credential source on work; nothing was cleared.");
  // A person's stop pauses nothing and is confirmed by the server's answer.
  assert.equal(stopOutcome({ unbound: true, paused: false, verified: true, service_answers: true }), "confirmed");
});

test("a stop that finds another machine says which, and whether this one is paused", () => {
  const done = { unbound: false, previous: { id: DESK.id, name: "desk\u0007" }, another_machine_answers: true,
    paused: false, verified: true, service_answers: false };
  assert.equal(stopOutcome(done), "another_machine");
  assert.deepEqual(stopFoundMachine(done), { machine: { id: DESK.id, name: "desk" }, paused: false, fallback: null });
  assert.equal(stopFoundMachine({ ...done, fallback: "service" }).fallback, "service");
  // A confirmed stop says who answers now, and whether this machine is paused there.
  assert.deepEqual(stopConfirmedAs({ unbound: true, verified: true, service_answers: true, paused: false }),
    { kind: "service", paused: false });
  assert.deepEqual(stopConfirmedAs({ unbound: true, verified: true, paused: true }), { kind: "nobody", paused: true });
  assert.equal(stopFoundMachine({ ...done, paused: true }).paused, true);
  assert.equal(refusalText("source_unreadable", "work", "unbind"),
    "work's credential source could not be read, so nothing was changed. Try again.");
});

test("the view's Stop follows the dispatch rule it is given", () => {
  const other = whereRowOf(listRow("work", "other_machine", { machine: DESK, fallback: "service", can_use: true }));
  // An unconfirmed stop left over never shows Stop on another machine's row over the service.
  assert.deepEqual(whereView(other, { moving: false, canUse: true, refusal: null, stopUnverified: true })
    .actions.map((a) => a.id), ["use"]);
  const desk = whereRowOf(listRow("d", "other_machine", { machine: DESK }));
  assert.deepEqual(whereView(desk, { moving: false, canUse: true, refusal: null, canStop: false })
    .actions.map((a) => a.id), ["use"]);
  assert.deepEqual(whereView(desk, { moving: false, canUse: true, refusal: null, canStop: true })
    .actions.map((a) => a.id), ["use", "unbind"]);
});

/* ---- credential plugins (plan 042 §4.4) -------------------------------------- */

// A plugin's descriptor as `delivery.describe` lists it: the shape the crate's
// `PluginDescriptor` serialises to (a choice is kind `text` with `choices`).
const HELLO = {
  name: "hello", title: "Hello", summary: "Says hello.", lands: "~/.hello and $HELLO_GREETING",
  fields: [
    { key: "greeting", kind: "text", title: "Greeting", help: "", required: true, place: "machine", default: "hello" },
    { key: "loud", kind: "switch", title: "Loud", help: "", required: false, place: "machine", default: false },
    { key: "color", kind: "text", title: "Color", help: "", required: true, place: "machine", choices: ["red", "blue"], default: "blue" },
    { key: "mode", kind: "text", title: "Mode", help: "A plugin's own field named mode.", required: false, place: "machine" },
    { key: "size", kind: "text", title: "Size", help: "", required: false, place: "machine", choices: ["s", "m"] },
  ],
  plugin: { state: "ok", revision: "r1" },
};
const withPlugins = (...plugins) => readDescriptors({ providers: [
  ...JSON.parse(readFileSync(new URL("./fixtures/describe.json", import.meta.url), "utf8")).providers, ...plugins,
], plugins_unsafe: null });
const PD = Object.fromEntries(withPlugins(HELLO, { name: "pending", title: "pending", summary: "", lands: "", fields: [],
  plugin: { state: "pending", revision: "r0" } }, { name: "broken", title: "broken", summary: "", lands: "", fields: [],
  plugin: { state: "failed", error: "not_json", revision: "r0" } }).map((d) => [d.name, d]));
const prow = (name, config, extra = {}) => ({
  name, plugin: true, configured: true, enabled: config.enabled, only: config.only ?? null, config,
  revision: "r1", run: `plugin:${name}:reg-${name}`, run_revision: `reg-${name}`,
  log: `/state/delivery/plugins/${name}.log`, ...extra,
});

test("a plugin's descriptor reads: a top-level choice, and a field named mode drawn as described", () => {
  assert.deepEqual(Object.keys(PD).slice(5), ["hello", "pending", "broken"]);
  assert.equal(D.files.plugin, null);
  assert.deepEqual(PD.hello.plugin, { state: "ok", error: null, revision: "r1" });
  const ctl = Object.fromEntries(machineFields(PD.hello).map((f) => [f.key, fieldControl(f)]));
  assert.deepEqual(ctl, { greeting: "text", loud: "switch", color: "choice", mode: "text", size: "choice" });
  assert.deepEqual(choiceOptions(PD.hello.fields[2]).map((o) => o.value), ["red", "blue"]);
  // The built-in files entries keep the machine modes.
  const mode = D.files.fields.find((f) => f.key === "file").entry.find((f) => f.key === "mode");
  assert.equal(fieldControl(mode), "choice");
  assert.deepEqual(choiceOptions(mode).map((o) => o.value), ["", "0600", "0400"]);
  // An unset choice is shown as unset, never as its first choice.
  assert.deepEqual(selectOptions(PD.hello.fields[4], "").map((o) => o.value), ["", "s", "m"]);
  // An optional choice can always be put back to unset; a required one only shows
  // "Choose one" until it is chosen.
  assert.deepEqual(selectOptions(PD.hello.fields[4], "m").map((o) => o.value), ["", "s", "m"]);
  assert.equal(selectOptions(PD.hello.fields[4], "m")[0].label, "Not set");
  assert.deepEqual(selectOptions(PD.hello.fields[2], "red").map((o) => o.value), ["red", "blue"]);
  assert.deepEqual(selectOptions(PD.hello.fields[2], "").map((o) => o.label), ["Choose one", "red", "blue"]);
  assert.equal(anyPending(Object.values(PD)), true);
  assert.equal(anyPending([PD.hello]), false);
  assert.equal(pluginsUnsafeText({ plugins_unsafe: "anything" }), PLUGINS_UNSAFE);
  assert.equal(pluginsUnsafeText({ plugins_unsafe: null }), null);
});

test("a plugin's draft takes the text and choice defaults, and the required rule covers both", () => {
  const d = draftFromConfig(PD.hello, { enabled: false });
  assert.deepEqual(d.text, { greeting: "hello", color: "blue", mode: "", size: "" });
  assert.deepEqual(d.bools, { loud: false });
  assert.deepEqual(missing(PD.hello, d), []);
  // Nothing stored and nothing changed: nothing goes but `enabled`, never an empty text
  // or a false nobody chose, nor a default (the app judges a required field by it).
  assert.deepEqual(configFromDraft(PD.hello, d, true), { enabled: true });
  // A plugin's empty text, typed, is kept (its default would come back if it were left
  // out); an unset optional choice is left out.
  const cleared = edit.text(draftFromConfig(PD.hello, { enabled: true, size: "m", mode: "x" }), "size", "");
  assert.deepEqual(configFromDraft(PD.hello, edit.text(cleared, "mode", ""), true),
    { enabled: true, mode: "" });
  // A built-in's empty text is still no setting.
  assert.equal("gh" in configFromDraft(D.github, draftFromConfig(D.github, { enabled: true, gh: "" }), true), false);
  const empty = edit.text(edit.text(d, "greeting", ""), "color", "");
  assert.deepEqual(missing(PD.hello, empty), ["Greeting is required.", "Color is required."]);
  // Stored values win over the defaults, and save back as they were.
  const cfg = { enabled: true, greeting: "howdy", loud: true, color: "red", mode: "fast", size: "m" };
  assert.deepEqual(configFromDraft(PD.hello, draftFromConfig(PD.hello, cfg), true), cfg);
});

test("a plugin's row: tagged, Set up or Edit, Turn off, Reload, never Remove", () => {
  let v = whatView(PD.hello, prow("hello", { enabled: false, greeting: "hello", loud: false, color: "blue" }));
  assert.equal(v.plugin, true);
  assert.equal(v.title, "Hello");
  assert.deepEqual(v.actions, ["setup", "reload"]);
  assert.equal(v.log, "/state/delivery/plugins/hello.log");
  assert.equal(v.pluginNote, null);
  v = whatView(PD.hello, prow("hello", { enabled: true, greeting: "hello", loud: false, color: "blue" }));
  assert.deepEqual(v.actions, ["edit", "turn_off", "reload"]);
  assert.equal(v.stateText, "On");
  v = whatView(PD.broken, prow("broken", { enabled: true }));
  assert.deepEqual(v.actions, ["turn_off", "reload"], "no form without a descriptor");
  assert.equal(v.pluginNote, "This plugin could not describe itself (not_json).");
  assert.equal(v.title, "broken");
  v = whatView(PD.pending, prow("pending", { enabled: false }));
  assert.deepEqual(v.actions, ["reload"]);
  assert.match(v.pluginNote, /Reading/);
  assert.equal(setRevision(prow("hello", { enabled: true })), "r1");
  assert.equal(setRevision({ name: "github", configured: true, enabled: true, only: null, config: {} }), undefined);
  // A built-in row carries no plugin parts.
  assert.equal(whatView(D.github, { name: "github", configured: true, enabled: true, only: null, config: { gh: "gh" } }).plugin, false);
});

test("Check lists the plugins it runs after the built-ins, in name order, by their scope", () => {
  const gh = { name: "github", configured: true, enabled: true, only: null, config: { gh: "gh" } };
  const providers = [
    gh,
    prow("zeta", { enabled: true }),
    prow("alpha", { enabled: true, only: { servers: ["work"] } }),
    prow("off", { enabled: false }),
    prow("vzonly", { enabled: true, only: { backends: ["vz"] } }),
    prow("repo", { enabled: true, only: { repos: ["example/*"] } }),
  ];
  const at = { server: "work", backend: "firecracker", repo: "example/widgets" };
  assert.deepEqual(checkRuns(providers, at), ["gh", "plugin:alpha:reg-alpha", "plugin:repo:reg-repo", "plugin:zeta:reg-zeta"]);
  assert.deepEqual(checkRuns(providers, { ...at, server: "home", backend: "vz", repo: null }),
    ["gh", "plugin:vzonly:reg-vzonly", "plugin:zeta:reg-zeta"]);
  assert.match(checkNote(checkRuns(providers, at)), /^Check runs gh, the plugin alpha, the plugin repo and the plugin zeta on this machine/);
  // No server: no plugin runs, and each that is on is listed as not run.
  assert.deepEqual(checkRuns(providers, null), ["gh"]);
  assert.deepEqual(checkNotRun(providers, null), ["alpha", "repo", "vzonly", "zeta"]);
  assert.deepEqual(checkNotRun(providers, at), []);
  assert.match(checkNote(["gh"], ["hello"]), /Not run: the plugin hello\. Pick a server to check a plugin\.$/);
  // What a Check by server, backend and repo is of, for the scopes. A Check of a shed
  // is the app's plan (`delivery.check_plan`), never drawn here.
  assert.deepEqual(checkAt({ ...EMPTY_CHECK, by: "target", server: "work", backend: "remote", repo: "a/b.git" }),
    { server: "work", backend: "remote", repo: "a/b" });
  assert.equal(checkAt({ ...EMPTY_CHECK, by: "target", server: "" }), null);
  assert.equal(checkAt({ ...EMPTY_CHECK, by: "shed", shed: "work/widgets" }), null);
  assert.equal(checkAt({ ...EMPTY_CHECK, by: "shed", shed: "" }), null);
});

test("a shed's plan is read defensively and compared label and revision", () => {
  const plan = readCheckPlan({ runs: ["gh", "plugin:a:r"], run_revisions: ["g1", "r1"], not_run: [], shed: "w" });
  assert.deepEqual(plan, { runs: ["gh", "plugin:a:r"], revisions: ["g1", "r1"], notRun: [] });
  assert.deepEqual(readCheckPlan(null), { runs: [], revisions: [], notRun: [] });
  assert.deepEqual(readCheckPlan({ runs: [1, "gh"], run_revisions: "x" }), { runs: ["gh"], revisions: [], notRun: [] });
  assert.equal(samePlan(plan, { ...plan }), true);
  assert.equal(samePlan(plan, { ...plan, revisions: ["g2", "r1"] }), false);
  assert.equal(samePlan(plan, { ...plan, runs: ["plugin:a:r"] }), false);
  assert.equal(CHECK_PLAN_READING, "Reading what Check runs for this shed…");
});

test("a Check's repository is bounded as the server bounds it (crates/fixtures/delivery/check-bounds.json)", () => {
  const fixture = JSON.parse(readFileSync(new URL("../../../../crates/fixtures/delivery/check-bounds.json", import.meta.url), "utf8"));
  assert.ok(fixture.cases.length >= 14);
  for (const c of fixture.cases) {
    const part = ([text, n]) => text.repeat(n);
    const owner = part(c.owner);
    const login = c.login ? `${part(c.login)}${c.after_login}` : "";
    const url = `${c.prefix}${login}${owner}/${part(c.name)}${c.suffix}`;
    const what = `${new TextEncoder().encode(url).length} bytes: ${c.prefix}…${c.suffix}`;
    const r = requestRepo(url);
    assert.equal(r !== null, c.repo, what);
    assert.equal(r?.name != null, c.named, what);
    if (r) assert.ok(!r.url.includes("secret"), what);
    // What a target Check is of: its repository's owner/name, or none.
    const f = { ...EMPTY_CHECK, by: "target", server: "work", backend: "vz", repo: url };
    assert.ok(!("error" in checkRequest(f)), what);
    assert.equal(checkAt(f).repo !== null, c.repo && c.named, what);
  }
  // A repo-scoped rule: in Check exactly when the server would keep the name.
  const long = `https://git.example.test/${"a".repeat(130)}/${"b".repeat(130)}`;
  const at = checkAt({ ...EMPTY_CHECK, by: "target", server: "work", backend: "vz", repo: long });
  assert.equal(onlyMatches({ repos: ["*/*"] }, at), false);
  assert.equal(stripUserinfo("https://ada:pw@git.example.test/a/b"), "https://git.example.test/a/b");
  assert.equal(stripUserinfo("git@git.example.test:a/b"), "git@git.example.test:a/b");
  assert.equal(stripUserinfo("ssh://ada:pw@git.example.test/a/b"), "ssh://ada@git.example.test/a/b");
  assert.equal(stripUserinfo("GIT+SSH://ada@git.example.test/a/b"), "GIT+SSH://ada@git.example.test/a/b");
  assert.equal(stripUserinfo("ssh+git://:pw@git.example.test/a/b"), "ssh+git://git.example.test/a/b");
  assert.equal(stripUserinfo("ssh://git.example.test/a/b"), "ssh://git.example.test/a/b");
  assert.equal(MAX_URL_BYTES, 2048);
  assert.equal(MAX_REPO_NAME_BYTES, 255);
});

test("the repository and scope rules are the app's", () => {
  assert.equal(repoOwnerName("git@git.example.test:example/widgets.git"), "example/widgets");
  assert.equal(repoOwnerName("https://git.example.test/example/widgets"), "example/widgets");
  assert.equal(repoOwnerName("https://git.example.test/a/b/c"), null);
  assert.equal(repoOwnerName("example/widgets"), "example/widgets");
  assert.equal(repoOwnerName("https://git.example.test/a/b?x"), null);
  const at = { server: "s", backend: "vz", repo: "example/widgets" };
  assert.equal(onlyMatches(null, at), true);
  assert.equal(onlyMatches({ repos: ["ex*/w*ts"] }, at), true);
  assert.equal(onlyMatches({ repos: ["other/*"] }, at), false);
  assert.equal(onlyMatches({ repos: ["*/*"] }, { ...at, repo: null }), false, "a repos list refuses no repo");
  assert.equal(onlyMatches({ servers: [] }, at), false);
});

test("a failed plugin's Check points at its log, never at what it printed", () => {
  const r = checkResult({
    server: "work", shed: null, request: { backend: "vz", repo: null },
    preview: { items: [], problems: [{ provider: "hello", code: "command_failed",
      message: "The plugin hello exited with status 1; details are in the plugin's log on this machine." }] },
  }, Object.values(PD), [prow("hello", { enabled: true })]);
  assert.deepEqual(r.problems, ["Hello: The plugin hello exited with status 1; details are in the plugin's log on this machine. (command_failed)"]);
  assert.deepEqual(r.logs, ["The plugin hello's log on this machine: /state/delivery/plugins/hello.log"]);
  const none = checkResult({ server: "work", shed: null, preview: {}, not_run: [{ provider: "hello", why: "x" }] }, Object.values(PD));
  assert.deepEqual(none.notRun, ["The plugin hello was not run. Pick a server to check a plugin."]);
});

test("a built-in's command is scoped for a Check and carries its revision", () => {
  const gh = { name: "github", configured: true, enabled: true, only: { servers: ["personal"] }, config: { gh: "/bin/gh" },
    run: "gh", run_revision: "gh-rev-1" };
  const env = { name: "envsecrets-login", configured: true, enabled: true, only: null,
    config: { passphrase_command: COMMAND_KEPT }, run: "passphrase_command", run_revision: "pp-rev-1" };
  const plug = prow("hello", { enabled: true });
  const at = { server: "work", backend: "vz", repo: null };
  // GitHub's scope leaves it out on work: no gh in the list, as the app judges it.
  assert.deepEqual(checkRuns([gh, env, plug], at), ["passphrase_command", "plugin:hello:reg-hello"]);
  assert.deepEqual(checkRunRevisions([gh, env, plug], at), ["pp-rev-1", "reg-hello"]);
  assert.deepEqual(checkRuns([gh, env, plug], { ...at, server: "personal" }), ["gh", "passphrase_command", "plugin:hello:reg-hello"]);
  // With no server no scope is judged (and no plugin runs).
  assert.deepEqual(checkRuns([gh, env, plug], null), ["gh", "passphrase_command"]);
  // Another gh program under the same label: the labels match, the revisions do not.
  const moved = { ...gh, only: null, run_revision: "gh-rev-2" };
  assert.equal(sameRuns(checkRuns([{ ...gh, only: null }], at), checkRuns([moved], at)), true);
  assert.equal(sameRuns(checkRunRevisions([{ ...gh, only: null }], at), checkRunRevisions([moved], at)), false);
});

test("the same owner/name cases as the app (preview.rs a_target_repository_parses_as_the_view_parses_it)", () => {
  const at = (repo) => {
    const f = { ...EMPTY_CHECK, by: "target", server: "work", backend: "vz", repo };
    const r = checkRequest(f);
    return "error" in r ? null : checkAt(f).repo;
  };
  for (const [input, want] of [
    ["example/widgets", "example/widgets"],
    ["\u0085example/widgets.git\u0085", "example/widgets"],
    ["\ufeffa/b", "\ufeffa/b"],
    ["https://ada:pw@git.example.test/a/b.git", "a/b"],
    ["owner/.git", null],
    ["owner/repo?x", null],
    ["a/b/c", null],
    ["widgets", null],
  ]) assert.equal(at(input), want, JSON.stringify(input));
});

test("a target repository is trimmed as the app trims it (U+0085 included)", () => {
  const f = { ...EMPTY_CHECK, by: "target", server: "work", backend: "vz", repo: "\u0085example/widgets.git\u0085" };
  assert.deepEqual(checkRequest(f), { server: "work", backend: "vz", repo: "example/widgets.git" });
  assert.deepEqual(checkAt(f), { server: "work", backend: "vz", repo: "example/widgets" });
  assert.equal(rustTrim("\u00a0\u3000 a/b \u2029"), "a/b");
  // U+FEFF is not white space to the app: kept, and part of the owner as the app reads it.
  assert.equal(rustTrim("\ufeffa/b"), "\ufeffa/b");
  assert.deepEqual(checkRequest({ ...f, repo: "\ufeffa/b" }), { server: "work", backend: "vz", repo: "\ufeffa/b" });
});

test("a plugin named constructor is an ordinary plugin", () => {
  assert.equal(own({}, "constructor"), undefined);
  assert.equal(own({ constructor: true }, "constructor"), true);
  const desc = { ...HELLO, name: "constructor", fields: [
    { key: "constructor", kind: "text", title: "Ctor", help: "", required: false, place: "machine" },
    { key: "tostring", kind: "switch", title: "Flag", help: "", required: false, place: "machine" },
  ] };
  const [d] = readDescriptors({ providers: [desc] });
  const v = whatView(d, prow("constructor", { enabled: false }));
  assert.deepEqual(v.actions, ["setup", "reload"]);
  let draft = draftFromConfig(d, { enabled: false });
  assert.equal(draft.text.constructor, "");
  draft = edit.text(draft, "constructor", "x");
  assert.equal(draft.text.constructor, "x");
  // A key that is no field of the form changes nothing, even one every object has.
  assert.equal(edit.text(draft, "toString", "y"), draft);
  assert.equal(edit.bool(draft, "hasOwnProperty", true), draft);
});

test("plugin rows follow the current settings; a form is held to what it was drawn from", () => {
  const descs = [...DESCS, ...Object.values(PD).filter((d) => d.plugin)];
  const rows = [prow("hello", { enabled: false }), prow("added", { enabled: true })];
  const shown = shownDescriptors(descs, rows);
  // pending and broken are no longer listed; added is listed but not described here:
  // drawn as unknown, with no form and Reload, and nothing is described on its own.
  assert.deepEqual(shown.filter((d) => d.plugin).map((d) => [d.name, d.plugin.state]), [["hello", "ok"], ["added", "unknown"]]);
  const added = whatView(shown.find((d) => d.name === "added"), rows[1]);
  assert.deepEqual(added.actions, ["turn_off", "reload"]);
  assert.match(added.pluginNote, /registered since this view was read/);
  // Plugins off: the settings list none, so no plugin row offers anything.
  assert.deepEqual(shownDescriptors(descs, []).map((d) => d.name), ["ssh-key", "github", "api-keys", "envsecrets-login", "files"]);
  // A form only from the descriptor the row was drawn from.
  assert.equal(formable(PD.hello, prow("hello", { enabled: false })), true);
  const moved = prow("hello", { enabled: false }, { revision: "r2" });
  assert.equal(formable(PD.hello, moved), false);
  const v = whatView(PD.hello, moved);
  assert.deepEqual(v.actions, ["reload"]);
  assert.match(v.pluginNote, /registration changed/);
  assert.equal(formable(D.github, null), true);
  const p = prow("hello", { enabled: true, greeting: "hello" });
  const form = { base: JSON.stringify(p.config), revision: "r1" };
  assert.equal(formStillCurrent(form, p), true);
  // The same config under another registration: no longer current.
  assert.equal(formStillCurrent(form, { ...p, revision: "r2" }), false);
  assert.equal(formStillCurrent({ base: JSON.stringify({ enabled: true }), revision: undefined },
    { name: "github", configured: true, enabled: true, only: null, config: { enabled: true } }), true);
});

test("a plugin's save sends only the fields that are stored or were changed", () => {
  const FLAGS = {
    name: "flags", title: "Flags", summary: "S", lands: "L",
    fields: [
      { key: "note", kind: "text", title: "Note", help: "", required: false, place: "machine" },
      { key: "flag", kind: "switch", title: "Flag", help: "", required: false, place: "machine" },
      { key: "tag", kind: "text", title: "Tag", help: "", required: false, place: "machine", default: "shed" },
      { key: "vault", kind: "text", title: "Vault", help: "", required: true, place: "machine" },
    ],
    plugin: { state: "ok", revision: "r1" },
  };
  const d = withPlugins(FLAGS).find((x) => x.name === "flags");
  // The row as `delivery.settings` shows it: `vault` stored, `tag` its default, the
  // rest absent.
  const row = prow("flags", { enabled: true, vault: "Dev", tag: "shed" }, { stored: ["vault"] });
  let draft = draftFromConfig(d, row.config, row.stored);
  // A scope-only save: the stored field alone, never "" or false for what nobody set,
  // and not the default either.
  draft = edit.every(draft, null, false);
  draft = edit.server(draft, null, "work", true);
  assert.deepEqual(configFromDraft(d, draft, true), { enabled: true, vault: "Dev", only: { servers: ["work"] } });
  // An explicit empty text and an explicit false are kept.
  let typed = edit.text(draft, "note", "x");
  typed = edit.text(typed, "note", "");
  typed = edit.bool(typed, "flag", false);
  typed = edit.text(typed, "tag", "shed");
  assert.deepEqual(configFromDraft(d, typed, true),
    { enabled: true, vault: "Dev", note: "", flag: false, tag: "shed", only: { servers: ["work"] } });
  // A required field shown from its default and not stored stays absent, on or off: its
  // effective value is the default, which the app judges it by.
  const fresh = draftFromConfig(d, { enabled: false, vault: "Dev" }, []);
  assert.deepEqual(configFromDraft(d, fresh, true), { enabled: true });
  assert.deepEqual(configFromDraft(d, fresh, false), { enabled: false });
  // A save is held to the `stored` it was drawn from as well as to the config.
  const form = { base: JSON.stringify(row.config), revision: "r1", baseStored: baseStored(row) };
  assert.deepEqual(form.baseStored, ["vault"]);
  assert.equal(formStillCurrent(form, row), true);
  assert.equal(formStillCurrent(form, { ...row, stored: ["vault", "flag"] }), false);
  assert.equal(baseStored({ ...row, plugin: undefined }), undefined);
  // A built-in's draft is unchanged by this (its switch, `at_gate`, is always sent, as
  // the view always shows it).
  assert.deepEqual(configFromDraft(D.github, draftFromConfig(D.github, { enabled: true, gh: "gh" }), true),
    { enabled: true, gh: "gh", at_gate: false });
});

test("Check by server starts on the backend that server's sheds agree on", () => {
  const sheds = [
    { name: "a", host: "work", backend: "firecracker" },
    { name: "b", host: "work", backend: "firecracker" },
    { name: "c", host: "home", backend: "vz" },
    { name: "d", host: "home", backend: "firecracker" },
    { name: "e", host: "odd", backend: "docker" },
    { name: "f", host: "bare" },
  ];
  assert.equal(serverBackend(sheds, "work"), "firecracker");
  assert.equal(serverBackend(sheds, "home"), null, "mixed: the picker keeps its own");
  assert.equal(serverBackend(sheds, "odd"), null, "a backend Check does not know");
  assert.equal(serverBackend(sheds, "bare"), null);
  assert.equal(serverBackend(sheds, "none"), null, "no sheds listed");
  assert.equal(serverBackend([{ name: "r", host: "cloud", backend: "remote" }], "cloud"), "remote");
  assert.ok(RECENT_POLL_MS > 0 && RECENT_POLL_MS <= 5000);
});

test("Check by server's backend: the one picked for that server, else the sheds', else VZ", () => {
  const sheds = [
    { name: "a", host: "work", backend: "firecracker" },
    { name: "c", host: "home", backend: "vz" },
    { name: "d", host: "home", backend: "firecracker" },
  ];
  assert.equal(checkBackendFor("work", sheds, {}), "firecracker");
  assert.equal(checkBackendFor("home", sheds, {}), "vz", "mixed: VZ, never the last server's");
  assert.equal(checkBackendFor("none", sheds, {}), EMPTY_CHECK.backend);
  const manual = { work: "remote" };
  assert.equal(checkBackendFor("work", sheds, manual), "remote");
  assert.equal(checkBackendFor("home", sheds, manual), "vz", "a choice stays with its server");
  assert.equal(checkBackendFor("constructor", sheds, {}), "vz");
});

test("a provider's request, once ended, holds no later action back", () => {
  let busy = {};
  assert.equal(isBusy(busy, "hello"), false);
  busy = { ...busy, hello: true };
  assert.equal(isBusy(busy, "hello"), true, "a save under way holds Turn off back");
  busy = doneBusy(busy, "hello");
  assert.deepEqual(busy, {}, "the entry is gone when the save ends");
  assert.equal(isBusy(busy, "hello"), false, "so Turn off starts a write");
  assert.equal(isBusy({ hello: false }, "hello"), false, "an entry left false holds nothing back");
  assert.equal(isBusy({}, "constructor"), false);
});
