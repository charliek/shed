/* A shed's network as its detail draws it (`src/lib/network.ts`, plan 043 §3.9), on
 * node's own test runner — the `cloud.test.mjs` arrangement. */
import test from "node:test";
import assert from "node:assert/strict";

import {
  countText,
  failureWords,
  limitNote,
  networkRefresher,
  readNetwork,
  readRefusals,
  REFUSALS_REFRESH_MS,
} from "../dist-test/network.js";

const GATED = {
  state: "ok",
  server: "mock",
  shed: "box",
  created_at: "2026-11-14T09:00:00Z",
  supported: true,
  mode: "gated",
  mode_words: "Only the hosts in its rule sets",
  rule_sets: [
    { name: "models", built_in: true, origin_words: "built in", entries: [{ host: "api.anthropic.com", ports: [], ports_words: "" }] },
    { name: "staging", built_in: false, origin_words: "defined on the server",
      entries: [{ host: "db.staging.example.test", ports: [5432], ports_words: "port 5432" }, { nope: 1 }] },
    "junk",
  ],
  warnings: [{ kind: "audit", words: "Audit is on: every public host is allowed and recorded." }, { kind: "x" }],
  audit: true,
  gate: { state: "loaded", reason: null },
  refusals: true,
};

test("a gated status reads its sets, entries and warnings, dropping malformed ones", () => {
  const v = readNetwork(GATED);
  assert.equal(v.state, "ok");
  assert.equal(v.mode_words, "Only the hosts in its rule sets");
  assert.deepEqual(v.rule_sets.map((s) => s.name), ["models", "staging"]);
  assert.deepEqual(v.rule_sets[1].entries, [{ host: "db.staging.example.test", ports_words: "port 5432" }]);
  assert.deepEqual(v.warnings, [{ kind: "audit", words: "Audit is on: every public host is allowed and recorded." }]);
  assert.equal(v.refusals, true);
  assert.equal(v.audit, true);
});

test("an older server's answer is the mode alone; gone and junk are told apart", () => {
  const v = readNetwork({ state: "ok", supported: false, mode: "isolated", mode_words: "Internet only", refusals: false });
  assert.equal(v.supported, false);
  assert.deepEqual([v.rule_sets, v.warnings, v.refusals], [[], [], false]);
  assert.deepEqual(readNetwork({ state: "gone", words: "This shed is gone." }), { state: "gone", words: "This shed is gone." });
  assert.equal(readNetwork(null), null);
  assert.equal(readNetwork({ state: "ok" }), null);
  assert.equal(readNetwork([1]), null);
});

test("refusals read their rows, counts and labels", () => {
  const v = readRefusals({
    state: "ok",
    rows: [
      { target: "evil.example.test", port_words: "443", reason_words: "not in a rule set", would: false, count: 2, latest: "2026-12-03T10:00:56Z" },
      { target: "", port_words: "443", reason_words: "no server name", would: true, count: 1, latest: "2026-12-03T10:00:42Z" },
      7,
    ],
    read: 3, limit: 50, at_limit: false, empty_words: "Nothing refused", would_words: "would have been refused",
  });
  assert.equal(v.rows.length, 2);
  assert.equal(countText(v.rows[0].count), "×2");
  assert.equal(countText(v.rows[1].count), "");
  assert.equal(v.rows[0].absent, false);
  assert.equal(v.rows[1].absent, true, "no target: the section's own marker");
  assert.equal(v.truncated, false);
  assert.equal(v.incomplete_words, null);
  assert.equal(v.rows[1].would, true);
  assert.equal(limitNote(v), null);
  assert.equal(limitNote({ ...v, at_limit: true }), "The newest 50 refusals.");
});

test("busy and gone are states, not failures", () => {
  assert.deepEqual(readRefusals({ state: "busy" }), { state: "busy" });
  assert.equal(readRefusals({ state: "gone" }).state, "gone");
  assert.equal(readRefusals({ state: "later" }), null);
  assert.equal(REFUSALS_REFRESH_MS, 5000);
});

test("an incomplete scan is labelled, and an empty one never says nothing refused", () => {
  const v = readRefusals({ state: "ok", rows: [], read: 0, limit: 50, at_limit: false, truncated: true,
    incomplete_words: "Older refusals were not read.", empty_words: "No refusals in what was read" });
  assert.equal(v.truncated, true);
  assert.equal(v.incomplete_words, "Older refusals were not read.");
  assert.notEqual(v.empty_words, "Nothing refused");
  // A core that sent no words still reads as incomplete.
  const bare = readRefusals({ state: "ok", rows: [], truncated: true });
  assert.equal(bare.incomplete_words, "Older refusals were not read.");
  assert.equal(bare.empty_words, "No refusals in what was read");
});

test("a failure is one bounded, cleaned line", () => {
  assert.equal(failureWords("a\u202Eb\u0007c\nd"), "abcd");
  const long = failureWords("x".repeat(1 << 20));
  assert.ok(long.length <= 240, String(long.length));
  assert.equal(failureWords({}), "The read failed.");
  assert.equal(failureWords(""), "The read failed.");
});

// ---- the refresh ----------------------------------------------------------

const CREATED = "2026-11-14T09:00:00Z";
const status = (extra = {}) => ({ ...GATED, audit: false, ...extra });
const okRefusals = (rows) => ({ state: "ok", rows, read: rows.length, limit: 50, at_limit: false,
  truncated: false, empty_words: "Nothing refused", would_words: "would have been refused" });
const row = (target) => ({ target, port_words: "443", reason_words: "not in a rule set", would: false, count: 1, latest: CREATED });

/** A deferred promise the test settles by hand. */
function deferred() {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}

function harness({ show, refusals, visible = async () => true }) {
  const got = { views: [], refusals: [], errors: [], reads: 0, calls: { show: 0, refusals: [] } };
  const r = networkRefresher(
    {
      show: () => { got.calls.show += 1; return show(); },
      refusals: (at, audit) => { got.calls.refusals.push([at, audit]); return refusals(at, audit); },
      visible,
    },
    {
      view: (v) => got.views.push(v),
      viewError: (w) => got.errors.push(w),
      refusals: (x) => got.refusals.push(x),
      refusalsError: (w) => got.errors.push(w),
      read: () => { got.reads += 1; },
    },
  );
  return { r, got };
}

test("a slow read (seven seconds) overlapping the next tick: that tick reads nothing", async () => {
  const slow = deferred();
  const { r, got } = harness({ show: async () => status(), refusals: () => slow.promise });
  const first = r.tick();
  await new Promise((res) => setTimeout(res, 0));
  // The next tick (five seconds on) finds a refresh in flight: skipped, nothing sent.
  await r.tick();
  await r.tick();
  assert.equal(got.calls.show, 1);
  assert.equal(got.calls.refusals.length, 1);
  slow.resolve(okRefusals([row("a.example.test")]));
  await first;
  assert.equal(got.refusals.length, 1);
  // Once it is done the next tick reads again, status first.
  await r.tick();
  assert.equal(got.calls.show, 2);
  assert.equal(got.calls.refusals.length, 2);
});

test("gone sticks: a later tick reads nothing, and no older answer can follow it", async () => {
  const answers = [okRefusals([row("a.example.test")]), { state: "gone", words: "This shed is gone." }];
  const { r, got } = harness({ show: async () => status(), refusals: async () => answers.shift() });
  await r.tick();
  await r.tick();
  assert.equal(got.refusals.at(-1).state, "gone");
  assert.equal(r.done(), true);
  await r.tick();
  await r.tick();
  assert.equal(got.calls.show, 2);
  assert.equal(got.calls.refusals.length, 2);
  assert.equal(got.refusals.at(-1).state, "gone");
  // A status that answers gone stops it too.
  const g = harness({ show: async () => ({ state: "gone", words: "This shed is gone." }), refusals: async () => okRefusals([]) });
  await g.r.tick();
  await g.r.tick();
  assert.equal(g.got.calls.show, 1);
  assert.equal(g.got.calls.refusals.length, 0);
  assert.equal(g.r.done(), true);
});

test("each tick reads the status first and the refusals with that status's audit and incarnation", async () => {
  const statuses = [status(), status({ audit: true, warnings: [{ kind: "audit", words: "Audit is on" }] }),
    status({ warnings: [{ kind: "gate", words: "The gate is not running for this shed, so the shed is closed." }] })];
  const { r, got } = harness({ show: async () => statuses.shift(), refusals: async () => okRefusals([]) });
  await r.tick();
  await r.tick();
  await r.tick();
  assert.deepEqual(got.calls.refusals, [[CREATED, false], [CREATED, true], [CREATED, false]]);
  // GATED carries an audit warning of its own; the third status's gate warning shows.
  assert.deepEqual(got.views.map((v) => v.warnings.map((w) => w.kind)), [["audit"], ["audit"], ["gate"]]);
});

test("hidden: no read; closed: what is in flight is dropped", async () => {
  let shown = false;
  const { r, got } = harness({ show: async () => status(), refusals: async () => okRefusals([]), visible: async () => shown });
  await r.tick();
  assert.equal(got.calls.show, 0, "a window closed to the tray reads nothing");
  shown = true;
  await r.tick();
  assert.equal(got.calls.show, 1);
  const slow = deferred();
  const h = harness({ show: async () => status(), refusals: () => slow.promise });
  const t = h.r.tick();
  await new Promise((res) => setTimeout(res, 0));
  h.r.stop();
  slow.resolve(okRefusals([row("late.example.test")]));
  await t;
  assert.equal(h.got.refusals.length, 0, "an answer after close lands nowhere");
  assert.equal(h.r.done(), true);
});

test("a shed that is not gated is read once", async () => {
  const { r, got } = harness({ show: async () => ({ ...GATED, mode: "open", refusals: false, rule_sets: [], warnings: [] }), refusals: async () => okRefusals([]) });
  await r.tick();
  await r.tick();
  assert.equal(got.calls.show, 1);
  assert.equal(got.calls.refusals.length, 0);
  assert.equal(r.done(), true);
});
