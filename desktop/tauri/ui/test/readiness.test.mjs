/* The dashboard's readiness holds (`src/lib/readiness.ts`), on node's own test
 * runner over what `npm test` emits.
 *
 * The rules: the pane is reported once every hold is released; a registration
 * that fails, or an effect cleaned up first, still releases its hold; and the
 * pane is the only thing a hold keeps back. That last part is where the bridge
 * calls these helpers (`useUiBridge` awaits nothing on a hold; its first shed
 * list and reports go out as before): the shedtest cells read it end to end. */
import test from "node:test";
import assert from "node:assert/strict";

import { createReadiness, holdWhile, reportedPane } from "../dist-test/readiness.js";

/** Whether `p` has resolved once pending callbacks have run. */
async function resolved(p) {
  let done = false;
  void p.then(() => { done = true; });
  await new Promise((r) => setImmediate(r));
  return done;
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

test("with no hold the doors count as attached", async () => {
  assert.equal(await resolved(createReadiness().attached()), true);
});

test("a hold keeps readiness back until it is released, and releasing twice is a no-op", async () => {
  const r = createReadiness();
  const a = r.hold();
  const b = r.hold();
  const live = r.attached();
  assert.equal(await resolved(live), false);
  a();
  a();
  assert.equal(await resolved(live), false, "one release twice must not count as two");
  b();
  assert.equal(await resolved(live), true);
});

test("a registration releases its hold once its listeners are attached", async () => {
  const r = createReadiness();
  const reg = deferred();
  holdWhile(r, () => reg.promise, () => assert.fail("no error expected"));
  const live = r.attached();
  assert.equal(await resolved(live), false);
  reg.resolve();
  assert.equal(await resolved(live), true);
});

test("a registration that fails is reported and still releases its hold", async () => {
  const r = createReadiness();
  const errors = [];
  const reg = deferred();
  holdWhile(r, () => reg.promise, (e) => errors.push(e));
  const live = r.attached();
  const boom = new Error("listen refused");
  reg.reject(boom);
  assert.equal(await resolved(live), true, "a failed registration must not hold readiness forever");
  assert.deepEqual(errors, [boom]);
});

test("an effect cleaned up before its registration ends releases at once", async () => {
  const r = createReadiness();
  const reg = deferred();
  const release = holdWhile(r, () => reg.promise, () => {});
  const live = r.attached();
  release(); // the effect's cleanup
  assert.equal(await resolved(live), true);
  reg.resolve(); // the late end releases nothing more
  const again = r.hold();
  assert.equal(await resolved(r.attached()), false, "a new hold still counts");
  again();
});

test("only the reported pane waits for the doors", () => {
  assert.equal(reportedPane("sheds", false), null);
  assert.equal(reportedPane("sheds", true), "sheds");
  assert.equal(reportedPane("credentials", true), "credentials");
});
