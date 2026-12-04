/* A shed's network as its detail's Network section draws it (plan 043 §3.9).
 *
 * Every word the section shows (what a mode means, a set's origin, the warnings, a
 * refusal's reason in plain words, the audit label) is decided once in the shared
 * Rust core (`shed_desktop_core::network`) and arrives with `network.show` and
 * `network.refusals`. What is here is reading those answers defensively, the
 * refresh's timing and a refusal's time and count as shown. Pure and dependency-free
 * so node's own test runner pins it (`test/network.test.mjs`). */

/** How often a gated shed's status and refusals are read again while the section is
 *  on screen (and the window shown). */
export const REFUSALS_REFRESH_MS = 5000;

/** The longest failure text the section shows: the core's words are fixed, but a
 *  failure from the bridge itself is not, so it is bounded here too. */
const FAILURE_MAX = 240;

/** One entry of a rule set: a host, and its ports where given. */
export type RuleEntry = { host: string; ports_words: string };
/** A rule set: its name, where it is defined, and its entries. */
export type RuleSet = { name: string; built_in: boolean; origin_words: string; entries: RuleEntry[] };
/** A warning the section shows (`fence`, `missing_set`, `policy`, `audit`, `gate`). */
export type NetworkWarning = { kind: string; words: string };

/** `network.show`'s answer. `supported` false: an older server, which has no network
 *  routes, so only the mode is shown. `refusals`: the shed is gated on a server with
 *  the routes, so its recent refusals are read. */
export type NetworkView =
  | { state: "gone"; words: string }
  | {
      state: "ok";
      created_at: string;
      supported: boolean;
      mode: string;
      mode_words: string;
      rule_sets: RuleSet[];
      warnings: NetworkWarning[];
      audit: boolean;
      refusals: boolean;
    };

/** One folded refusal row. `absent`: the decision named no host and no address
 *  (drawn as the section's own marker, never as a name). */
export type RefusalRow = {
  target: string;
  absent: boolean;
  port_words: string;
  reason_words: string;
  would: boolean;
  count: number;
  latest: string;
};

/** `network.refusals`'s answer: `busy` keeps what is shown (read again next time). */
export type RefusalsView =
  | { state: "gone"; words: string }
  | { state: "busy" }
  | {
      state: "ok";
      rows: RefusalRow[];
      read: number;
      limit: number;
      at_limit: boolean;
      /** The server's scan stopped before the start of the log: older refusals may
       *  exist that were not read. */
      truncated: boolean;
      incomplete_words: string | null;
      empty_words: string;
      would_words: string;
    };

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : null);
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

/** `network.show`'s answer as the section takes it, or null when it is not one. */
export function readNetwork(raw: unknown): NetworkView | null {
  const r = obj(raw);
  if (!r) return null;
  if (r.state === "gone") return { state: "gone", words: str(r.words) || "This shed is gone." };
  if (r.state !== "ok" || !str(r.mode)) return null;
  return {
    state: "ok",
    created_at: str(r.created_at),
    supported: r.supported === true,
    mode: str(r.mode),
    mode_words: str(r.mode_words),
    rule_sets: arr(r.rule_sets).flatMap((s) => {
      const o = obj(s);
      if (!o || !str(o.name)) return [];
      return [{
        name: str(o.name),
        built_in: o.built_in === true,
        origin_words: str(o.origin_words),
        entries: arr(o.entries).flatMap((e) => {
          const x = obj(e);
          return x && str(x.host) ? [{ host: str(x.host), ports_words: str(x.ports_words) }] : [];
        }),
      }];
    }),
    warnings: arr(r.warnings).flatMap((w) => {
      const o = obj(w);
      return o && str(o.words) ? [{ kind: str(o.kind), words: str(o.words) }] : [];
    }),
    audit: r.audit === true,
    refusals: r.refusals === true,
  };
}

/** `network.refusals`'s answer as the section takes it, or null when it is not one. */
export function readRefusals(raw: unknown): RefusalsView | null {
  const r = obj(raw);
  if (!r) return null;
  if (r.state === "gone") return { state: "gone", words: str(r.words) || "This shed is gone." };
  if (r.state === "busy") return { state: "busy" };
  if (r.state !== "ok") return null;
  const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
  return {
    state: "ok",
    rows: arr(r.rows).flatMap((x) => {
      const o = obj(x);
      if (!o) return [];
      return [{
        target: str(o.target),
        absent: o.absent === true || !str(o.target),
        port_words: str(o.port_words),
        reason_words: str(o.reason_words),
        would: o.would === true,
        count: Math.max(1, num(o.count)),
        latest: str(o.latest),
      }];
    }),
    read: num(r.read),
    limit: num(r.limit),
    at_limit: r.at_limit === true,
    truncated: r.truncated === true,
    incomplete_words: r.truncated === true ? str(r.incomplete_words) || "Older refusals were not read." : null,
    empty_words: str(r.empty_words) || (r.truncated === true ? "No refusals in what was read" : "Nothing refused"),
    would_words: str(r.would_words) || "would have been refused",
  };
}

/** The marker drawn for a refusal that named no destination. It is drawn apart from
 *  a name (unquoted, in its own style), so no host a shed asks for can look like it. */
export const ABSENT_TARGET = "no name given";

/** A failure as the section shows it: one line, format and control characters
 *  dropped, bounded. */
export function failureWords(e: unknown): string {
  const raw = typeof e === "string" ? e : e instanceof Error ? e.message : "The read failed.";
  // eslint-disable-next-line no-control-regex
  const clean = raw.replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, "").trim();
  if (!clean) return "The read failed.";
  return clean.length > FAILURE_MAX ? `${clean.slice(0, FAILURE_MAX - 1)}…` : clean;
}

/** A folded row's count as shown: nothing for one, `×n` for more. */
export function countText(count: number): string {
  return count > 1 ? `×${count}` : "";
}

/** The note under a list that reached its limit: only the newest were read. */
export function limitNote(v: RefusalsView): string | null {
  return v.state === "ok" && v.at_limit ? `The newest ${v.limit} refusals.` : null;
}

/** What one refresh of the section reads with, injected so the refresh is pinned by
 *  node's test runner. */
export type NetworkReads = {
  /** `network.show` for the shed's incarnation. Throws a failure to read it. */
  show: () => Promise<unknown>;
  /** `network.refusals` for the incarnation and audit filter the status named. */
  refusals: (createdAt: string, audit: boolean) => Promise<unknown>;
  /** Whether the dashboard window is shown (not closed to the tray). */
  visible: () => Promise<boolean>;
};

/** What a refresh found, handed to the section. */
export type NetworkSink = {
  view: (v: NetworkView) => void;
  viewError: (words: string) => void;
  refusals: (r: Exclude<RefusalsView, { state: "busy" }>) => void;
  refusalsError: (words: string) => void;
  /** A refusals read finished (whatever it answered, busy included). */
  read: () => void;
};

/** The section's refresh: one at a time. Each `tick` reads the status, then (for a
 *  gated shed) the refusals with THAT status's incarnation and audit filter; a tick
 *  while one is in flight, while the window is hidden, after `gone` or after the
 *  shed turned out not to be gated does nothing; `stop` (unmount, close) drops what
 *  any read still in flight answers. `done()` says no tick will read again. */
export function networkRefresher(reads: NetworkReads, sink: NetworkSink) {
  let inFlight = false;
  let stopped = false;
  let finished = false; // gone, or a status that needs no refresh (not gated)
  const tick = async (): Promise<void> => {
    if (stopped || finished || inFlight) return;
    inFlight = true;
    try {
      const shown = await reads.visible().catch(() => true); // fail open on a probe error
      if (stopped || !shown) return;
      let raw: unknown;
      try {
        raw = await reads.show();
      } catch (e) {
        if (!stopped) sink.viewError(failureWords(e));
        return;
      }
      if (stopped) return;
      const v = readNetwork(raw);
      if (!v) {
        sink.viewError("The server's answer could not be read.");
        return;
      }
      sink.view(v);
      if (v.state === "gone") {
        finished = true;
        return;
      }
      if (!v.refusals || !v.created_at) {
        finished = true;
        return;
      }
      let r: RefusalsView | null;
      try {
        r = readRefusals(await reads.refusals(v.created_at, v.audit));
      } catch (e) {
        if (stopped) return;
        sink.read();
        sink.refusalsError(failureWords(e));
        return;
      }
      if (stopped) return;
      sink.read();
      if (!r) {
        sink.refusalsError("The server's answer could not be read.");
        return;
      }
      if (r.state === "busy") return; // keep what is shown; read again next time
      if (r.state === "gone") finished = true;
      sink.refusals(r);
    } finally {
      inFlight = false;
    }
  };
  return {
    tick,
    stop: () => {
      stopped = true;
    },
    done: () => stopped || finished,
  };
}
