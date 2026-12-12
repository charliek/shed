/* The Credentials view's view-model (plan 040 §3.9): every decision the view makes,
 * in four parts the way the account service's page has them.
 *
 *  1. Where: who answers for you on each configured server, the words and the one
 *     action each row offers, and the fixed words for every refusal (a closed list of
 *     codes and classes: never a server's text).
 *  2. What: each provider, from its descriptor (`delivery.describe`): its state, its
 *     scope and where it lands in words, its form as a draft, what the form requires
 *     before the provider can be turned on, and the `delivery.toml` table a draft
 *     writes. A stored passphrase command never leaves the backend: the view sees the
 *     marker [COMMAND_KEPT] and sends it back to keep the command. A credential plugin
 *     (plan 042 §4.4) is a row under the five, drawn from its own descriptor; the app
 *     never shows its command or its environment.
 *  3. Check: what a Check sends (a shed, or a server with a backend and a repo), what
 *     it says before it runs, and its result in words with the details behind them.
 *  4. Recent deliveries: the answers this machine gave (`delivery.recent`), in words.
 *
 * Pure and dependency-free (node's own test runner pins it, `test/credentials.test.mjs`),
 * so the components over it are plain and a port to another toolkit is a port of this
 * module and a redraw. Nothing here ever carries a delivered value. */

import type { SourceRow, SourceStatus } from "./sources";

/* ---- shared ----------------------------------------------------------------- */

const obj = (v: unknown): Record<string, unknown> | null =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
const str = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** `rec[key]` when `rec` has it as its OWN property, else undefined: a provider or a
 *  field may be named `constructor` or `toString`, which a plain lookup would find on
 *  every object. */
export function own<T>(rec: Readonly<Record<string, T>>, key: string): T | undefined {
  return Object.prototype.hasOwnProperty.call(rec, key) ? rec[key] : undefined;
}
const has = (rec: object, key: string): boolean => Object.prototype.hasOwnProperty.call(rec, key);

/** Whether a provider's request is under way: its entry is there and true (an entry
 *  is removed when its request ends, [doneBusy]). */
export function isBusy(busy: Readonly<Record<string, boolean>>, name: string): boolean {
  return own(busy, name) === true;
}

/** `busy` with `name`'s request ended: its entry removed, so nothing of it is left to
 *  hold a later action back. */
export function doneBusy(busy: Readonly<Record<string, boolean>>, name: string): Record<string, boolean> {
  const next = { ...busy };
  delete next[name];
  return next;
}

/** White space as the app's Rust core trims it (`str::trim`: Unicode White_Space,
 *  U+0085 included, U+FEFF not), so what the view sends and what the app reads are
 *  the same text. */
const RUST_SPACE = "\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000";
const RUST_TRIM = new RegExp(`^[${RUST_SPACE}]+|[${RUST_SPACE}]+$`, "g");
export function rustTrim(s: string): string {
  return s.replace(RUST_TRIM, "");
}

/** Control and Unicode format characters out of text that came from elsewhere. */
export function clean(s: string): string {
  return s.replace(/[\p{Cc}\p{Cf}]/gu, "");
}

/** Bytes in words. */
export function formatSize(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "";
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

/** A contract time (`2026-11-25T10:00:00Z`) as the view prints it. */
export function whenText(at: string): string {
  const m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?Z$/.exec(at);
  return m ? `${m[1]} ${m[2]} UTC` : at;
}

/** The three backends, in the order the view ticks them. */
export const BACKENDS = ["vz", "firecracker", "remote"] as const;
export const BACKEND_LABEL: Record<string, string> = { vz: "VZ", firecracker: "Firecracker", remote: "Cloud" };

/* ---- 1. Where ---------------------------------------------------------------- */

/** Who answers on a server (`sources.list`'s `kind`). */
const WHERE_KINDS = ["this_machine", "other_machine", "service", "nobody", "unsupported", "unknown"] as const;
export type WhereKind = (typeof WHERE_KINDS)[number];
const isWhereKind = (k: unknown): k is WhereKind => (WHERE_KINDS as readonly unknown[]).includes(k);

/** One `sources.list` row as the source rows (`sources.ts`) hold it: the reconciliation
 *  fields, plus who answers (`kind`), the account service's URL and state, this
 *  machine's stream to it and whether this machine stopped answering there. `error` is
 *  the fixed words of the row's error class, never the server's. */
export type WhereRow = SourceRow;

/** The fixed words for a row's error class (`shed_app::SOURCE_ERROR_CLASSES`). */
export function rowErrorText(cls: string): string {
  switch (cls) {
    case "unreachable":
      return "The server could not be reached, or its answer could not be read.";
    case "busy":
      return "The server is busy; it is asked again later.";
    case "unauthorized":
      return "The server refused this app's credentials.";
    case "forbidden":
      return "The server does not let this client see who answers.";
    case "source_is_service":
      return "The account service answers for you on this server.";
    case "refused":
      return "The server refused to say who answers.";
    default:
      return "The server could not be asked who answers.";
  }
}

function machine(v: unknown): { id: string; name: string } | null {
  const o = obj(v);
  if (!o) return null;
  return { id: clean(typeof o.id === "string" ? o.id : ""), name: clean(typeof o.name === "string" ? o.name : "") };
}

/** A `sources.list` row as a [WhereRow]. A server older than sources is listed (with
 *  its kind), never hidden. */
export function whereRowOf(raw: unknown): WhereRow | null {
  const o = obj(raw);
  const host = o && str(o.server);
  if (!o || !host) return null;
  const kind = isWhereKind(o.kind) ? o.kind : "unknown";
  const stream = obj(o.stream);
  const cls = str(o.error);
  const m = machine(o.machine);
  return {
    host,
    supported: true,
    source: kind === "this_machine" || kind === "other_machine" ? m : null,
    this_machine: kind === "this_machine",
    connected: o.connected === true,
    busy: o.busy === true,
    unreachable: o.unreachable === true,
    error: kind === "unknown" && cls ? rowErrorText(cls) : null,
    kind,
    url: kind === "service" ? (str(o.url) ? clean(o.url as string) : null) : null,
    state: kind === "service" ? str(o.state) : null,
    can_use: typeof o.can_use === "boolean" ? o.can_use : kind !== "service",
    fallback: o.fallback === "service" && (kind === "this_machine" || kind === "other_machine") ? "service" : null,
    paused: o.paused === true,
    stream: stream ? str(stream.state) : null,
    stream_error: stream ? str(stream.last_error) : null,
  };
}

/** `sources.list` as the source reader's status: the rows, and this machine. */
export function whereStatusOf(
  raw: unknown,
): (SourceStatus & { paused_error: string | null; config_error: string | null }) | undefined {
  const o = obj(raw);
  if (!o || !Array.isArray(o.servers)) return undefined;
  return {
    rows: o.servers.map(whereRowOf).filter((r): r is WhereRow => r !== null),
    this_machine: machine(o.this_machine),
    this_machine_error: str(o.this_machine_error),
    paused_error: str(o.paused_error),
    config_error: str(o.config_error),
  };
}

/** The words for a shed config that could not be read (`config_error`), or null: the
 *  rows are then the servers it last listed, and nothing is sent until it reads. */
export function configErrorText(e: string | null): string | null {
  return e
    ? "Your shed config cannot be read, so these are the servers it last listed. Fix it; until it reads, Answer from here and Stop answering from here are refused."
    : null;
}

/** A move's answer (`source.use`'s `row`, the server's document after the move) as a
 *  [WhereRow]: this machine, connected or not yet. */
export function whereRowOfMove(raw: unknown, host: string): WhereRow {
  const o = obj(raw) ?? {};
  const m = machine(o.source);
  const mine = o.this_machine === true;
  return {
    host,
    supported: true,
    source: m,
    this_machine: mine,
    connected: o.connected === true,
    busy: false,
    unreachable: false,
    error: null,
    kind: mine ? "this_machine" : m ? "other_machine" : "nobody",
    url: null,
    state: null,
    can_use: true,
    // A person's move answers the machine's document with the account service as its
    // fallback (`shed_app::HostSource.fallback`).
    fallback: m && obj(o.fallback) ? "service" : null,
    paused: false,
    stream: null,
    stream_error: null,
  };
}

/** Who answers on a row, from what the row shows now (an optimistic move or stop
 *  included). */
export function whereKind(r: WhereRow): WhereKind {
  if (isWhereKind(r.kind)) return r.kind;
  if (r.this_machine) return "this_machine";
  return r.source ? "other_machine" : "nobody";
}

/** This machine's stream to a server, in words. */
/** A stream the server and this app could not agree a delivery version on
 *  (`version_unsupported`): a server older than v0.15 (its stream did not confirm
 *  version 3), or one that no longer speaks this app's version (a 426). The class does
 *  not say which, so the words name the side to upgrade in each case. */
const VERSION_REASON =
  "the server and this app share no delivery version (upgrade the shed server if it is older than v0.15; otherwise upgrade this app)";
/** The version words on this machine's own row (its stream). */
export const VERSION_UNSUPPORTED_TEXT = `not connected: ${VERSION_REASON}`;
/** The version words on any other row: this machine could not answer there. */
export const VERSION_UNSUPPORTED_ELSEWHERE = `this machine cannot answer here: ${VERSION_REASON}`;

/** Whether this machine's stream last ended for want of a common delivery version and
 *  has not connected since (nor been stopped). Whatever the row's kind (a 426 can come
 *  before any binding, and settles the stream in the `service` state), it is said. */
export function versionRefused(state: string | null | undefined, lastError?: string | null): boolean {
  return lastError === "version_unsupported" && state !== "connected" && state !== "stopped";
}

export function streamText(state: string | null | undefined, lastError?: string | null): string {
  if (versionRefused(state, lastError)) return VERSION_UNSUPPORTED_TEXT;
  switch (state) {
    case "connected":
      return "connected";
    case "connecting":
    case null:
    case undefined:
      return "connecting";
    case "not_bound":
      return "not answering: another machine is bound";
    case "duplicate":
      return "not answering: the server holds another stream for this machine";
    case "service":
      return "not answering: the account service answers";
    case "stopped":
      return "stopped";
    case "offline":
      return lastError ? `not connected (${lastError.replace(/_/g, " ")})` : "not connected";
    default:
      return state.replace(/_/g, " ");
  }
}

/** One Where row, as the view draws it. */
export type WhereView = {
  server: string;
  kind: WhereKind;
  /** Who answers, in words; a machine's name is `name`, drawn as a text node. */
  who: string;
  name: string | null;
  url: string | null;
  /** The line under it: the stream, "not delivering", a pause, an older server. */
  detail: string | null;
  /** What the row's action would change, in one line (plan 042 §3.7; no confirmation
   *  dialog): this machine answering instead of the account service, or the service
   *  answering again after a stop. */
  note: string | null;
  notDelivering: boolean;
  /** The last thing known, kept while the server cannot say (or, with nothing known
   *  yet, a row that says the server cannot be reached). */
  unreachable: boolean;
  retrying: boolean;
  /** This machine stopped answering on that server, whoever answers there now. */
  paused: boolean;
  /** The actions the row offers, in order (none, one, or, for a stop whose outcome is
   *  uncertain, Answer from here before Stop answering from here). */
  actions: WhereAction[];
  /** Why the row is in error: fixed words. */
  error: string | null;
};

/** One action of a Where row: "Answer from here" (`use`) or "Stop answering from here"
 *  (`unbind`). */
export type WhereAction = { id: "use" | "unbind"; label: string; enabled: boolean };

/** The line on an account service's row where a machine of yours may answer instead. */
export const WOULD_ANSWER_INSTEAD = "This machine would answer here instead of the account service.";
/** The line beside "Stop answering from here" where the account service is the fallback. */
export const SERVICE_IF_YOU_STOP = "The account service answers here if you stop.";

/** One row as the view draws it. `moving`: a move or a stop of this row is in flight
 *  (the row shows its optimistic result); `canUse`: this machine has an identity, a
 *  machine may answer there and this one is not already the source (`sources.ts`'s
 *  rule); `refusal`: the last refused action's fixed words. Where the account service
 *  answers there is no action unless the server allows a machine instead (`can_use`:
 *  then "Answer from here", with the line saying what it changes), and none on a server
 *  older than sources. Where the account service is the fallback, "Stop answering from
 *  here" is offered on this machine's row only, with the line saying the service
 *  answers again. */
export function whereView(
  r: WhereRow,
  o: { moving: boolean; canUse: boolean; refusal: string | null; stopUnverified?: boolean; canStop?: boolean },
): WhereView {
  const kind = whereKind(r);
  const name = r.source ? r.source.name || "an unnamed machine" : null;
  let who: string;
  let detail: string | null = null;
  switch (kind) {
    case "this_machine":
      who = "This machine answers here";
      detail = o.moving ? "switching…" : r.stream ? streamText(r.stream, r.stream_error) : r.connected ? "connected" : "not connected yet";
      break;
    case "other_machine":
      who = "Another machine answers here:";
      detail = r.connected ? "connected" : "not connected";
      break;
    case "service":
      who = "The account service answers here";
      detail = r.state === "not_delivering" ? "It is not delivering to this server." : null;
      break;
    case "nobody":
      who = "Nobody answers here";
      detail = r.paused
        ? "This machine stopped answering here."
        : "The first of your machines to connect answers.";
      break;
    case "unsupported":
      who = "This server is older than credential sources";
      break;
    default:
      who = r.unreachable ? "This server cannot be reached" : "Who answers here is not known";
  }
  // Z13: where this machine's stream found no common delivery version, every row says
  // which side to upgrade (this machine's own says it through `streamText`). Where
  // nobody answers, or the server is older than sources or not known, the line's other
  // words would mislead (this machine cannot be the first to connect), so it replaces
  // them; where another machine or the account service answers it is added, since
  // "Answer from here" would bind a machine that cannot answer.
  if (kind !== "this_machine" && !o.moving && versionRefused(r.stream, r.stream_error)) {
    detail = detail && (kind === "other_machine" || kind === "service")
      ? `${detail} · ${VERSION_UNSUPPORTED_ELSEWHERE}`
      : VERSION_UNSUPPORTED_ELSEWHERE.charAt(0).toUpperCase() + VERSION_UNSUPPORTED_ELSEWHERE.slice(1);
  }
  // The pause is this machine's, and holds whoever answers there now.
  if (r.paused && kind !== "nobody") {
    detail = detail ? `${detail} · this machine stopped answering here` : "This machine stopped answering here.";
  }
  if (r.unreachable && kind === "unknown") detail = "Nothing is known of it yet.";
  else if (r.unreachable) detail = detail ? `${detail} · cannot reach the server` : "cannot reach the server";
  else if (r.busy) detail = detail ? `${detail} · the server is busy, retrying` : "the server is busy, retrying";
  // No action where only the account service answers, on a server older than sources,
  // or on one that cannot be reached now (the server could not take it). Where the
  // service answers and a machine may instead, "Answer from here" binds this one. Where this
  // machine is bound and yet stopped answering (a stop whose outcome was uncertain),
  // "Answer from here" undoes the pause, and "Stop answering from here" tries again.
  // Where another machine answers and this one has not stopped there, it can stop (a
  // pause only: that machine's binding is never cleared).
  const actions: WhereAction[] = [];
  const allowed = typeof r.can_use === "boolean" ? r.can_use : kind !== "service";
  const fallback = r.fallback === "service";
  let note: string | null = null;
  if (r.unreachable || kind === "unsupported" || (kind === "service" && !allowed)) {
    // none
  } else if (kind === "service") {
    actions.push({ id: "use", label: o.moving ? "Stopping…" : "Answer from here", enabled: !o.moving && o.canUse });
    note = WOULD_ANSWER_INSTEAD;
  } else if (kind === "this_machine") {
    if (r.paused && !o.moving) actions.push({ id: "use", label: "Answer from here", enabled: o.canUse });
    actions.push({ id: "unbind", label: o.moving ? "Switching…" : "Stop answering from here", enabled: !o.moving });
    if (fallback && !o.moving) note = SERVICE_IF_YOU_STOP;
  } else {
    actions.push({ id: "use", label: o.moving ? "Stopping…" : "Answer from here", enabled: !o.moving && o.canUse });
    // Where another machine answers and this one has not stopped there (not where the
    // account service is the fallback: a person's stop is offered on this machine's
    // row only); and on any row whose last stop could not be confirmed
    // (`stopUnverified`, `sources.ts`'s `stopRetryable`: the same rule as `canStop`),
    // to try again.
    // The view passes `sources.ts`'s `canStop`, the rule a press is dispatched by.
    const stoppable = o.canStop
      ?? ((kind === "other_machine" && !r.paused && !fallback) || (!!o.stopUnverified && !fallback));
    if (stoppable && !o.moving) {
      actions.push({ id: "unbind", label: "Stop answering from here", enabled: true });
    }
  }
  return {
    server: r.host,
    kind,
    who,
    name: kind === "other_machine" ? name : null,
    url: kind === "service" ? (r.url ?? null) : null,
    detail,
    note,
    notDelivering: kind === "service" && r.state === "not_delivering",
    unreachable: !!r.unreachable,
    retrying: r.busy,
    paused: !!r.paused,
    actions,
    error: o.refusal ?? r.error,
  };
}

/** The fixed words for a refused "Answer from here" or "Stop answering from here", by
 *  the refusal's code (`source.use` / `source.unbind`): a closed list, never the
 *  server's text. */
export function refusalText(code: string, server: string, what: "use" | "unbind"): string {
  const act = what === "use" ? "move" : "stop";
  switch (code) {
    case "source_is_service":
      return `The account service answers for you on ${server}; no machine does there.`;
    case "unsupported":
      return `${server} is older than credential sources.`;
    case "source_machine_not_found":
      return `${server} has not seen this machine yet: its delivery stream has not reached that server. Check the server, then try again.`;
    case "machine_not_introduced":
      return `This machine could not be introduced to ${server}, so it cannot answer there yet. Check that its stream to ${server} connects, then try again.`;
    case "source_unreadable":
      return `${server}'s credential source could not be read, so nothing was changed. Try again.`;
    case "pause_not_undone":
      return `The account service answers for you on ${server}, so this machine did not need to stop there, but that could not be recorded: it stays stopped there until Answer from here.`;
    case "service_source_moved":
      return `Another machine took over as your credential source on ${server}; nothing was cleared.`;
    case "forbidden":
      return `${server} does not let this client change its credential source.`;
    case "unauthorized":
      return `${server} refused this app's credentials.`;
    case "machine_identity_unavailable":
      return "This machine has no identity, so it cannot answer.";
    case "rebound":
      return `${server} bound this machine again after the stop; it stays stopped here. Try again.`;
    case "source_moved":
      return `Another machine took over as your credential source on ${server}; nothing was cleared, and this machine stays stopped there.`;
    case "moved_after_unbind":
      return `The stop on ${server} cleared this machine, then another machine took over as your credential source; this machine stays stopped there.`;
    case "stream_not_stopped":
      return `This machine's stream to ${server} did not stop in time, so nothing was sent. Try again.`;
    case "bad_request":
      return `${server} is not in your shed config.`;
    case "config_unreadable":
      return "Your shed config cannot be read; fix it, then try again.";
    default:
      return `${server} could not confirm the ${act}; check who answers before trying again.`;
  }
}

/** What a stop's answer (`source.unbind`) says happened: `confirmed` (the binding was
 *  read back, or cleared by a compare-and-clear the server confirmed), `another_machine`
 *  (another machine answers there: nothing was cleared, and this one is paused or not
 *  as `paused` says; the row shows that machine, [stopFoundAnother]), `unsent` (the
 *  binding could not be read, so nothing was sent: `unverified`), or `sent_unconfirmed`
 *  (the unbind was sent and the binding not read back: `verified: false`). */
export function stopOutcome(done: unknown): "confirmed" | "another_machine" | "unsent" | "sent_unconfirmed" {
  const o = obj(done) ?? {};
  if (o.unverified === true) return "unsent";
  if (o.another_machine_answers === true) return "another_machine";
  if (o.verified === false) return "sent_unconfirmed";
  return "confirmed";
}

/** The machine a stop's answer says answers there instead (`previous`, cleaned),
 *  whether this one is paused there now, and whether the account service is that
 *  machine's fallback (`fallback: "service"`). */
export function stopFoundMachine(done: unknown): {
  machine: { id: string; name: string } | null; paused: boolean; fallback: string | null;
} {
  const o = obj(done) ?? {};
  return { machine: machine(o.previous), paused: o.paused === true, fallback: o.fallback === "service" ? "service" : null };
}

/** Who answers after a confirmed stop, and whether this machine is paused there, as the
 *  stop's answer says: the account service where the stop was a person's
 *  (`service_answers`), else nobody. */
export function stopConfirmedAs(done: unknown): { kind: "service" | "nobody"; paused: boolean } {
  const o = obj(done) ?? {};
  return { kind: o.service_answers === true ? "service" : "nobody", paused: o.paused === true };
}

/** The note under a row whose stop could not be confirmed: fixed words, saying whether
 *  the unbind was sent. */
export function stopUnverifiedText(server: string, sent = false): string {
  return sent
    ? `The stop was sent to ${server}, but its binding could not be read back; this machine stays stopped there. Try again.`
    : `${server}'s answer could not be confirmed, so nothing was sent; this machine stays stopped there. Try again.`;
}

/** A refusal as the app's command throws it (`{code, message}`), reduced to its code. */
export function refusalCode(e: unknown): string {
  const o = obj(e);
  return (o && str(o.code)) ?? "action_failed";
}

/** The words for what is wrong with the list of servers this machine stopped
 *  answering on (`paused_error`), or null. */
export function pausedErrorText(e: string | null): string | null {
  if (!e) return null;
  // A change that could not be saved: the list in use still holds, so this machine
  // keeps answering wherever it has not stopped; the change may not outlive the app.
  if (e === "write_failed") {
    return "A change to the list of servers this machine stopped answering on could not be saved. The list in use still holds: this machine answers wherever it has not stopped, but the change may not survive a restart.";
  }
  // The file could not be read: every server is paused until a write.
  return "The list of servers this machine stopped answering on cannot be read, so it answers on none of them. Answer from here on a server to start again.";
}

/* ---- 2. What: the descriptors ------------------------------------------------- */

const FIELD_KINDS = ["text", "secret", "file", "path", "switch", "list"] as const;
export type FieldKind = (typeof FIELD_KINDS)[number];

export interface FieldDesc {
  key: string;
  kind: FieldKind;
  title: string;
  help: string;
  required: boolean;
  place: "machine" | "service" | "both";
  default?: boolean | string;
  choices: string[];
  write_only: boolean;
  entry: FieldDesc[];
  scoped: boolean;
  /** The built-in `files` entries' `mode`: offered as the modes a machine may write
   *  ([MACHINE_MODES]), not as described. No other field, a plugin's named `mode`
   *  included. */
  machineModes: boolean;
}

/** What is known of a credential plugin's `describe` (`delivery.describe`'s `plugin`):
 *  `ok` (its form is its own), `pending` (still running: asked again) or `failed` (its
 *  class, from a closed list). */
export interface PluginState {
  /** `unknown`: listed by the settings, but not by the descriptors this view holds
   *  (registered since they were read); Reload reads it. */
  state: "ok" | "pending" | "failed" | "unknown";
  error: string | null;
  revision: string | null;
}

export interface ProviderDesc {
  name: string;
  title: string;
  summary: string;
  lands: string;
  fields: FieldDesc[];
  /** A credential plugin's describe state; null for the five built-ins. */
  plugin: PluginState | null;
}

function readField(v: unknown, modes = false): FieldDesc | null {
  const o = obj(v);
  const key = o && str(o.key);
  if (!o || !key) return null;
  const place = o.place === "service" || o.place === "both" ? o.place : "machine";
  return {
    key,
    kind: (FIELD_KINDS as readonly unknown[]).includes(o.kind) ? (o.kind as FieldKind) : "text",
    title: str(o.title) ?? key,
    help: str(o.help) ?? "",
    required: o.required === true,
    place,
    default: typeof o.default === "boolean" || typeof o.default === "string" ? o.default : undefined,
    choices: strs(o.choices),
    write_only: o.write_only === true,
    entry: Array.isArray(o.entry)
      ? o.entry.map((e) => readField(e, modes)).filter((f): f is FieldDesc => f !== null)
      : [],
    scoped: o.scoped === true,
    machineModes: modes && key === "mode",
  };
}

function readPlugin(v: unknown): PluginState | null {
  const o = obj(v);
  if (!o) return null;
  const state = o.state === "ok" || o.state === "failed" ? o.state : "pending";
  return { state, error: str(o.error), revision: str(o.revision) };
}

/** `delivery.describe`'s providers, in the order they are asked: the five built-ins,
 *  then each registered plugin in name order. */
export function readDescriptors(raw: unknown): ProviderDesc[] {
  const o = obj(raw);
  const list = o && Array.isArray(o.providers) ? o.providers : [];
  return list
    .map((p) => {
      const d = obj(p);
      const name = d && str(d.name);
      if (!d || !name) return null;
      const plugin = readPlugin(d.plugin);
      // The machine modes are the built-in files provider's entries' alone.
      const modes = plugin === null && name === "files";
      return {
        name,
        title: str(d.title) ?? name,
        summary: str(d.summary) ?? "",
        lands: str(d.lands) ?? "",
        fields: Array.isArray(d.fields)
          ? d.fields.map((f) => readField(f, modes)).filter((f): f is FieldDesc => f !== null)
          : [],
        plugin,
      };
    })
    .filter((d): d is ProviderDesc => d !== null);
}

/** The fixed words while plugins are off (`delivery.describe`'s and
 *  `delivery.settings`'s `plugins_unsafe`), or null. Never the file's text. */
export const PLUGINS_UNSAFE =
  "Plugins are off: delivery.toml (or its directory) can be changed by another user. Run: chmod 600 ~/.config/shed/delivery.toml";
export function pluginsUnsafeText(raw: unknown): string | null {
  const o = obj(raw);
  return o && typeof o.plugins_unsafe === "string" && o.plugins_unsafe !== "" ? PLUGINS_UNSAFE : null;
}

/** Whether any plugin's `describe` is still running: the view asks again every
 *  [DESCRIBE_POLL_MS] while one is. */
export function anyPending(descs: readonly ProviderDesc[]): boolean {
  return descs.some((d) => d.plugin?.state === "pending");
}
export const DESCRIBE_POLL_MS = 1000;
/** How often the open view reads Recent deliveries again (`delivery.recent`, a read of
 *  the app's own memory): an answer given while the view is open shows within it. */
export const RECENT_POLL_MS = 2000;

/** What the plugins' descriptors are now, as one key: when it moves (a describe
 *  answered, a reload, a hand edit of a registration) the settings are read again, so
 *  each plugin's form is drawn from the descriptor it now has. */
export function pluginsKey(descs: readonly ProviderDesc[]): string {
  return JSON.stringify(descs.filter((d) => d.plugin).map((d) => [d.name, d.plugin?.state, d.plugin?.revision]));
}

/** The words for a plugin's describe, under its row: none when it described itself. */
export function pluginStateText(p: PluginState | null): string | null {
  if (!p || p.state === "ok") return null;
  if (p.state === "pending") return "Reading what this plugin needs…";
  if (p.state === "unknown") return "This plugin was registered since this view was read. Reload it to see its form.";
  return `This plugin could not describe itself (${p.error ?? "unknown"}).`;
}

const onMachine = (f: FieldDesc) => f.place === "machine" || f.place === "both";

/** The fields a machine's form shows, in order. */
export function machineFields(d: ProviderDesc): FieldDesc[] {
  return d.fields.filter(onMachine);
}

/** A list field's entries' machine fields (the files' from, to, base, mode; a gate
 *  key's variable, host, header, scheme). */
export function entryFields(f: FieldDesc): FieldDesc[] {
  return f.entry.filter(onMachine);
}

/** The modes a file may have in `delivery.toml` (0644 exists in a service only); `""`
 *  is unset, which is 0600. */
export const MACHINE_MODES = ["", "0600", "0400"] as const;
export const MODE_LABEL: Record<string, string> = {
  "": "0600 (default)",
  "0600": "0600",
  "0400": "0400 (read-only)",
};

/** How a field is edited on a machine: one line, a switch, one line per entry, a
 *  write-only command (never shown back), a list of entries, or a choice. */
export function fieldControl(f: FieldDesc): "text" | "switch" | "list" | "command" | "entries" | "choice" {
  if (f.kind === "switch") return "switch";
  if (f.kind === "list" && f.write_only) return "command";
  if (f.kind === "list" && f.entry.length) return "entries";
  if (f.kind === "list") return "list";
  if (f.choices.length || f.machineModes) return "choice";
  return "text";
}

/** A choice field's options on a machine: a top-level choice with no value yet (one
 *  that is not required and has no default) starts on an empty "not set" option. */
export function choiceOptions(f: FieldDesc): { value: string; label: string }[] {
  if (f.machineModes) return MACHINE_MODES.map((m) => ({ value: m, label: MODE_LABEL[m] }));
  return f.choices.map((c) => ({ value: c, label: c }));
}

/** The options an entry's choice draws: the machine modes for a file's `mode`; an
 *  optional choice with no default (an `api-keys.gate` entry's `scheme`, unset for a
 *  preset) after a "Not set" one; else its choices. */
export function entryOptions(f: FieldDesc): { value: string; label: string }[] {
  const opts = choiceOptions(f);
  if (f.machineModes || f.required || f.default !== undefined) return opts;
  return [{ value: "", label: "Not set" }, ...opts.filter((o) => o.value !== "")];
}

/** How an entry of the list field `f` is named in words: "Entry 2 of Files". */
export function entryLabel(f: FieldDesc, i: number): string {
  return `Entry ${i + 1} of ${f.title}`;
}

/** The options a top-level choice's Select draws: its choices, after an empty one
 *  while the draft holds none (so an unset value is shown as unset, never as the first
 *  choice). */
export function selectOptions(f: FieldDesc, value: string): { value: string; label: string }[] {
  const opts = choiceOptions(f).filter((o) => o.value !== "");
  // An optional choice can always be put back to unset; a required one shows "Choose
  // one" only until it is chosen.
  if (!f.required) return [{ value: "", label: "Not set" }, ...opts];
  return value === "" || !opts.some((o) => o.value === value) ? [{ value: "", label: "Choose one" }, ...opts] : opts;
}

/* ---- 2. What: scope ------------------------------------------------------------ */

/** A provider's (or a file's) scope as its form edits it. `every`: every server this
 *  machine answers on, including ones added later (writes no `only.servers`); else
 *  exactly the ticked `servers`. No backend ticked is every backend; no pattern is
 *  every repository. */
export interface ScopeDraft {
  every: boolean;
  servers: string[];
  backends: string[];
  repos: string[];
}

export const EVERY_SERVER = "Every server this machine answers on, including ones you add later";
export const ONLY_THESE = "Only these";

export function scopeOf(only: unknown): ScopeDraft {
  const o = obj(only) ?? {};
  const servers = Array.isArray(o.servers) ? strs(o.servers) : null;
  return {
    every: servers === null,
    servers: servers ?? [],
    backends: strs(o.backends),
    repos: strs(o.repos),
  };
}

/** The `only` table a scope writes, or null for none. Servers in the order they are
 *  ticked in ([serverTicks]); backends in [BACKENDS] order; patterns exactly as typed
 *  (a blank one is refused by `delivery.set`, never dropped: dropping it could turn a
 *  restriction into none). */
export function onlyOf(s: ScopeDraft, ticks?: readonly string[]): Record<string, string[]> | null {
  const out: Record<string, string[]> = {};
  if (!s.every) {
    const order = ticks ? [...ticks, ...s.servers.filter((x) => !ticks.includes(x))] : s.servers;
    out.servers = order.filter((x) => s.servers.includes(x));
  }
  const backends = BACKENDS.filter((b) => s.backends.includes(b));
  const unknown = s.backends.filter((b) => !(BACKENDS as readonly string[]).includes(b));
  if (backends.length || unknown.length) out.backends = [...backends, ...unknown];
  if (s.repos.length) out.repos = [...s.repos];
  return Object.keys(out).length ? out : null;
}

/** The servers a scope can be ticked for: each configured server where a machine can
 *  answer (not one older than sources, nor where only the account service answers; one
 *  where it answers and a machine may instead is offered), then any the scope already
 *  names that is not among them, so nothing is dropped unseen. */
export function serverTicks(rows: readonly WhereRow[], scope: ScopeDraft | null): string[] {
  const out = rows
    .filter((r) => {
      const k = whereKind(r);
      return k !== "unsupported" && (k !== "service" || r.can_use === true);
    })
    .map((r) => r.host);
  for (const s of scope?.servers ?? []) if (!out.includes(s)) out.push(s);
  return out;
}

function joinWords(xs: string[]): string {
  if (xs.length <= 1) return xs.join("");
  return `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`;
}

/** A scope in words, a phrase of its own: `On every server · VZ and Cloud sheds only ·
 *  repos matching example/*`, `Only on a and b`. */
export function scopeWords(only: unknown): string {
  const s = scopeOf(only);
  const parts = [s.every ? "On every server" : s.servers.length ? `Only on ${joinWords(s.servers)}` : "On no server"];
  if (s.backends.length) parts.push(`${joinWords(s.backends.map((b) => BACKEND_LABEL[b] ?? b))} sheds only`);
  if (s.repos.length) parts.push(`repos matching ${joinWords(s.repos)}`);
  return parts.join(" · ");
}

/* ---- 2. What: drafts ---------------------------------------------------------- */

/** How `delivery.settings` shows a stored passphrase command, and how `delivery.set`
 *  takes it back unchanged: its arguments never leave the backend. */
export const COMMAND_KEPT = "set";

/** A passphrase command in the form: the stored one kept unseen, or a new argv. */
export type CommandDraft = { keep: true } | { keep: false; args: string[] };

/** One entry of a list of entries (a file, a key at the gate): its fields as typed, and
 *  its own scope (every server for a list whose entries have none). */
export interface EntryDraft {
  values: Record<string, string>;
  scope: ScopeDraft;
}

/** One provider's form. Every string is exactly as typed: nothing is joined, split or
 *  trimmed, so an unchanged setting saves back as it was. */
export interface ProviderDraft {
  text: Record<string, string>;
  bools: Record<string, boolean>;
  lists: Record<string, string[]>;
  command: CommandDraft | null;
  /** A command is stored now (shown as set). */
  commandStored: boolean;
  scope: ScopeDraft;
  /** The list-of-entries field's key (`file`, `gate`), and its entries. */
  entriesKey: string | null;
  entries: EntryDraft[];
  /** A plugin's fields whose value a save sends: the ones stored now (the row's
   *  `stored`) and the ones the person changed. Any other is shown with its default
   *  (or empty) and left out of the save, so the plugin is never given a value nobody
   *  chose. Unused for a built-in. */
  present: Record<string, boolean>;
}

/** A provider's draft from its `delivery.settings` config (null: not set up). For a
 *  plugin, `stored` is its row's `stored` (the fields it stores a value for; without it,
 *  every field the config shows). */
export function draftFromConfig(
  d: ProviderDesc,
  config: Record<string, unknown> | null,
  stored?: readonly string[] | null,
): ProviderDraft {
  const c = config ?? {};
  const draft: ProviderDraft = {
    text: {}, bools: {}, lists: {}, command: null, commandStored: false,
    scope: scopeOf(c.only), entriesKey: null, entries: [], present: {},
  };
  for (const f of machineFields(d)) {
    if (d.plugin) draft.present[f.key] = stored ? stored.includes(f.key) : has(c, f.key);
    switch (fieldControl(f)) {
      case "switch":
        draft.bools[f.key] = typeof c[f.key] === "boolean" ? (c[f.key] as boolean) : f.default === true;
        break;
      case "list":
        draft.lists[f.key] = strs(c[f.key]);
        break;
      case "command":
        // A view never carries an argv; anything but the marker reads as none stored.
        draft.commandStored = c[f.key] === COMMAND_KEPT;
        draft.command = draft.commandStored ? { keep: true } : { keep: false, args: [] };
        break;
      case "entries": {
        draft.entriesKey = f.key;
        const fields = entryFields(f);
        draft.entries = (Array.isArray(c[f.key]) ? (c[f.key] as unknown[]) : [])
          .map(obj)
          .filter((e): e is Record<string, unknown> => e !== null)
          .map((e) => ({
            values: Object.fromEntries(fields.map((ef) => [ef.key, typeof e[ef.key] === "string"
              ? (e[ef.key] as string)
              : typeof ef.default === "string" ? ef.default : ""])),
            scope: scopeOf(e.only),
          }));
        break;
      }
      default:
        // A text or a choice: the stored value, else the field's default.
        draft.text[f.key] = has(c, f.key) && typeof c[f.key] === "string"
          ? (c[f.key] as string)
          : typeof f.default === "string" ? f.default : "";
    }
  }
  return draft;
}

/** A new entry: every field empty but its default, its scope every server. */
export function newEntry(d: ProviderDesc, key: string): EntryDraft {
  const f = d.fields.find((x) => x.key === key);
  return {
    values: Object.fromEntries((f ? entryFields(f) : []).map((ef) => [
      ef.key, typeof ef.default === "string" ? ef.default : "",
    ])),
    scope: { every: true, servers: [], backends: [], repos: [] },
  };
}

/** The `delivery.set` config a draft writes, with `enabled`. An empty text field, an
 *  empty plain-list entry and an entry with every field empty are left out (none is a
 *  valid setting); a command's arguments are sent exactly, empty ones included, and a
 *  kept command as [COMMAND_KEPT]. `ticks` orders the servers of each scope. */
export function configFromDraft(
  d: ProviderDesc,
  draft: ProviderDraft,
  enabled: boolean,
  ticks?: readonly string[],
): Record<string, unknown> {
  const out: Record<string, unknown> = { enabled };
  for (const f of machineFields(d)) {
    // A plugin's field is sent when it is stored or was changed (an explicit empty text
    // or `false` included); otherwise it is left out, as it was (a required one's
    // effective value is then its default, which the app judges it by).
    if (d.plugin && !own(draft.present, f.key)) continue;
    switch (fieldControl(f)) {
      case "switch":
        out[f.key] = draft.bools[f.key] === true;
        break;
      case "list": {
        const list = (draft.lists[f.key] ?? []).filter((v) => v !== "");
        if (list.length) out[f.key] = list;
        break;
      }
      case "command":
        if (draft.command?.keep) out[f.key] = COMMAND_KEPT;
        else if (draft.command && draft.command.args.length) out[f.key] = [...draft.command.args];
        break;
      case "entries": {
        const fields = entryFields(f);
        out[f.key] = draft.entries
          .filter((e) => fields.some((ef) => ef.required && (e.values[ef.key] ?? "") !== ""))
          .map((e) => {
            const x: Record<string, unknown> = {};
            for (const ef of fields) {
              const v = e.values[ef.key] ?? "";
              if (v !== "") x[ef.key] = v;
            }
            const only = onlyOf(e.scope, ticks);
            if (only) x.only = only;
            return x;
          });
        break;
      }
      case "choice": {
        // An empty choice is unset: left out (the plugin applies its default).
        const v = own(draft.text, f.key) ?? "";
        if (v !== "") out[f.key] = v;
        break;
      }
      default: {
        // A plugin's text is kept as typed, empty included (an empty value is one the
        // plugin can be given, where leaving it out would bring its default back); a
        // built-in's empty text is no setting and is left out.
        const v = own(draft.text, f.key) ?? "";
        if (v !== "" || d.plugin) out[f.key] = v;
      }
    }
  }
  const only = onlyOf(draft.scope, ticks);
  if (only) out.only = only;
  return out;
}

/** A draft for a dump: a command's arguments are never shown, only how many. */
export function redactedConfig(d: ProviderDesc, draft: ProviderDraft, enabled: boolean): Record<string, unknown> {
  const out = configFromDraft(d, draft, enabled);
  for (const f of machineFields(d)) {
    if (fieldControl(f) === "command" && Array.isArray(out[f.key])) {
      out[f.key] = `replaced (${(out[f.key] as unknown[]).length} arguments)`;
    }
  }
  return out;
}

/** What a draft still needs before the provider can be turned on: fixed words, empty
 *  when it is complete. The descriptor's required fields, and what each provider needs
 *  to deliver anything: a passphrase from a file or a command (envsecrets), something
 *  to read (API keys), at least one file (files); each entry's required fields; a scope
 *  of "only these" needs a ticked server. */
export function missing(d: ProviderDesc, draft: ProviderDraft): string[] {
  const out: string[] = [];
  for (const f of machineFields(d)) {
    const ctl = fieldControl(f);
    if ((ctl === "text" || ctl === "choice") && f.required && (draft.text[f.key] ?? "") === "") {
      out.push(`${f.title} is required.`);
    }
    if (ctl === "entries") {
      draft.entries.forEach((e, i) => {
        for (const ef of entryFields(f)) {
          if (ef.required && (e.values[ef.key] ?? "") === "") out.push(`${entryLabel(f, i)}: ${ef.title} is required.`);
        }
        if (f.scoped && !e.scope.every && e.scope.servers.length === 0) {
          out.push(`${entryLabel(f, i)}: tick at least one server, or choose every server.`);
        }
      });
    }
  }
  if (d.name === "envsecrets-login") {
    const file = (draft.text.passphrase_file ?? "") !== "";
    const cmd = draft.command?.keep === true || (draft.command?.keep === false && (draft.command.args[0] ?? "") !== "");
    if (!file && !cmd) out.push("A passphrase file or a passphrase command is required.");
  }
  if (d.name === "api-keys") {
    const any = draft.bools.craze_providers === true || (draft.lists.env_files ?? []).some((v) => v !== "");
    if (!any) out.push("craze's providers.toml or an env file is required.");
    // A key at the gate: host, header and scheme together, or none for a preset (the
    // settings walk's rule, `GateEntry::rule`).
    const gate = d.fields.find((f) => f.key === "gate");
    if (gate && draft.entriesKey === "gate") {
      draft.entries.forEach((e, i) => {
        const set = ["host", "header", "scheme"].filter((k) => (e.values[k] ?? "") !== "");
        const variable = e.values.variable ?? "";
        if (set.length > 0 && set.length < 3) {
          out.push(`${entryLabel(gate, i)}: host, header and scheme go together.`);
        } else if (set.length === 0 && variable !== "" && !GATE_PRESETS.includes(variable)) {
          out.push(`${entryLabel(gate, i)}: this variable has no preset, so host, header and scheme are required.`);
        }
      });
    }
  }
  // The files provider delivers its entries and nothing else; another list of entries
  // (`api-keys.gate`) may be empty.
  if (d.name === "files" && !d.plugin && draft.entriesKey && draft.entries.length === 0) {
    out.push("At least one file is required.");
  }
  if (!draft.scope.every && draft.scope.servers.length === 0) {
    out.push("Tick at least one server, or choose every server.");
  }
  return out;
}

/** The variables a key at the gate may name alone (`GATE_PRESETS` in the providers'
 *  settings). */
export const GATE_PRESETS: readonly string[] = ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CODEX_API_KEY"];

/* ---- 2. What: the form's changes ------------------------------------------------ */

/** Where a scope lives: the provider's (`null`) or an entry's (its index). */
export type ScopeAt = number | null;

function scopeAt(d: ProviderDraft, at: ScopeAt): ScopeDraft | null {
  if (at === null) return d.scope;
  return d.entries[at]?.scope ?? null;
}

function withScope(d: ProviderDraft, at: ScopeAt, s: ScopeDraft): ProviderDraft {
  if (at === null) return { ...d, scope: s };
  return { ...d, entries: d.entries.map((e, i) => (i === at ? { ...e, scope: s } : e)) };
}

/** A list by its form name: a plain list field, `passphrase_command` (while it is
 *  being replaced), `only.repos`, or `<entries>.<i>.only.repos`. */
function listOf(d: ProviderDraft, name: string): string[] | null {
  if (name === "only.repos") return d.scope.repos;
  const m = /^([a-z_]+)\.(\d+)\.only\.repos$/.exec(name);
  if (m) return m[1] === d.entriesKey ? (d.entries[Number(m[2])]?.scope.repos ?? null) : null;
  if (d.command && name === "passphrase_command") return d.command.keep ? null : d.command.args;
  return d.lists[name] ?? null;
}

function withList(d: ProviderDraft, name: string, next: string[]): ProviderDraft {
  if (name === "only.repos") return { ...d, scope: { ...d.scope, repos: next } };
  const m = /^([a-z_]+)\.(\d+)\.only\.repos$/.exec(name);
  if (m) {
    const i = Number(m[2]);
    return { ...d, entries: d.entries.map((e, j) => (j === i ? { ...e, scope: { ...e.scope, repos: next } } : e)) };
  }
  if (name === "passphrase_command") return { ...d, command: { keep: false, args: next } };
  return { ...d, lists: { ...d.lists, [name]: next } };
}

/** The form's changes, each a pure step: an unknown name changes nothing. */
export const edit = {
  text: (d: ProviderDraft, key: string, v: string): ProviderDraft =>
    has(d.text, key) ? { ...d, text: { ...d.text, [key]: v }, present: { ...d.present, [key]: true } } : d,
  bool: (d: ProviderDraft, key: string, v: boolean): ProviderDraft =>
    has(d.bools, key) ? { ...d, bools: { ...d.bools, [key]: v }, present: { ...d.present, [key]: true } } : d,
  entry: (d: ProviderDraft, name: string, i: number, v: string): ProviderDraft => {
    const list = listOf(d, name);
    if (!list || i < 0 || i >= list.length) return d;
    return withList(d, name, list.map((x, j) => (j === i ? v : x)));
  },
  add: (d: ProviderDraft, name: string, desc?: ProviderDesc): ProviderDraft => {
    if (name === d.entriesKey && desc) return { ...d, entries: [...d.entries, newEntry(desc, name)] };
    const list = listOf(d, name);
    return list ? withList(d, name, [...list, ""]) : d;
  },
  remove: (d: ProviderDraft, name: string, i: number): ProviderDraft => {
    if (name === d.entriesKey) return { ...d, entries: d.entries.filter((_, j) => j !== i) };
    const list = listOf(d, name);
    return list ? withList(d, name, list.filter((_, j) => j !== i)) : d;
  },
  /** One field of an entry (`from`, `to`, `base`, `mode`). */
  entryValue: (d: ProviderDraft, i: number, key: string, v: string): ProviderDraft => {
    const e = d.entries[i];
    if (!e || !has(e.values, key)) return d;
    return { ...d, entries: d.entries.map((x, j) => (j === i ? { ...x, values: { ...x.values, [key]: v } } : x)) };
  },
  /** "Every server…" (true) or "Only these" (false). */
  every: (d: ProviderDraft, at: ScopeAt, every: boolean): ProviderDraft => {
    const s = scopeAt(d, at);
    return s ? withScope(d, at, { ...s, every }) : d;
  },
  /** A server's tick (it turns the scope to "Only these"). */
  server: (d: ProviderDraft, at: ScopeAt, name: string, on: boolean): ProviderDraft => {
    const s = scopeAt(d, at);
    if (!s) return d;
    const servers = on ? (s.servers.includes(name) ? s.servers : [...s.servers, name]) : s.servers.filter((x) => x !== name);
    return withScope(d, at, { ...s, every: false, servers });
  },
  /** A backend's tick. */
  backend: (d: ProviderDraft, at: ScopeAt, name: string, on: boolean): ProviderDraft => {
    const s = scopeAt(d, at);
    if (!s || !(BACKENDS as readonly string[]).includes(name)) return d;
    const backends = on ? (s.backends.includes(name) ? s.backends : [...s.backends, name]) : s.backends.filter((x) => x !== name);
    return withScope(d, at, { ...s, backends });
  },
  /** Replace the stored command with a new argv, typed from empty. */
  replaceCommand: (d: ProviderDraft): ProviderDraft => (d.command ? { ...d, command: { keep: false, args: [""] } } : d),
  /** No command at all. */
  clearCommand: (d: ProviderDraft): ProviderDraft => (d.command ? { ...d, command: { keep: false, args: [] } } : d),
  /** Back to the stored command, unchanged. */
  keepCommand: (d: ProviderDraft): ProviderDraft => (d.commandStored ? { ...d, command: { keep: true } } : d),
};

/* ---- 2. What: the rows -------------------------------------------------------- */

/** A provider as `delivery.settings` lists it. */
export interface ProviderSetting {
  name: string;
  configured: boolean;
  enabled: boolean;
  only: unknown;
  config: Record<string, unknown> | null;
  /** A credential plugin's row (`plugin: true`): the revision its form is saved
   *  against, the label a Check lists it under (`plugin:<name>:<registration
   *  revision>`), and where its log is on this machine. */
  plugin?: boolean;
  revision?: string;
  /** The command a Check runs for it (`gh`, `passphrase_command`, a plugin's
   *  `plugin:<name>:<registration>`) and that command's keyed digest. */
  run?: string;
  run_revision?: string;
  log?: string;
  /** A plugin's fields with a stored value (the rest of `config`'s are defaults). */
  stored?: string[];
}

export type WhatAction = "setup" | "edit" | "turn_on" | "turn_off" | "remove" | "reload";

export const ACTION_LABEL: Record<WhatAction, string> = {
  setup: "Set up",
  edit: "Edit",
  turn_on: "Turn on",
  turn_off: "Turn off",
  remove: "Remove",
  reload: "Reload",
};

/** One provider row, as the view draws it. */
export type WhatView = {
  name: string;
  title: string;
  summary: string;
  state: "on" | "off" | "not_set_up";
  stateText: string;
  lands: string;
  scope: string | null;
  missing: string[];
  actions: WhatAction[];
  /** A credential plugin's row: its "plugin" tag, its describe in words (none once it
   *  described itself) and its log's path on this machine. */
  plugin: boolean;
  pluginNote: string | null;
  log: string | null;
};

/** Where a provider's items land, in words: the files' own targets, else the
 *  descriptor's line. */
export function landsText(d: ProviderDesc, config: Record<string, unknown> | null): string {
  const entries = machineFields(d).find((f) => fieldControl(f) === "entries");
  if (entries && config && Array.isArray(config[entries.key])) {
    const targets = (config[entries.key] as unknown[])
      .map(obj)
      .filter((e): e is Record<string, unknown> => e !== null && typeof e.to === "string")
      .map((e) => (e.base === "project" ? `the project's ${e.to}` : `~/${e.to}`));
    if (targets.length) return targets.join(", ");
  }
  return d.lands;
}

/** A provider's row: set up or not, on or off, its scope and where it lands, and its
 *  actions. A provider that is off and complete can be turned on as it is; one that
 *  is incomplete is set up through its form, which turns it on when it saves. */
export function whatView(d: ProviderDesc, p: ProviderSetting | null): WhatView {
  if (d.plugin) return pluginView(d, p);
  const configured = !!p?.configured;
  const config = configured ? (p?.config ?? {}) : null;
  const need = missing(d, draftFromConfig(d, config));
  const state = !configured ? "not_set_up" : p?.enabled ? "on" : "off";
  const actions: WhatAction[] =
    state === "not_set_up" ? ["setup"]
    : state === "on" ? ["edit", "turn_off", "remove"]
    : need.length ? ["setup", "remove"]
    : ["turn_on", "edit", "remove"];
  return {
    name: d.name,
    title: d.title,
    summary: d.summary,
    state,
    stateText: state === "on" ? "On" : state === "off" ? (need.length ? "Off · not complete" : "Off") : "Not set up",
    lands: landsText(d, config),
    scope: configured ? scopeWords(p?.only) : null,
    missing: configured ? need : [],
    actions,
    plugin: false,
    pluginNote: null,
    log: null,
  };
}

/** A credential plugin's row: titled and described by its descriptor (by its name
 *  while its `describe` is pending or failed), on or off, its scope, and its actions:
 *  Set up (off) or Edit (on), Turn off (on), and Reload. Never Remove: a plugin is
 *  registered and removed by editing `delivery.toml`. With no descriptor there is no
 *  form to draw: only Turn off and Reload. */
function pluginView(d: ProviderDesc, p: ProviderSetting | null): WhatView {
  // A form is drawn only from the descriptor its settings row was drawn from.
  const described = formable(d, p);
  const config = p?.config ?? {};
  const need = described ? missing(d, draftFromConfig(d, config)) : [];
  const state = p?.enabled ? "on" : "off";
  const actions: WhatAction[] = [];
  if (described) actions.push(state === "on" ? "edit" : "setup");
  if (state === "on") actions.push("turn_off");
  actions.push("reload");
  return {
    name: d.name,
    title: d.title,
    summary: d.summary,
    state,
    stateText: state === "on" ? "On" : need.length ? "Off · not complete" : "Off",
    lands: d.lands,
    scope: p ? scopeWords(p.only) : null,
    missing: p && state === "on" ? need : [],
    actions,
    plugin: true,
    pluginNote: d.plugin?.state === "ok" && !described
      ? "This plugin's registration changed since this view read it. Reload it to see its form."
      : pluginStateText(d.plugin),
    log: p && typeof p.log === "string" && p.log !== "" ? p.log : null,
  };
}

/** What a form's Save writes: a Set up turns the provider on; an Edit keeps it as it
 *  is. */
export function saveEnabled(mode: "setup" | "edit", current: ProviderSetting | null): boolean {
  return mode === "setup" ? true : !!current?.enabled;
}

/** The form's Save label. */
export function saveLabel(mode: "setup" | "edit", current: ProviderSetting | null): string {
  return saveEnabled(mode, current) && !current?.enabled ? "Save and turn on" : "Save";
}

/** What Turn on and Turn off write: the provider's table as it is, `enabled` set. */
export function switched(p: ProviderSetting, enabled: boolean): Record<string, unknown> {
  return { ...(p.config ?? {}), enabled };
}

/** The `delivery.set` a save or a switch sends beside the config: a plugin's
 *  `revision`, as its row gave it (a registration or form changed since is refused
 *  `conflict`); nothing for a built-in. */
export function setRevision(p: ProviderSetting | null): string | undefined {
  return p?.plugin && typeof p.revision === "string" ? p.revision : undefined;
}

/* ---- 3. Check ---------------------------------------------------------------- */

/** The Check form: a shed picked from the list (`server/shed`), or a server with a
 *  backend and a repo (optional). */
export interface CheckForm {
  by: "shed" | "target";
  shed: string;
  server: string;
  backend: string;
  repo: string;
}

export const EMPTY_CHECK: CheckForm = { by: "shed", shed: "", server: "", backend: "vz", repo: "" };

/** A shed in the picker's value: `server/shed`. */
export const shedPick = (server: string, shed: string) => `${server}/${shed}`;

/** What a Check sends (`delivery.preview`), or why it cannot run. */
export function checkRequest(f: CheckForm):
  | { server: string; shed: string; backend?: undefined; repo?: undefined }
  | { server: string; shed?: undefined; backend: string; repo: string | null }
  | { error: string } {
  if (f.by === "shed") {
    const i = f.shed.indexOf("/");
    if (i <= 0 || i === f.shed.length - 1) return { error: "Pick a shed." };
    return { server: f.shed.slice(0, i), shed: f.shed.slice(i + 1) };
  }
  if (!f.server) return { error: "Pick a server." };
  if (!(BACKENDS as readonly string[]).includes(f.backend)) return { error: "Pick a backend." };
  // Trimmed and parsed as the app trims and parses it ([repoOwnerName]), so what is
  // refused here is what the app would refuse, and what is sent is what it reads.
  const repo = rustTrim(f.repo);
  if (repo && repoOwnerName(repo) === null) return { error: "A repo is owner/name." };
  return { server: f.server, backend: f.backend, repo: repo || null };
}

/** What a Check is of, for the plugins' `only` rules: the server, the shed's backend
 *  and its repository's `owner/name` (null: none). Null when the Check names no server
 *  (no shed picked, or no server): then no plugin runs. */
export interface CheckAt {
  server: string;
  backend: string;
  repo: string | null;
}

/** The `owner/name` a repository URL (or an `owner/name`) parses to, as the app parses
 *  it (`shed_desktop_core::delivery::preview::repo_owner_name`, after any userinfo is
 *  stripped): its last two path segments, the second without `.git`; null when it has
 *  not exactly two. */
export function repoOwnerName(url: string): string | null {
  let rest: string;
  const scheme = url.indexOf("://");
  if (scheme >= 0) {
    let after = url.slice(scheme + 3);
    const slash = after.indexOf("/");
    if (slash < 0) return null;
    // `user[:password]@` comes off the authority first, as the app strips it.
    const authority = after.slice(0, slash);
    const at = authority.lastIndexOf("@");
    after = (at >= 0 ? authority.slice(at + 1) : authority) + after.slice(slash);
    rest = after.slice(after.indexOf("/") + 1);
  } else {
    const colon = url.indexOf(":");
    rest = colon >= 0 ? url.slice(colon + 1) : url;
  }
  rest = rest.replace(/^\/+|\/+$/g, "");
  if (rest.endsWith(".git")) rest = rest.slice(0, -4);
  const parts = rest.split("/");
  if (parts.length !== 2 || parts.some((p) => p === "") || /[?#@]/.test(rest)) return null;
  return rest;
}

/** The server's bounds on a delivery request's repository
 *  (`internal/config/delivery_record.go`: `DeliveryRequestShed`), in UTF-8 bytes. */
export const MAX_URL_BYTES = 2048;
export const MAX_REPO_NAME_BYTES = 255;

const utf8Bytes = (s: string) => new TextEncoder().encode(s).length;

/** A URL with its userinfo removed as the server removes it (`StripRepoUserinfo`) and
 *  the app does (`shed_desktop_core::delivery::preview::strip_userinfo`): the whole
 *  `user[:password]@`, except that on `ssh`, `git+ssh` and `ssh+git` (any case) the login
 *  is kept and only a password goes. No scheme, or no `@`: as it was. */
export function stripUserinfo(url: string): string {
  const i = url.indexOf("://");
  if (i < 0) return url;
  const scheme = url.slice(0, i);
  const after = url.slice(i + 3);
  const slash = after.indexOf("/");
  const authority = slash >= 0 ? after.slice(0, slash) : after;
  const path = slash >= 0 ? after.slice(slash) : "";
  const at = authority.lastIndexOf("@");
  if (at < 0) return url;
  const host = authority.slice(at + 1);
  const login = authority.slice(0, at).split(":")[0];
  const ssh = ["ssh", "git+ssh", "ssh+git"].includes(scheme.toLowerCase());
  return `${scheme}://${ssh && login ? `${login}@` : ""}${host}${path}`;
}

/** The repository a delivery request carries for `url`, bounded as the server bounds it
 *  and as the app bounds a Check's request (`preview::bounded_repo`): none when the URL
 *  (stripped of its userinfo) is over [MAX_URL_BYTES]; no `name` when its owner/name is
 *  over [MAX_REPO_NAME_BYTES] (or it parses to none). The shared cases are
 *  `crates/fixtures/delivery/check-bounds.json`. */
export function requestRepo(url: string): { url: string; name: string | null } | null {
  const stripped = stripUserinfo(url);
  if (!stripped || utf8Bytes(stripped) > MAX_URL_BYTES) return null;
  const name = repoOwnerName(stripped);
  return { url: stripped, name: name !== null && utf8Bytes(name) <= MAX_REPO_NAME_BYTES ? name : null };
}

/** The backend a Check by server starts on for `server`: the one every shed listed for
 *  it runs on (the dashboard's sheds), when they all agree on one Check knows; null
 *  when it lists none, or more than one. */
export function serverBackend(
  sheds: readonly { host: string; backend?: string | null }[],
  server: string,
): string | null {
  const seen = new Set(sheds.filter((s) => s.host === server).map((s) => s.backend ?? ""));
  if (seen.size !== 1) return null;
  const [b] = [...seen];
  return (BACKENDS as readonly string[]).includes(b) ? b : null;
}

/** The backend Check by server shows for `server`: the one the person picked for that
 *  server (`manual`, by server), else the one its sheds agree on ([serverBackend]), else
 *  [EMPTY_CHECK]'s (VZ). A choice made for one server never carries to another. */
export function checkBackendFor(
  server: string,
  sheds: readonly { host: string; backend?: string | null }[],
  manual: Readonly<Record<string, string>>,
): string {
  return own(manual, server) ?? serverBackend(sheds, server) ?? EMPTY_CHECK.backend;
}

/** What a Check by server, backend and repository is of, for the scopes, or null when it
 *  names no server or is a Check of a shed: a shed's run list is the app's
 *  (`delivery.check_plan`, from its document as the server sends it now), never drawn
 *  from a listing here. */
export function checkAt(f: CheckForm): CheckAt | null {
  if (f.by === "shed") return null;
  const req = checkRequest(f);
  if ("error" in req || req.shed !== undefined) return null;
  return { server: req.server, backend: req.backend, repo: req.repo ? (requestRepo(req.repo)?.name ?? null) : null };
}

/** What `delivery.check_plan` said a Check of a shed runs: the labels and revisions it is
 *  then held to, and (for a plan with no request) the plugins it cannot run. */
export interface CheckPlan {
  runs: string[];
  revisions: string[];
  notRun: string[];
}

/** `delivery.check_plan`'s answer read defensively (a malformed one is an empty plan). */
export function readCheckPlan(raw: unknown): CheckPlan {
  const o = obj(raw) ?? {};
  return { runs: strs(o.runs), revisions: strs(o.run_revisions), notRun: strs(o.not_run) };
}

/** Whether two plans name the same commands, labels and revisions. */
export function samePlan(a: CheckPlan, b: CheckPlan): boolean {
  return sameRuns(a.runs, b.runs) && sameRuns(a.revisions, b.revisions);
}

/** Check's note while the app reads what a Check of the picked shed runs. */
export const CHECK_PLAN_READING = "Reading what Check runs for this shed…";

/** `*`-only globbing within one part of a repository pattern. */
function glob(p: string, s: string): boolean {
  let pi = 0;
  let si = 0;
  let star: [number, number] | null = null;
  while (si < s.length) {
    if (pi < p.length && p[pi] === "*") {
      star = [pi, si];
      pi += 1;
    } else if (pi < p.length && p[pi] === s[si]) {
      pi += 1;
      si += 1;
    } else if (star) {
      pi = star[0] + 1;
      si = star[1] + 1;
      star = [star[0], star[1] + 1];
    } else {
      return false;
    }
  }
  return p.slice(pi).split("").every((c) => c === "*");
}

/** Whether `name` (`owner/name`) matches the pattern `p`, part by part. */
export function repoPatternMatches(p: string, name: string): boolean {
  const pi = p.indexOf("/");
  const ni = name.indexOf("/");
  if (pi < 0 || ni < 0) return false;
  return glob(p.slice(0, pi), name.slice(0, ni)) && glob(p.slice(pi + 1), name.slice(ni + 1));
}

/** Whether an `only` table lets a Check of `at` through, as the app's builder judges
 *  it (`shed_provision::Only::matches`): every list given must pass; a repos list
 *  refuses a shed with no repository. */
export function onlyMatches(only: unknown, at: CheckAt): boolean {
  const o = obj(only);
  if (!o) return true;
  if (Array.isArray(o.servers) && !strs(o.servers).includes(at.server)) return false;
  if (Array.isArray(o.backends) && !strs(o.backends).includes(at.backend)) return false;
  if (Array.isArray(o.repos)) {
    if (!at.repo) return false;
    const name = at.repo;
    if (!strs(o.repos).some((p) => repoPatternMatches(p, name))) return false;
  }
  return true;
}

/** The providers whose commands a Check of `at` runs, in the app's order: GitHub's
 *  `gh` and envsecrets' passphrase command when on (and, for a Check of `at`, let
 *  through by their scope), then each plugin that is on and let through by its scope,
 *  in name order (none when the Check names no server). Each carries the `run` label
 *  and keyed `run_revision` `delivery.settings` gave it. */
function commandsRun(providers: readonly ProviderSetting[], at: CheckAt | null): ProviderSetting[] {
  const scoped = (p: ProviderSetting) => !at || onlyMatches(p.only, at);
  const on = (n: string) => providers.find((p) => p.name === n && !p.plugin && p.configured && p.enabled);
  const out: ProviderSetting[] = [];
  const gh = on("github");
  if (gh && scoped(gh)) out.push({ ...gh, run: "gh" });
  const env = on("envsecrets-login");
  if (env && env.config?.passphrase_command === COMMAND_KEPT && scoped(env)) out.push({ ...env, run: "passphrase_command" });
  if (at) {
    out.push(...providers
      .filter((p) => p.plugin && p.enabled && typeof p.run === "string" && onlyMatches(p.only, at))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)));
  }
  return out;
}

/** The commands a Check runs on this machine, by label: `gh` (GitHub) and
 *  `passphrase_command` (envsecrets, when one is set), each when on and, for a Check of
 *  `at`, let through by its scope; then, for a Check of `at`, each plugin it runs
 *  (`plugin:<name>:<registration>`, in name order: on, and let through by its scope).
 *  `delivery.preview` computes the same list from the settings it reads, and refuses
 *  to run when it differs from the one the view showed (`settings_changed`), as it does
 *  when a command's revision differs ([checkRunRevisions]): so a command edited by
 *  hand between the note and the run refuses the Check. */
export function checkRuns(providers: readonly ProviderSetting[], at: CheckAt | null = null): string[] {
  return commandsRun(providers, at).map((p) => p.run as string);
}

/** The keyed digests of the commands [checkRuns] lists, in its order (`run_revision`
 *  of each row; empty when a row carries none). */
export function checkRunRevisions(providers: readonly ProviderSetting[], at: CheckAt | null = null): string[] {
  return commandsRun(providers, at).map((p) => (typeof p.run_revision === "string" ? p.run_revision : ""));
}

/** The plugins that are on and that a Check names no server for, so none runs: each is
 *  listed as not run with [PICK_A_SERVER]. */
export function checkNotRun(providers: readonly ProviderSetting[], at: CheckAt | null): string[] {
  if (at) return [];
  return providers.filter((p) => p.plugin && p.enabled).map((p) => p.name).sort();
}
export const PICK_A_SERVER = "Pick a server to check a plugin.";

const RUN_WORDS: Record<string, string> = { gh: "gh", passphrase_command: "your passphrase command" };

/** One command of a Check in words: a plugin's label as "the plugin <name>". */
function runWords(r: string): string {
  const m = /^plugin:([^:]+):/.exec(r);
  return m ? `the plugin ${m[1]}` : (RUN_WORDS[r] ?? r);
}

/** What Check says before it runs: the commands it runs on this machine, and each
 *  plugin it cannot run without a server. */
export function checkNote(runs: readonly string[], notRun: readonly string[] = []): string {
  const base = runs.length
    ? `Check runs ${joinWords(runs.map(runWords))} on this machine, as a delivery would, and reads the files the providers name. It sends nothing and shows no value.`
    : "Check reads the files the providers name on this machine, as a delivery would. It runs no command, sends nothing and shows no value.";
  return notRun.length
    ? `${base} Not run: ${joinWords(notRun.map((n) => `the plugin ${n}`))}. ${PICK_A_SERVER}`
    : base;
}

/** Whether two lists of commands a Check runs (labels, or their revisions) are the
 *  same. */
export function sameRuns(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** Whether a form may be drawn for `d` over the settings row `p`: a built-in always;
 *  a plugin only when it described itself and its descriptor is the one the row was
 *  drawn from (the same revision), so a form never pairs one registration's fields with
 *  another's revision. */
export function formable(d: ProviderDesc, p: ProviderSetting | null): boolean {
  if (!d.plugin) return true;
  return d.plugin.state === "ok" && !!p && typeof p.revision === "string" && d.plugin.revision === p.revision;
}

/** The descriptors the view draws rows for: the built-ins, then each plugin the current
 *  settings list (none while plugins are off, so a stale descriptor never offers Set
 *  up), in their order. A plugin the descriptors this view holds do not have is drawn
 *  as `unknown` (no form; Reload reads it): reconciling a read never starts a
 *  `describe` on its own. */
export function shownDescriptors(
  descs: readonly ProviderDesc[],
  providers: readonly ProviderSetting[],
): ProviderDesc[] {
  const out: ProviderDesc[] = descs.filter((d) => !d.plugin);
  for (const p of providers.filter((x) => x.plugin)) {
    out.push(descs.find((d) => d.plugin && d.name === p.name) ?? {
      name: p.name, title: p.name, summary: "", lands: "", fields: [],
      plugin: { state: "unknown", error: null, revision: null },
    });
  }
  return out;
}

/** Whether an open form for `name` is still drawn from what the settings show now:
 *  the same config (`base`, as JSON) and, for a plugin, the same revision and the same
 *  `stored` (a value stored or removed by hand that the shown config does not tell). */
export function formStillCurrent(
  form: { base: string; revision: string | undefined; baseStored?: readonly string[] },
  current: ProviderSetting | null,
): boolean {
  return JSON.stringify(current?.config ?? null) === form.base && setRevision(current) === form.revision
    && JSON.stringify(form.baseStored ?? null) === JSON.stringify(baseStored(current) ?? null);
}

/** A plugin row's `stored` as a save's base carries it (`delivery.set`'s `base_stored`);
 *  nothing for a built-in. */
export function baseStored(p: ProviderSetting | null): string[] | undefined {
  return p?.plugin && Array.isArray(p.stored) ? [...p.stored] : undefined;
}

/** The fixed words for a Check that could not run, by its code (`delivery.preview`'s
 *  refusal): a closed list, never the server's or the system's text. */
export function checkErrorText(code: string, server: string): string {
  switch (code) {
    case "settings_changed":
      return "The settings changed since this view read them. Read what Check runs now, then press Check again.";
    case "not_found":
      return `${server} has no shed by that name.`;
    case "server_refused":
      return `${server} refused to send the shed.`;
    case "action_failed":
      return `${server} could not be reached, or its answer could not be read.`;
    case "bad_shed":
      return "The shed names a backend delivery does not know.";
    case "settings_unreadable":
      return "The settings file cannot be read; fix it first.";
    case "key_unavailable":
      return "This machine's fingerprint key cannot be read.";
    case "bad_request":
      return "Check cannot run with what is filled in.";
    default:
      return "Check could not run.";
  }
}

export type CheckItem = {
  name: string;
  provider: string;
  /** The item in words: the provider's title and where it lands. */
  words: string;
  details: { target: string; kind: string; stage: string; mode: string | null; size: string; fingerprint: string };
};

export type CheckResult = {
  /** What was checked, in words. */
  about: string;
  items: CheckItem[];
  /** What is held at the gate instead of delivered, each in words:
   *  the credential's name and the hosts it may be used on. Never a value. */
  held: string[];
  problems: string[];
  /** Providers whose scope left them out. */
  leftOut: string[];
  /** Plugins not run (a Check with no server): each in words. */
  notRun: string[];
  /** What the Check's delivery version means, in words (empty for a Check of
   *  everything, which has no server). */
  version: string;
  /** Where to read why a plugin failed: each failed plugin's log on this machine, in
   *  words (never what it printed). */
  logs: string[];
};

/** A `delivery.preview` answer in words, with the details behind each item. `providers`
 *  (`delivery.settings`'s) gives each plugin's log path: a plugin that failed
 *  (`command_failed`, `timed_out`) points at it. */
export function checkResult(
  raw: unknown,
  descs: readonly ProviderDesc[],
  providers: readonly ProviderSetting[] = [],
): CheckResult {
  const o = obj(raw) ?? {};
  const pv = obj(o.preview) ?? {};
  const req = obj(o.request);
  const title = (n: string) => descs.find((d) => d.name === n)?.title ?? n;
  const server = str(o.server) ?? "";
  const shed = str(o.shed);
  const backend = req && str(req.backend);
  const repo = req && str(req.repo);
  const about = shed
    ? `${shed} on ${server}${backend ? ` · ${BACKEND_LABEL[backend] ?? backend}` : ""}${repo ? ` · ${repo}` : ""}`
    : `A new ${backend ? `${BACKEND_LABEL[backend] ?? backend} ` : ""}shed on ${server}${repo ? ` with ${repo}` : " with no repo"}`;
  const items = (Array.isArray(pv.items) ? pv.items : []).map(obj).filter((i): i is Record<string, unknown> => i !== null).map((i) => {
    const kind = str(i.kind) ?? "";
    const target = str(i.target) ?? "";
    const where = kind === "env" ? `$${target}` : i.base === "project" ? `the project's ${target}` : `~/${target}`;
    return {
      name: str(i.name) ?? "",
      provider: str(i.provider) ?? "",
      words: `${title(str(i.provider) ?? "")}: ${where}`,
      details: {
        target,
        kind,
        stage: typeof i.stage === "number" ? String(i.stage) : "",
        mode: str(i.mode),
        size: typeof i.size === "number" ? formatSize(i.size) : "",
        fingerprint: str(i.fingerprint) ?? "",
      },
    };
  });
  const held = (Array.isArray(pv.gate) ? pv.gate : []).map(obj).filter((g): g is Record<string, unknown> => g !== null)
    .map((g) => {
      const hosts = (Array.isArray(g.rules) ? g.rules : []).map(obj)
        .map((r) => (r && str(r.host)) || "").filter((h) => h !== "");
      return `${str(g.name) ?? ""}${hosts.length ? `: on ${[...new Set(hosts)].join(", ")}` : ""}`;
    });
  const problems = (Array.isArray(pv.problems) ? pv.problems : []).map(obj).filter((p): p is Record<string, unknown> => p !== null)
    .map((p) => `${title(str(p.provider) ?? "")}: ${str(p.message) ?? ""} (${str(p.code) ?? ""})`);
  const leftOut = (Array.isArray(pv.providers) ? pv.providers : []).map(obj)
    .filter((p): p is Record<string, unknown> => p !== null && p.ran === false)
    .map((p) => title(str(p.provider) ?? ""));
  const notRun = (Array.isArray(o.not_run) ? o.not_run : []).map(obj)
    .filter((p): p is Record<string, unknown> => p !== null && str(p.provider) !== null)
    .map((p) => `The plugin ${str(p.provider)} was not run. ${PICK_A_SERVER}`);
  const failed = new Set((Array.isArray(pv.problems) ? pv.problems : []).map(obj)
    .filter((p): p is Record<string, unknown> => p !== null && (p.code === "command_failed" || p.code === "timed_out"))
    .map((p) => str(p.provider) ?? ""));
  const logs = providers
    .filter((p) => p.plugin && failed.has(p.name) && typeof p.log === "string" && p.log !== "")
    .map((p) => `The plugin ${p.name}'s log on this machine: ${p.log}`);
  const version = o.version === 3
    ? "Built as this server is sent it (delivery v3): values kept at the gate reach the shed as placeholders."
    : "";
  return { about, items, held, problems, leftOut, notRun, logs, version };
}

/* ---- 4. Recent deliveries ----------------------------------------------------- */

export type RecentView = {
  key: string;
  when: string;
  server: string;
  shed: string;
  reason: string;
  items: string;
  problems: string[];
  outcome: string;
};

/** What became of an answer, in words. */
export function outcomeText(v: unknown): string {
  const o = obj(v) ?? {};
  switch (o.outcome) {
    case "accepted":
      return "delivered";
    case "pending":
      return "waiting for the server";
    case "already_answered":
      return "already answered";
    case "refused":
      return `refused${str(o.code) ? ` (${o.code})` : ""}`;
    case "failed":
      return `not sent${str(o.class) ? ` (${String(o.class).replace(/_/g, " ")})` : ""}`;
    case "dropped_stream_ended":
      return "not sent: the stream ended";
    case "dropped_deadline":
      return "not sent: too late";
    default:
      return "unknown";
  }
}

/** `delivery.recent`, newest first, in words: when, the server, the shed, the reason,
 *  the items by name, the problems by provider and code, and what became of it. No
 *  value, and no free text from the server. */
export function recentRows(raw: unknown): RecentView[] {
  const o = obj(raw);
  const list = o && Array.isArray(o.recent) ? o.recent : [];
  return list.map(obj).filter((r): r is Record<string, unknown> => r !== null).map((r, i) => {
    const items = (Array.isArray(r.items) ? r.items : []).map(obj).filter((x): x is Record<string, unknown> => x !== null)
      .map((x) => str(x.name) ?? "");
    const problems = (Array.isArray(r.problems) ? r.problems : []).map(obj).filter((p): p is Record<string, unknown> => p !== null)
      .map((p) => `${str(p.provider) ?? ""}: ${str(p.code) ?? ""}`);
    return {
      key: str(r.request) ?? String(i),
      when: whenText(str(r.at) ?? ""),
      server: str(r.server) ?? "",
      shed: str(r.shed) ?? "",
      reason: str(r.reason) ?? "",
      items: items.length ? `${items.length} ${items.length === 1 ? "item" : "items"}: ${items.join(", ")}` : "no items",
      problems,
      outcome: outcomeText(r.outcome),
    };
  });
}
