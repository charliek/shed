/* A shed's network, on its detail (plan 043 §3.9): read-only. Its mode and what the
   mode means; for a gated shed its rule sets with their entries, the warnings (a set
   the server no longer has, audit on, a closed gate) and its recent refusals, newest
   first, repeats folded into one row with a count. Nothing here changes anything.

   Pinned to the shed's incarnation: without the row's `created_at` nothing is read
   (the section says so), and an answer naming another incarnation is `gone`.

   Read when the section opens; for a gated shed, again every five seconds while it is
   on screen and the window is shown (`networkRefresher`): each refresh reads the
   status first (so a gate that went down, or audit turned on, shows at the next one)
   and then the refusals with that status's incarnation and audit filter. One refresh
   at a time; none after `gone`; nothing a read still in flight answers lands after the
   section closes. No stream is held open. A server without the network routes (an
   older one) shows the mode from the shed's record and nothing else.

   Read back with `shed_network.dump`: what this section rendered, off its own nodes. */
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { AlertTriangle, ShieldAlert } from "lucide-react";
import { getNetworkRefusals, getShedNetwork, inTauri, reportShedNetwork, type Shed } from "@/lib/bridge";
import {
  ABSENT_TARGET, countText, limitNote, networkRefresher, REFUSALS_REFRESH_MS,
  type NetworkView, type RefusalsView,
} from "@/lib/network";

/** A timestamp as the section shows it (the raw text when it does not parse). */
function when(ts: string): string {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

/** The words shown when the row carries no creation time to pin the reads to. */
export const NO_PIN_WORDS = "This shed's creation time is not known yet, so its network is not read.";

/** Whether `el` (when present) lies whole inside `row`, unclipped. */
function fitsIn(row: HTMLElement, el: Element | null): boolean {
  if (!el) return true;
  const r = row.getBoundingClientRect();
  const e = el.getBoundingClientRect();
  return e.width > 0 && e.left >= r.left - 0.5 && e.right <= r.right + 0.5
    && (el as HTMLElement).scrollWidth <= (el as HTMLElement).clientWidth + 1;
}

function Label({ children }: { children: React.ReactNode }) {
  return <div className="mb-1.5 mt-3 font-mono text-[10px] font-semibold uppercase tracking-[.09em] text-shed-text-muted first:mt-0">{children}</div>;
}

/** The dashboard window, shown or closed to the tray (the shed list's own gate). */
async function windowShown(): Promise<boolean> {
  if (!inTauri()) return true;
  const { getCurrentWindow } = await import("@tauri-apps/api/window");
  return getCurrentWindow().isVisible();
}

export function ShedNetworkDetail({ shed }: { shed: Shed }) {
  const root = useRef<HTMLDivElement>(null);
  // undefined: still reading.
  const [view, setView] = useState<NetworkView | undefined>(undefined);
  const [viewError, setViewError] = useState<string | null>(null);
  const [refusals, setRefusals] = useState<Exclude<RefusalsView, { state: "busy" }> | undefined>(undefined);
  const [refusalsError, setRefusalsError] = useState<string | null>(null);
  const [reads, setReads] = useState(0);
  const [statusReads, setStatusReads] = useState(0);
  const createdAt = shed.created_at || null;

  // The refresh, for this incarnation (the component is keyed by it).
  const refresher = useRef<ReturnType<typeof networkRefresher> | null>(null);
  useEffect(() => {
    if (!createdAt) return;
    const r = networkRefresher(
      {
        show: () => getShedNetwork(shed.host, shed.name, createdAt),
        refusals: (at, audit) => getNetworkRefusals(shed.host, shed.name, at, audit),
        visible: windowShown,
      },
      {
        view: (v) => {
          setView(v);
          setViewError(null);
          setStatusReads((n) => n + 1);
          if (v.state === "ok" && !v.refusals) setRefusals(undefined);
        },
        viewError: (w) => {
          setViewError(w);
          setStatusReads((n) => n + 1);
        },
        refusals: (x) => {
          setRefusals(x);
          setRefusalsError(null);
        },
        refusalsError: setRefusalsError,
        read: () => setReads((n) => n + 1),
      },
    );
    refresher.current = r;
    void r.tick();
    const timer = setInterval(() => {
      if (r.done()) clearInterval(timer);
      else void r.tick();
    }, REFUSALS_REFRESH_MS);
    return () => {
      clearInterval(timer);
      r.stop();
      refresher.current = null;
    };
  }, [shed.host, shed.name, createdAt]);

  // The shed started or stopped: read again now (one refresh at a time still).
  const firstStatus = useRef(true);
  useEffect(() => {
    if (firstStatus.current) {
      firstStatus.current = false;
      return;
    }
    void refresher.current?.tick();
  }, [shed.status]);

  const ok = view && view.state === "ok" ? view : null;

  // Report what this section rendered, read back off its own nodes after the commit.
  const key = JSON.stringify([view, viewError, refusals, refusalsError, reads, statusReads]);
  useEffect(() => {
    const el = root.current;
    if (!el || (view === undefined && !viewError && createdAt)) return;
    const text = (sel: string, n: ParentNode = el) => n.querySelector(sel)?.textContent ?? null;
    const list = el.querySelector("[data-network-refusals]");
    reportShedNetwork({
      server: shed.host,
      shed: shed.name,
      created_at: createdAt,
      mode: text("[data-network-mode]"),
      mode_words: text("[data-network-mode-words]"),
      supported: ok ? ok.supported : null,
      gone: text("[data-network-gone]"),
      error: text("[data-network-error]"),
      unpinned: text("[data-network-unpinned]"),
      rule_sets: Array.from(el.querySelectorAll<HTMLElement>("[data-network-set]")).map((s) => ({
        name: s.dataset.networkSet ?? "",
        origin: text("[data-col=origin]", s),
        entries: Array.from(s.querySelectorAll<HTMLElement>("[data-network-entry]")).map((e) => ({
          host: text("[data-col=host]", e),
          ports: text("[data-col=ports]", e),
        })),
      })),
      warnings: Array.from(el.querySelectorAll<HTMLElement>("[data-network-warning]")).map((w) => ({
        kind: w.dataset.networkWarning ?? "",
        text: w.textContent ?? "",
      })),
      refusals: list
        ? {
            rows: Array.from(list.querySelectorAll<HTMLElement>("[data-network-refusal]")).map((row) => ({
              target: text("[data-col=target]", row),
              // A name is drawn between quotes (its wrapper's text is “name”).
              quoted: /^“[\s\S]*”$/.test(row.querySelector("[data-col=target]")?.parentElement?.textContent ?? ""),
              // The target and the port lie whole inside the row (nothing cut off).
              fits: fitsIn(row, row.querySelector("[data-col=target]")?.parentElement ?? null)
                && fitsIn(row, row.querySelector("[data-col=port]")),
              absent: text("[data-col=target-absent]", row),
              port: text("[data-col=port]", row),
              reason: text("[data-col=reason]", row),
              label: text("[data-col=label]", row),
              count: text("[data-col=count]", row),
              at: text("[data-col=at]", row),
            })),
            empty: text("[data-network-empty]", list),
            note: text("[data-network-note]", list),
            incomplete: text("[data-network-incomplete]", list),
            error: text("[data-network-refusals-error]", list),
            gone: text("[data-network-refusals-gone]", list),
          }
        : null,
      reads,
      status_reads: statusReads,
      viewport: window.innerWidth,
      // Every control in the section: it offers none.
      controls: el.querySelectorAll("button, input, select, textarea, a, [role=button], [contenteditable=true]").length,
      rendered: el.textContent ?? "",
    });
  }, [key, shed.host, shed.name]); // eslint-disable-line react-hooks/exhaustive-deps
  // Cleared in the commit that removes the nodes: React 19 runs passive cleanups a paint later.
  useLayoutEffect(() => () => reportShedNetwork(null), []);

  return (
    <div ref={root} className="border-t border-shed-border px-[18px] pb-4 pt-3.5" data-shed-network-detail={`${shed.host}/${shed.name}`}>
      <Label>Network</Label>
      {!createdAt ? (
        <div className="text-[12px] text-shed-text-muted" data-network-unpinned>{NO_PIN_WORDS}</div>
      ) : view === undefined ? (
        viewError ? (
          <div className="text-[12px] font-medium text-shed-danger" data-network-error>{viewError}</div>
        ) : (
          <div className="text-[12px] text-shed-text-muted">Reading…</div>
        )
      ) : view.state === "gone" ? (
        <div className="text-[12px] text-shed-text-muted" data-network-gone>{view.words}</div>
      ) : (
        <>
          {viewError && (
            <div className="mb-1 text-[12px] font-medium text-shed-danger" data-network-error>{viewError}</div>
          )}
          <div className="text-[12.5px] text-shed-text">
            <span className="font-mono font-semibold" data-network-mode>{view.mode}</span>
            <span className="text-shed-text-secondary"> · </span>
            <span className="text-shed-text-secondary" data-network-mode-words>{view.mode_words}</span>
          </div>

          {view.warnings.length > 0 && (
            <ul className="mt-2 flex flex-col gap-1">
              {view.warnings.map((w, i) => (
                <li key={i} className="flex items-start gap-1.5 text-[12px] leading-snug" style={{ color: "var(--shed-warn-fg)" }} data-network-warning={w.kind}>
                  <AlertTriangle size={12} className="mt-[2px] flex-none" />
                  <span>{w.words}</span>
                </li>
              ))}
            </ul>
          )}

          {view.rule_sets.length > 0 && (
            <>
              <Label>Rule sets</Label>
              <div className="flex flex-col gap-2">
                {view.rule_sets.map((s) => (
                  <div key={s.name} data-network-set={s.name}>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[12.5px] font-semibold text-shed-text">{s.name}</span>
                      <span
                        className="rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold leading-none"
                        style={{
                          background: s.built_in ? "var(--shed-inset)" : "var(--shed-accent-subtle)",
                          color: s.built_in ? "var(--shed-text-secondary)" : "var(--shed-accent)",
                        }}
                        data-col="origin"
                      >
                        {s.origin_words}
                      </span>
                    </div>
                    {s.entries.length === 0 ? (
                      <div className="mt-0.5 text-[12px] text-shed-text-muted">No entries: it allows nothing.</div>
                    ) : (
                      <ul className="mt-0.5 font-mono text-[11.5px] leading-relaxed text-shed-text-secondary">
                        {s.entries.map((e, i) => (
                          <li key={i} data-network-entry>
                            <span data-col="host">{e.host}</span>
                            {e.ports_words && <span className="text-shed-text-muted"> · <span data-col="ports">{e.ports_words}</span></span>}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))}
              </div>
            </>
          )}

          {view.refusals && (
            <div className="mt-3" data-network-refusals>
              <Label>Recent refusals</Label>
              {refusals === undefined && !refusalsError ? (
                <div className="text-[12px] text-shed-text-muted">Reading…</div>
              ) : refusals?.state === "gone" ? (
                <div className="text-[12px] text-shed-text-muted" data-network-refusals-gone>{refusals.words}</div>
              ) : (
                <>
                  {refusalsError && (
                    <div className="mb-1 text-[12px] font-medium text-shed-danger" data-network-refusals-error>{refusalsError}</div>
                  )}
                  {refusals?.state === "ok" && (
                    <>
                      {refusals.rows.length === 0 ? (
                        <div className="text-[12px] text-shed-text-muted" data-network-empty>{refusals.empty_words}</div>
                      ) : (
                        <div className="overflow-hidden rounded-[8px] border border-shed-border">
                          {refusals.rows.map((r, i) => (
                            <div
                              key={`${i}/${r.target}/${r.port_words}/${r.reason_words}/${r.would}`}
                              className="flex flex-wrap items-center gap-x-3 gap-y-0.5 border-t border-shed-border px-2.5 py-1.5 font-mono text-[11.5px] first:border-t-0"
                              data-network-refusal
                            >
                              <ShieldAlert size={13} className="flex-none" style={{ color: r.would ? "var(--shed-warn-fg)" : "var(--shed-danger)" }} />
                              <span className="flex-none text-shed-text-muted" data-col="at">{when(r.latest)}</span>
                              {r.absent ? (
                                <span
                                  className="flex-none rounded-full px-2 py-0.5 font-sans text-[10.5px] italic leading-none"
                                  style={{ background: "var(--shed-inset)", color: "var(--shed-text-secondary)" }}
                                  data-col="target-absent"
                                >
                                  {ABSENT_TARGET}
                                </span>
                              ) : (
                                <span className="min-w-0 break-all text-shed-text">
                                  “<bdi data-col="target">{r.target}</bdi>”
                                </span>
                              )}
                              {r.port_words && (
                                <span
                                  className="flex-none rounded-[4px] px-1.5 py-0.5 leading-none text-shed-text-secondary"
                                  style={{ background: "var(--shed-inset)" }}
                                  data-col="port"
                                >
                                  {r.port_words}
                                </span>
                              )}
                              <span className="flex-none text-shed-text-secondary" data-col="reason">{r.reason_words}</span>
                              {r.would && (
                                <span className="flex-none text-[10.5px]" style={{ color: "var(--shed-warn-fg)" }} data-col="label">{refusals.would_words}</span>
                              )}
                              {countText(r.count) && (
                                <span className="flex-none font-semibold text-shed-text-secondary" data-col="count">{countText(r.count)}</span>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                      {refusals.incomplete_words && (
                        <div className="mt-1 text-[11.5px]" style={{ color: "var(--shed-warn-fg)" }} data-network-incomplete>{refusals.incomplete_words}</div>
                      )}
                      {limitNote(refusals) && (
                        <div className="mt-1 text-[11.5px] text-shed-text-muted" data-network-note>{limitNote(refusals)}</div>
                      )}
                    </>
                  )}
                </>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
