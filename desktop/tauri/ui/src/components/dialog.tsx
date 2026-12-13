/* shed desktop — the modal dialog kit, translated from the design mockup
   (design/plex/dialogs.jsx) into typed React: Scrim, DialogShell, Field, Select,
   Stepper, Switch, Segmented. Shared by the New-shed / New-session / Preferences
   dialogs so they read as one system.

   Every DialogShell is modal for the keyboard too: a `dialog` (an `alertdialog`
   with `alert`) labelled by its title. It takes focus when it opens (a control
   already holding it by `autoFocus` keeps it, else the one marked
   `data-dialog-initial`, else the first control in its body), Tab and Shift+Tab
   cycle inside it, and on close focus goes back to the control that opened it.
   The rules are `lib/focusTrap`'s. */
import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import type { LucideIcon } from "lucide-react";
import { ChevronsUpDown, X } from "lucide-react";
import { reportDialogFocus } from "@/lib/bridge";
import { DialogStack, initialFocus, shouldRestore, tabTarget } from "@/lib/focusTrap";
import { cn } from "@/lib/utils";

/** The shared dialog text-input class (Plex inset + accent focus ring). */
export const dialogInput =
  "w-full rounded-[9px] border border-shed-border bg-shed-inset px-3 py-2 text-[14px] text-shed-text outline-none focus:border-shed-accent";

/** The dialog footer's secondary (Cancel) button class. */
export const dialogBtnSecondary =
  "hlink rounded-[9px] border border-shed-border px-[18px] py-2.5 text-[14px] font-semibold text-shed-text-secondary";

/** Close the dialog on Escape while `enabled` (window keydown, scoped to mount).
 *  An Escape something else already handled (`defaultPrevented` — the lane
 *  composer's `/` menu closing itself, plan 029 P9) is not the dialog's: one
 *  Esc closes one thing. */
export function useEscClose(onClose: () => void, enabled = true) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && enabled && !e.defaultPrevented) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, enabled]);
}

/** The backdrop scrim. `mark` stamps a `data-<mark>` attr the harness can look for
    (e.g. data-create / data-launch). Backdrop mousedown closes. */
export function Scrim({ onClose, mark, children }: { onClose: () => void; mark?: string; children: React.ReactNode }) {
  const markAttr = mark ? { [`data-${mark}`]: "" } : {};
  return (
    <div
      onMouseDown={onClose}
      {...markAttr}
      className="fixed inset-0 z-50 flex items-center justify-center p-6"
      style={{
        background: "color-mix(in oklch, var(--shed-bg) 20%, rgba(0,0,0,.5))",
        backdropFilter: "blur(3px)",
        WebkitBackdropFilter: "blur(3px)",
        animation: "scrim-in .14s ease",
      }}
    >
      {children}
    </div>
  );
}

/** The open dialogs' cards; the top one keeps Tab inside itself. */
// On top is the later in the document: every dialog's scrim is at one layer, so the
// one rendered last is drawn over the others, whichever opened first.
const openDialogs = new DialogStack<HTMLElement>(
  (a, b) => (b.compareDocumentPosition(a) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0,
);

const CONTROLS =
  'a[href], area[href], button, input, select, textarea, iframe, summary, [tabindex], [contenteditable=""], [contenteditable="true"]';

/** The controls in `root` that Tab reaches, in document order. */
function tabbables(root: Element): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(CONTROLS)).filter(
    (el) =>
      el.tabIndex >= 0 &&
      !el.matches(":disabled") &&
      !(el instanceof HTMLInputElement && el.type === "hidden") &&
      !el.closest("[inert]") &&
      el.getClientRects().length > 0 &&
      getComputedStyle(el).visibility !== "hidden",
  );
}

/** Where focus is, as the harness reads it (`ui.focus`): the top dialog's title
 *  (null with none open) and the focused control (null on the page itself). */
function focusReport() {
  const top = openDialogs.top();
  const a = document.activeElement;
  const active =
    a instanceof HTMLElement && a !== document.body
      ? {
          tag: a.tagName.toLowerCase(),
          text: (a.textContent ?? "").trim().slice(0, 80),
          title: a.title || null,
          marks: a.getAttributeNames().filter((n) => n.startsWith("data-")),
          shed: a.closest<HTMLElement>("[data-shed-row]")?.dataset.shedName ?? null,
          in_dialog: top !== null && top.contains(a),
        }
      : null;
  return { dialog: top?.querySelector("[data-dialog-title]")?.textContent ?? null, active };
}

/** Keyboard focus for one open dialog card: into it on open, Tab kept inside while
 *  it is on top, and back to `opener` on close. A layout effect, so focus has moved
 *  before the first paint and before the dialog's own reports run. */
/** Focus moved into dialog `el` by the open rules ([`initialFocus`]): a control it
 *  already holds focus on keeps it. */
function focusInto(el: HTMLElement) {
  const controls = tabbables(el);
  const marked = el.querySelector<HTMLElement>("[data-dialog-initial]");
  const inBody = controls.find((c) => !c.closest("[data-dialog-header]"));
  const choice = initialFocus({
    holdsFocus: el.contains(document.activeElement),
    hasMarked: marked !== null && controls.includes(marked),
    hasBodyControl: inBody !== undefined,
    hasControl: controls.length > 0,
  });
  const target = { keep: null, marked, body: inBody, first: controls[0], dialog: el }[choice];
  target?.focus({ preventScroll: true });
}

function useDialogFocus(card: React.RefObject<HTMLDivElement | null>, opener: Element | null) {
  useLayoutEffect(() => {
    const el = card.current;
    if (!el) return;
    openDialogs.push(el);
    // The keyboard is the dialog the eye sees: one opened under another (drawn below
    // it) takes no focus, and hands back any its own autoFocus took.
    const top = openDialogs.top();
    if (top === el) focusInto(el);
    else if (top && el.contains(document.activeElement)) focusInto(top);
    reportDialogFocus(focusReport());

    // Window bubble phase, after the focused control's own handlers: a Tab one of
    // them handled (`defaultPrevented`) is not the dialog's.
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Tab" || e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
      if (!openDialogs.isTop(el)) return;
      const list = tabbables(el);
      const to = tabTarget(list.length, list.indexOf(document.activeElement as HTMLElement), e.shiftKey);
      if (to === null) return;
      e.preventDefault();
      (to < 0 ? el : list[to]).focus();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      openDialogs.remove(el);
      const a = document.activeElement;
      const focusHere = a === null || a === document.body || el.contains(a);
      // A dialog still open is now on top: it takes the keyboard, by its opener
      // when that is in it (a dialog opened from another), else by its own rules.
      const next = openDialogs.top();
      if (next && focusHere) {
        if (opener instanceof HTMLElement && opener.isConnected && next.contains(opener)) {
          opener.focus({ preventScroll: true });
        } else if (!next.contains(document.activeElement)) {
          focusInto(next);
        }
        reportDialogFocus(focusReport());
        return;
      }
      if (
        opener instanceof HTMLElement &&
        shouldRestore({
          openerConnected: opener.isConnected,
          openerIsPage: opener === document.body || opener === document.documentElement,
          focusInDialogOrLost: a === null || a === document.body || el.contains(a),
        })
      ) {
        opener.focus({ preventScroll: true });
      }
      reportDialogFocus(focusReport());
    };
  }, [card, opener]);
}

/** The dialog card: accent-tiled header (icon + title + sub + close), a scrolling
    body, and an optional footer row. `onClose` fires from the header X. `alert`
    makes it an `alertdialog`, for a confirmation; mark its safe answer (Cancel)
    `data-dialog-initial` so focus starts there. */
export function DialogShell({
  icon: Icon,
  title,
  sub,
  onClose,
  width = 480,
  footer,
  alert = false,
  children,
}: {
  icon: LucideIcon;
  title: string;
  sub?: string;
  onClose: () => void;
  width?: number;
  footer?: React.ReactNode;
  alert?: boolean;
  children: React.ReactNode;
}) {
  const titleId = useId();
  const subId = useId();
  const card = useRef<HTMLDivElement>(null);
  // Read in the first render, before a child's `autoFocus` moves focus in.
  const [opener] = useState<Element | null>(() => (typeof document === "undefined" ? null : document.activeElement));
  useDialogFocus(card, opener);
  return (
    <div
      ref={card}
      role={alert ? "alertdialog" : "dialog"}
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={sub ? subId : undefined}
      tabIndex={-1}
      onMouseDown={(e) => e.stopPropagation()}
      className="flex flex-col overflow-hidden outline-none"
      style={{
        width,
        maxWidth: "100%",
        maxHeight: "calc(100% - 36px)",
        background: "var(--shed-surface)",
        border: "1px solid var(--shed-border)",
        borderRadius: 16,
        boxShadow: "var(--shed-shadow-sel), 0 24px 60px rgba(0,0,0,.28)",
        animation: "dialog-in .18s cubic-bezier(.2,.8,.2,1)",
      }}
    >
      <div className="flex items-start gap-3 border-b border-shed-border px-6 pb-[18px] pt-4" data-dialog-header>
        <div
          className="flex h-[38px] w-[38px] flex-none items-center justify-center rounded-[10px] border"
          style={{ background: "var(--shed-accent-subtle)", borderColor: "var(--shed-accent-border)" }}
        >
          <Icon size={20} style={{ color: "var(--shed-accent)" }} />
        </div>
        <div className="min-w-0 flex-1">
          <div id={titleId} className="text-[18px] font-bold leading-tight text-shed-text" data-dialog-title>{title}</div>
          {sub && <div id={subId} className="mt-1 text-[13px] leading-snug text-shed-text-muted">{sub}</div>}
        </div>
        <button
          onClick={onClose}
          title="Close"
          className="hlink flex h-[30px] w-[30px] flex-none items-center justify-center rounded-lg text-shed-text-muted"
        >
          <X size={16} />
        </button>
      </div>
      <div className="flex flex-col gap-3.5 overflow-y-auto px-6 py-[18px]">{children}</div>
      {footer && <div className="flex items-center justify-between border-t border-shed-border px-6 py-3.5">{footer}</div>}
    </div>
  );
}

/** A labelled field row (label + optional hint/help around the control). Pass
 *  `htmlFor` (matching an `id` on the wrapped control) to associate the label with
 *  its control — the control renders as a sibling, so without it the `<label>` isn't
 *  tied to any input. Omit it for non-control children (e.g. a Segmented button
 *  group, where a `for` target would be wrong): they keep the visual label only. */
export function Field({
  label,
  hint,
  help,
  htmlFor,
  children,
}: {
  label: string;
  hint?: string;
  help?: string;
  htmlFor?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-[7px]">
      <label htmlFor={htmlFor} className="text-[13px] font-medium text-shed-text-secondary">
        {label}
        {hint && <span className="ml-[7px] font-normal text-shed-text-muted">{hint}</span>}
      </label>
      {children}
      {help && <div className="text-[12px] leading-snug text-shed-text-muted">{help}</div>}
    </div>
  );
}

/** A styled native select with a caret glyph. `id` is forwarded to the underlying
    `<select>` so a `Field htmlFor` can associate its label. */
export function Select({
  value,
  onChange,
  options,
  id,
  disabled,
}: {
  value: string;
  onChange: (v: string) => void;
  options: { value: string; label: string }[];
  id?: string;
  disabled?: boolean;
}) {
  return (
    <div className="relative">
      <select
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        disabled={disabled}
        className="w-full appearance-none rounded-[9px] border border-shed-border bg-shed-inset px-3 py-2 pr-9 text-[14px] text-shed-text outline-none focus:border-shed-accent"
        style={{ opacity: disabled ? 0.5 : 1 }}
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
      <ChevronsUpDown size={13} className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-shed-text-muted" />
    </div>
  );
}

/** A −/value/+ integer stepper. */
export function Stepper({ value, set, min = 1, max = 16 }: { value: number; set: (v: number) => void; min?: number; max?: number }) {
  const btn = "flex h-[38px] w-[34px] items-center justify-center border-y border-shed-border bg-shed-surface text-[17px] font-semibold text-shed-text-secondary";
  return (
    <div className="flex items-center">
      <button onClick={() => set(Math.max(min, value - 1))} className={cn("hbtn rounded-l-lg border-l", btn)}>
        −
      </button>
      <div className="flex h-[38px] min-w-[50px] items-center justify-center border-y border-shed-border bg-shed-bg font-mono text-[14px] font-semibold text-shed-text">{value}</div>
      <button onClick={() => set(Math.min(max, value + 1))} className={cn("hbtn rounded-r-lg border-r", btn)}>
        +
      </button>
    </div>
  );
}

/** A pill toggle switch. */
export function Switch({ on, set, disabled }: { on: boolean; set: (v: boolean) => void; disabled?: boolean }) {
  return (
    <button
      onClick={() => set(!on)}
      role="switch"
      aria-checked={on}
      disabled={disabled}
      className="hbtn flex h-[27px] w-[46px] flex-none rounded-full p-[3px]"
      style={{ background: on ? "var(--shed-accent)" : "var(--shed-border-strong)", transition: "background .15s", opacity: disabled ? 0.5 : 1 }}
    >
      <span
        className="h-[21px] w-[21px] rounded-full bg-white"
        style={{ transform: on ? "translateX(19px)" : "translateX(0)", transition: "transform .18s", boxShadow: "0 1px 2px rgba(0,0,0,.35)" }}
      />
    </button>
  );
}

/** A segmented control. Each option is `[value, label, activeColor?]`.
 *  `disabled` locks every option (a press is refused, as a pointer's is);
 *  `mark` stamps `data-<mark>="<value>"` on each option for the harness. */
export function Segmented({ options, value, set, disabled, mark }: {
  options: [string, string, string?][];
  value: string;
  set: (v: string) => void;
  disabled?: boolean;
  mark?: string;
}) {
  return (
    <div className="flex gap-[5px] rounded-[9px] border border-shed-border bg-shed-bg p-1" style={disabled ? { opacity: 0.6 } : undefined}>
      {options.map(([v, l, c]) => {
        const on = value === v;
        const markAttr = mark ? { [`data-${mark}`]: v } : {};
        return (
          <button
            key={v}
            {...markAttr}
            aria-pressed={on}
            disabled={disabled}
            onClick={() => set(v)}
            className={cn(on ? "hbtn" : "hlink", "flex-1 rounded-md px-1.5 py-2 text-[13px] font-semibold")}
            style={{
              background: on ? "var(--shed-surface)" : "transparent",
              color: on ? c ?? "var(--shed-text)" : "var(--shed-text-secondary)",
              boxShadow: on ? "var(--shed-shadow)" : "none",
              cursor: disabled ? "default" : undefined,
            }}
          >
            {l}
          </button>
        );
      })}
    </div>
  );
}
