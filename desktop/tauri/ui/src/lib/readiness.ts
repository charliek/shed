/* The dashboard's readiness for the harness (`ui.current_pane`).
 *
 * The harness sends a door's event as soon as `ui.current_pane` is set, and a
 * Tauri event with no listener yet is dropped. So each listener effect mounted
 * with the dashboard holds the pane back until its listeners are attached
 * (`holdWhile`), and the dashboard reports its pane only once no hold is left
 * (`reportedPane`). Nothing else waits on a hold: the shed list, the reports and
 * what they carry go out as before, so a hold that is never released leaves only
 * `ui.current_pane` null. */

export type Readiness = {
  /** Take a hold; the returned release is idempotent. */
  hold(): () => void;
  /** Resolves once no hold is outstanding. */
  attached(): Promise<void>;
};

export function createReadiness(): Readiness {
  let holds = 0;
  let waiters: Array<() => void> = [];
  return {
    hold() {
      holds += 1;
      let held = true;
      return () => {
        if (!held) return;
        held = false;
        holds -= 1;
        if (holds === 0) {
          const ready = waiters;
          waiters = [];
          ready.forEach((w) => w());
        }
      };
    },
    attached() {
      return holds === 0 ? Promise.resolve() : new Promise((r) => waiters.push(r));
    },
  };
}

/** Run a listener registration under a hold taken now (from the effect, before its
 *  first await), released however the registration ends: attached, or failed
 *  (`onError` is told). Returns the release for the effect's cleanup. */
export function holdWhile(
  readiness: Readiness,
  register: () => Promise<unknown>,
  onError: (e: unknown) => void,
): () => void {
  const release = readiness.hold();
  void register().catch(onError).finally(release);
  return release;
}

/** The pane the dashboard reports: none until the held listeners are attached. */
export function reportedPane<P>(pane: P, doorsLive: boolean): P | null {
  return doorsLive ? pane : null;
}
