import { setTimeout as sleep } from "node:timers/promises";

/**
 * On Windows a file that another program has open cannot be replaced, and one that it does not share cannot be
 * written or read: a virus scanner, a backup, `copy`. That passes, and what it held up is tried again for two to
 * three seconds. A reader holds a file for microseconds when the machine is idle; the time is for the machine that
 * is not.
 */
const TRIES = 100;
const NAP_MS = 20;

const napper = new Int32Array(new SharedArrayBuffer(4));

/** Steps that were still held up at the end of their wait. */
const stuck = new Set<string>();
/** Waits that were for nothing since others last had a turn. */
let lost = 0;

const inUse = (err: unknown): boolean => ["EPERM", "EACCES", "EBUSY"].includes((err as NodeJS.ErrnoException).code ?? "");

/**
 * `step` once it is let through, for a caller that cannot go on without it. Nothing else in this process runs
 * meanwhile. So a step that its wait did not free gets one try each time until one works: a directory in the place of
 * the file, or an access list, would otherwise hold everybody up at every retry. And until others had their turn, each
 * wait that was for nothing halves the next: many files that are held together cost two waits, and one that is held for
 * a moment still gets its second try. `name` says which step it is: what is done, and to which path.
 */
export function whenLetGo<T>(name: string, step: () => T, tries = TRIES): T {
  for (let attempt = 0; ; attempt += 1) {
    try {
      const done = step();
      stuck.delete(name);
      return done;
    } catch (err) {
      if (!inUse(err) || stuck.has(name)) throw err;
      if (attempt >= Math.max(tries / 2 ** lost, 1)) {
        stuck.add(name);
        if ((lost += 1) === 1) setImmediate(() => (lost = 0)).unref();
        throw err;
      }
      // A nap and no loop that spins: under load a spin starves the very reader it waits for.
      Atomics.wait(napper, 0, 0, NAP_MS);
    }
  }
}

/** The same for a process that has other calls to go on with while it waits. */
export async function laterWhenLetGo<T>(step: () => Promise<T>, tries = TRIES): Promise<T> {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await step();
    } catch (err) {
      if (attempt >= tries || !inUse(err)) throw err;
      await sleep(NAP_MS);
    }
  }
}
