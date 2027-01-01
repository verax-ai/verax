/** Whether elevated work is safe on the simulated Windows, from what has happened to it, and a program that stays behind. */
import { lstatSync } from "node:fs";

import type { Account } from "./install-windows.ts";
import type { Task } from "./service-state.ts";

/** `q`: the computer was started while shut, and has stayed shut since. `q0`: this run began with nothing, and no account was enabled since. */
export type Safe = { q: boolean; q0: boolean };

/** One run's own `q0`, and what ends that run. */
export type SafeRun = { readonly q0: boolean; end: () => void };

/** What of this a picture carries. */
export type SafeShot = { q?: boolean; staying?: string | null };

export type SafeHost = {
  account: Account;
  task: Task;
  state: string;
  /** Wraps what is not of the installer. */
  mine: <A extends unknown[], R>(call: (...args: A) => R) => (...args: A) => R;
};

/** Only ENOENT says that nothing is at that place. */
function absent(path: string): boolean {
  try {
    lstatSync(path);
    return false;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT";
  }
}

export function windowsSafe(host: SafeHost) {
  const { account, task } = host;
  const enabled = (): boolean => account.exists && account.enabled;
  const shut = (): boolean => !enabled() && (!task.there || !task.enabled);

  let q = true;
  let staying: string | null = null;
  /** The runs that have not ended, in the order in which they began. */
  const runs: { q0: boolean }[] = [];
  const endAll = (): void => {
    for (const run of runs) run.q0 = false;
  };
  const nothing = host.mine((): boolean => !account.exists && absent(host.state));

  /**
   * Sees the account and the entry as they are. Fields that a test sets by hand are seen only where this is called:
   * at each comparison of the hives and at the beginning of `safe()`. What is changed and put back between two of
   * these places is not seen; that is a limit of this machine.
   */
  const observe = (): void => {
    if (!shut()) q = false;
    if (enabled()) endAll();
  };

  return {
    observe,
    now: (): Safe => ({ q, q0: runs.at(-1)?.q0 ?? false }),
    /** A program begins to live under this SID. */
    began: (sid: string | null): void => {
      if (sid !== null) q = false;
    },
    /** The computer starts with what is on the disk, before the scheduler starts anything. */
    started: (): void => {
      staying = null;
      q = shut();
      observe();
    },
    /** A run begins. The answer is that run's own record. */
    begin: (): SafeRun => {
      const run = {
        q0: nothing(),
        end: (): void => {
          run.q0 = false;
          const at = runs.indexOf(run);
          if (at >= 0) runs.splice(at, 1);
        },
      };
      runs.push(run);
      return run;
    },
    stays: (sid: string | null | undefined): void => {
      if (sid === null || sid === undefined) throw new Error("no program with a SID lives");
      if (staying !== null) throw new Error("a program stays behind already");
      staying = sid;
    },
    staying: (): string | null => staying,
    picture: (): Required<SafeShot> => ({ q, staying }),
    /** A picture is put back while runs may be active. */
    restoring: endAll,
    /** After the rest of a picture is back. One without `q` leaves it as it was. */
    putBack: (was: SafeShot): void => {
      if (was.q !== undefined) q = was.q;
      staying = was.staying ?? null;
      observe();
    },
  };
}
