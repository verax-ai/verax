/** The registry of the simulated Windows, what of it and of the account is on the disk, and what a restart or a power cut does. */
import { isDeepStrictEqual } from "node:util";

import type { Account } from "./install-windows.ts";
import type { Task } from "./service-state.ts";

/** The two keys that the machine knows, both of the 64-bit view. `HKLM\SOFTWARE` is always there. */
export const REGISTRY_VIEW = "64-bit";
export const REGISTRY_KEYS = {
  K: "HKLM\\SOFTWARE\\Verax\\ServiceStopped",
  V: "HKLM\\SOFTWARE\\Verax\\ServiceStopped\\ThisStart",
} as const;

export type KeyName = keyof typeof REGISTRY_KEYS;
export type Why = "missing" | "denied" | "failed";
export type Answer<T = {}> = ({ ok: true } & T) | { ok: false; why: Why };

export type Kinds = { string: string; dword: number; qword: bigint; binary: Uint8Array };
export type Kind = keyof Kinds;

/** A value of a key. `put` can give one of another kind, or of none. */
export type Value = { kind?: Kind | (string & {}); data?: unknown };

export type Key = { owner: string; accessList: string; values: Record<string, Value> };

export type RegistryCall = "make" | "look" | "write" | "remove" | "flush";

export type Registry = {
  /** A new key has `security` from its first moment; one that is there keeps its own. */
  make: (name: KeyName, security?: { owner: string; accessList: string }) => Answer<{ was: boolean }>;
  look: (name: KeyName) => Answer<{ key: Key }>;
  write: <K extends Kind>(name: "K", value: string, kind: K, data: Kinds[K]) => Answer;
  /** K with V below it, or V by itself. */
  remove: (name: KeyName) => Answer;
  /** One value of K. */
  removeValue: (name: "K", value: string) => Answer;
  /** The hive `software` is on the disk. Stands for a call of Windows that gave back 0. */
  flush: () => Answer;
  /** K and V as they are, without a call that a failure could meet. */
  now: () => Keys;
  /** Any state at once, also a wrong one. */
  put: (name: KeyName, key: Key | null) => Answer;
  /** One call of that function ends with `why`: the next that would have ended well, or the one after `skip` more. */
  next: (name: RegistryCall, why: Why, how?: { after?: boolean; skip?: number }) => void;
};

export type Entry = Omit<Task, "runs">;
export type Software = { K: Key | null; entry: Entry };
export type AccountState = Omit<Account, "given">;
export type Hive<T> = { disk: T; since: T[] };
export type Hives = { software: Hive<Software>; accounts: Hive<AccountState> };
export type Keys = { K: Key | null; V: Key | null };

export type Power = {
  /** How many states of each hive are not surely on the disk. */
  open: () => { software: number; accounts: number };
  restart: () => void;
  /** "Shut down" and on again with fast startup. */
  fastStartup: () => void;
  /** For each hive: 0 is the state on the disk, n the n-th since; without a number the last. */
  cut: (at?: { software?: number; accounts?: number }) => void;
};

const ADMINISTRATORS = "S-1-5-32-544";
const CALLS: readonly RegistryCall[] = ["make", "look", "write", "remove", "flush"];
const WHYS: readonly Why[] = ["missing", "denied", "failed"];

const refused = (why: Why): { ok: false; why: Why } => ({ ok: false, why });
const done: Answer = { ok: true };

/** A deep copy that shares nothing with what it was made of. */
export function copied<T>(value: T): T {
  if (value instanceof Uint8Array) return new Uint8Array(value) as T;
  if (Array.isArray(value)) return value.map((one) => copied(one)) as T;
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [name, one] of Object.entries(value)) setOwn(out, name, copied(one));
    return out as T;
  }
  return value;
}

function setOwn(into: Record<string, unknown>, name: string, value: unknown): void {
  Object.defineProperty(into, name, { value, enumerable: true, writable: true, configurable: true });
}

const same = (a: unknown, b: unknown): boolean => isDeepStrictEqual(a, b);

function fits(kind: string, data: unknown): boolean {
  switch (kind) {
    case "string":
      return typeof data === "string";
    case "dword":
      return typeof data === "number" && Number.isInteger(data) && data >= 0 && data <= 0xffff_ffff;
    case "qword":
      return typeof data === "bigint" && data >= 0n && data <= 0xffff_ffff_ffff_ffffn;
    case "binary":
      return data instanceof Uint8Array;
    default:
      return false;
  }
}

const known = (name: string): name is KeyName => name === "K" || name === "V";

export function entryOf(task: Task): Entry {
  const entry: Entry = { there: task.there, enabled: task.enabled };
  if (task.sid !== undefined) entry.sid = task.sid;
  if (task.password !== undefined) entry.password = task.password;
  return entry;
}

export function accountStateOf({ exists, sid, enabled, description, passwordLastSet }: Account): AccountState {
  return { exists, sid, enabled, description, passwordLastSet };
}

export type PowerHost = {
  account: Account;
  task: Task;
  /** Puts an entry of the hive in the place of the present one. */
  putEntry: (entry: Entry) => void;
  /** Ends the program that lives. */
  endProgram: () => void;
  /** A start of the scheduler, by the rule for starts. */
  boot: () => void;
  /** Sees the account and the entry at each comparison. */
  observe?: () => void;
  /** The computer starts with what is on the disk, before the scheduler starts anything. */
  started?: () => void;
};

export function windowsPower(host: PowerHost) {
  const keys: Keys = { K: null, V: null };
  const software = (): Software => ({ K: copied(keys.K), entry: entryOf(host.task) });
  const accounts = (): AccountState => accountStateOf(host.account);
  let hives: Hives = { software: { disk: software(), since: [] }, accounts: { disk: accounts(), since: [] } };

  const last = <T>(hive: Hive<T>): T => (hive.since.length > 0 ? hive.since[hive.since.length - 1]! : hive.disk);
  const differs = <T>(hive: Hive<T>, now: T): boolean => !same(last(hive), now);
  const note = <T>(hive: Hive<T>, now: T): void => {
    if (differs(hive, now)) hive.since.push(now);
  };
  /** What differs from the last state of a hive goes to the end of its list. */
  const compare = (): void => {
    note(hives.software, software());
    note(hives.accounts, accounts());
    host.observe?.();
  };
  /** A function or an entry of the machine, compared before and after. */
  const around =
    <A extends unknown[], R>(call: (...args: A) => R) =>
    (...args: A): R => {
      compare();
      try {
        return call(...args);
      } finally {
        compare();
      }
    };

  type Order = { why: Why; after: boolean; skip: number };
  const orders = new Map<RegistryCall, Order[]>();
  const ordered = (name: RegistryCall): Order | undefined => {
    const list = orders.get(name);
    const first = list?.[0];
    if (!list || !first) return undefined;
    if (first.skip > 0) {
      first.skip -= 1;
      return undefined;
    }
    return list.shift();
  };
  const call = <T>(name: RegistryCall, refusal: Why | undefined, act: () => { ok: true } & T): Answer<T> => {
    if (refusal !== undefined) return refused(refusal);
    const order = ordered(name);
    if (order && !order.after) return refused(order.why);
    const answer = act();
    compare();
    return order ? refused(order.why) : answer;
  };

  const flushSoftware = (): void => {
    compare();
    hives.software = { disk: last(hives.software), since: [] };
  };

  const registry: Registry = {
    make: around((name: KeyName, security?: { owner: string; accessList: string }) => {
      const refusal = !known(name) || (name === "V" && keys.K === null) ? "missing" : undefined;
      return call("make", refusal, () => {
        const was = keys[name] !== null;
        if (!was) keys[name] = security === undefined ? { owner: ADMINISTRATORS, accessList: "", values: {} } : { owner: security.owner, accessList: security.accessList, values: {} };
        return { ok: true as const, was };
      });
    }),
    look: around((name: KeyName) => {
      const key = known(name) ? keys[name] : null;
      return call("look", key === null ? "missing" : undefined, () => ({ ok: true as const, key: copied(key!) }));
    }),
    write: around((name: "K", value: string, kind: Kind, data: unknown) => {
      const key = name === "K" ? keys.K : null;
      const refusal: Why | undefined = key === null ? "missing" : typeof value !== "string" || !fits(kind, data) ? "failed" : undefined;
      return call("write", refusal, () => {
        const values = (key!.values ??= {});
        const there = Object.keys(values).find((one) => one.toLowerCase() === value.toLowerCase()) ?? value;
        setOwn(values, there, { kind, data: copied(data) });
        return { ok: true as const };
      });
    }),
    remove: around((name: KeyName) =>
      call("remove", known(name) && keys[name] !== null ? undefined : "missing", () => {
        if (name === "K") keys.K = null;
        keys.V = null;
        return { ok: true as const };
      }),
    ),
    removeValue: around((name: "K", value: string): Answer => {
      const key = name === "K" ? keys.K : null;
      if (key === null) return refused("missing");
      if (typeof value !== "string") return refused("failed");
      const values = key.values ?? {};
      const there = Object.keys(values).find((one) => one.toLowerCase() === value.toLowerCase());
      if (there === undefined) return refused("missing");
      delete values[there];
      return { ...done };
    }),
    flush: around(() =>
      call("flush", undefined, () => {
        flushSoftware();
        return { ok: true as const };
      }),
    ),
    now: () => copied(keys),
    put: around((name: KeyName, key: Key | null): Answer => {
      if (!known(name)) return refused("missing");
      keys[name] = key === null ? null : copied(key);
      return { ...done };
    }),
    next: (name, why, { after = false, skip = 0 } = {}) => {
      if (!CALLS.includes(name)) throw new Error(`no failure can be ordered for ${String(name)}`);
      if (!WHYS.includes(why)) throw new Error(`no such failure: ${String(why)}`);
      if (!Number.isInteger(skip) || skip < 0) throw new Error(`skip is no whole number: ${String(skip)}`);
      const list = orders.get(name) ?? [];
      list.push({ why, after: after === true, skip });
      orders.set(name, list);
    },
  };

  const settle = <T>(hive: Hive<T>, n: number): Hive<T> => ({ disk: copied(n === 0 ? hive.disk : hive.since[n - 1]!), since: [] });

  const go = (s: number, a: number, cold: boolean): void => {
    hives = { software: settle(hives.software, s), accounts: settle(hives.accounts, a) };
    keys.K = copied(hives.software.disk.K);
    host.putEntry(copied(hives.software.disk.entry));
    // `given` is in no hive: no event gives a SID twice.
    Object.assign(host.account, hives.accounts.disk);
    if (!cold) return;
    keys.V = null;
    host.endProgram();
    host.started?.();
    host.boot();
  };

  const power: Power = {
    open: () => {
      compare();
      return { software: hives.software.since.length, accounts: hives.accounts.since.length };
    },
    restart: () => {
      compare();
      go(hives.software.since.length, hives.accounts.since.length, true);
    },
    fastStartup: () => {
      compare();
      go(hives.software.since.length, hives.accounts.since.length, false);
    },
    cut: (at = {}) => {
      const length = <T>(hive: Hive<T>, now: T): number => hive.since.length + (differs(hive, now) ? 1 : 0);
      const pick = (name: string, n: number | undefined, most: number): number => {
        if (n === undefined) return most;
        if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > most) throw new RangeError(`${name}: ${String(n)} is no whole number from 0 to ${most}`);
        return n;
      };
      const s = pick("software", at.software, length(hives.software, software()));
      const a = pick("accounts", at.accounts, length(hives.accounts, accounts()));
      compare();
      go(s, a, true);
    },
  };

  return {
    registry,
    power,
    compare,
    around,
    /** K, V and both hives, as copies. */
    picture: (): { registry: Keys; hives: Hives } => ({ registry: copied(keys), hives: copied(hives) }),
    /** Puts back what a picture had. Without one the registry is empty and nothing is open. */
    putBack: (was: { registry?: Keys; hives?: Hives }): void => {
      keys.K = copied(was.registry?.K ?? null);
      keys.V = copied(was.registry?.V ?? null);
      hives = was.hives ? copied(was.hives) : { software: { disk: software(), since: [] }, accounts: { disk: accounts(), since: [] } };
    },
  };
}
