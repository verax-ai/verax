import { AsyncLocalStorage } from "node:async_hooks";
import { types } from "node:util";

const admitted = new AsyncLocalStorage<ReadonlySet<object>>();

/**
 * Identity of a ledger for admission. A wrapper that only forwards reads is
 * the same ledger as the instance it wraps: the serving-read test hides
 * `ambiguousHold` that way, and `approvePending` is then handed the instance
 * while the approvals log still holds the wrapper. Object identity treats
 * those as two ledgers, so the status write misses the admission short-circuit,
 * takes the approval queue the approval already holds, and never returns.
 * A second ledger is bound itself, so a copied symbol does not make it the
 * first. A plain object is not a wrapper and keeps its own identity.
 */
const WRITE_IDENTITY = Symbol("verax.ledgerWriteIdentity");
const boundLedgers = new WeakSet<object>();

export function bindLedgerWriteIdentity(ledger: object): void {
  if (boundLedgers.has(ledger)) return;
  boundLedgers.add(ledger);
  Object.defineProperty(ledger, WRITE_IDENTITY, {
    value: ledger,
    enumerable: false,
    writable: false,
    configurable: false,
  });
}

function admitKey(ledger: object): object {
  if (boundLedgers.has(ledger)) return ledger;
  if (!types.isProxy(ledger)) return ledger;
  const forwarded = (ledger as { [WRITE_IDENTITY]?: unknown })[WRITE_IDENTITY];
  if (typeof forwarded === "object" && forwarded !== null && boundLedgers.has(forwarded)) return forwarded;
  return ledger;
}

/**
 * Work that was accepted before close may still append, but only into the
 * ledger that accepted it. A call from outside that context, or into a
 * different ledger, is a new write and is refused once close has started.
 */
export function admitLedgerWrites<T>(ledger: object, fn: () => Promise<T>): Promise<T> {
  const next = new Set<object>(admitted.getStore());
  next.add(admitKey(ledger));
  return admitted.run(next, fn);
}

export function ledgerWritesAdmitted(ledger: object): boolean {
  return admitted.getStore()?.has(admitKey(ledger)) === true;
}
