/** One async tail so a later turn cannot start until the earlier one settles. */
export class SerialQueue {
  private tail: Promise<void> = Promise.resolve();
  private depth = 0;

  enqueue<T>(fn: () => Promise<T>): Promise<T> {
    this.depth += 1;
    const run = this.tail.then(fn, fn);
    this.tail = run.then(
      () => {
        this.depth -= 1;
      },
      () => {
        this.depth -= 1;
      },
    );
    return run;
  }

  /**
   * The tail as it is now: every task already accepted, including one that
   * failed. A task enqueued after this call is not part of the promise.
   */
  drain(): Promise<void> {
    return this.tail;
  }

  /** Tasks accepted and not yet settled. */
  get pending(): number {
    return this.depth;
  }
}
