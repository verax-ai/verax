/**
 * What the panel reads and writes with. The development page and the packaged
 * page sign in differently; the panel is handed one of these and does not know
 * which.
 *
 * It is a value and not a module's state on purpose: whatever starts with one
 * session, an approval waiting for a finger included, ends with that one.
 */
export type PanelSession = {
  /** Resolves once there is something to read with, or says why there is not. */
  begin(): Promise<"ok" | "redirect" | "demo" | "error">;
  /** The machine's own words for the last `error`. */
  issue(): string | null;
  /**
   * `use` marks what a person did. The body keeps a session open for those,
   * and for nothing else, so a call that forgets to say is not use.
   */
  fetch(path: string, init?: RequestInit, use?: "use"): Promise<Response>;
  /** For deciding what to draw. The body decides what is allowed. */
  scopes(): ReadonlySet<string>;
  /** Whether somebody was at the page since this was last asked. */
  attended(): boolean;
  /** Sign in again, when a session cannot read the ledger. */
  signIn(): void;
  healthPath: "/healthz" | "/api/health";
  /** Whether `/api/report` is there to ask: only the panel's own listener answers it. */
  ownListener: boolean;
  /** The reconcile card's file, which only a development page has beside it. */
  reconcilePath: string | null;
  /** Where the sample opens. Null draws it in place of what is on screen. */
  sampleHref: string | null;
};
