/** How long the page waits for one answer. A body that takes a question and never answers it is as silent as one that is gone. */
const ANSWER_LIMIT_MS = 20_000;

/** Ends a request at the limit, also one whose answer stopped half way. */
export function atTheLimit(ms = ANSWER_LIMIT_MS): AbortSignal {
  const stop = new AbortController();
  setTimeout(() => stop.abort(), ms);
  return stop.signal;
}
