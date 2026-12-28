import type { IncomingMessage, Server, ServerResponse } from "node:http";

export const MAX_BODY_BYTES = 1024 * 1024;

export function contentLengthOverLimit(req: IncomingMessage): boolean {
  const raw = req.headers["content-length"];
  if (raw === undefined) return false;
  const n = Number(Array.isArray(raw) ? raw[0] : raw);
  return Number.isFinite(n) && n > MAX_BODY_BYTES;
}

export async function readJsonBody(
  req: IncomingMessage,
  max: number,
): Promise<{ ok: true; value: unknown } | { ok: false; tooLarge: true } | { ok: false; bad: true }> {
  if (contentLengthOverLimit(req)) return { ok: false, tooLarge: true };
  const chunks: Buffer[] = [];
  let seen = 0;
  try {
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
      seen += buf.length;
      if (seen > max) {
        return { ok: false, tooLarge: true };
      }
      chunks.push(buf);
    }
  } catch {
    return { ok: false, bad: true };
  }
  const text = Buffer.concat(chunks).toString("utf8");
  if (text === "") return { ok: true, value: undefined };
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false, bad: true };
  }
}

const doorHandlers = new WeakMap<Server, Set<Promise<void>>>();

/** Remember a request handler so shutdown can wait for it after the socket is gone. */
export function trackRequest(bucket: Set<Promise<void>>, work: Promise<unknown>): void {
  const tracked = Promise.resolve(work).then(
    () => undefined,
    () => undefined,
  );
  bucket.add(tracked);
  void tracked.finally(() => {
    bucket.delete(tracked);
  });
}

/**
 * Wait until every handler already in the set has finished, including one
 * that starts while this wait is running. A handler that starts after this
 * returns is not covered, so a caller closes the sockets and then calls again.
 */
export async function requestsSettled(bucket: Set<Promise<void>>): Promise<void> {
  while (bucket.size > 0) {
    await Promise.allSettled([...bucket]);
  }
}

export function trackDoorRequest(server: Server, work: Promise<unknown>): void {
  let bucket = doorHandlers.get(server);
  if (!bucket) {
    bucket = new Set();
    doorHandlers.set(server, bucket);
  }
  trackRequest(bucket, work);
}

export function operatorDoorHandlersSettled(server: Server): Promise<void> {
  const bucket = doorHandlers.get(server);
  if (!bucket) return Promise.resolve();
  return requestsSettled(bucket);
}

export function send(res: ServerResponse, status: number, body: unknown, headers?: Record<string, string>): void {
  const bytes = typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(bytes),
    "x-content-type-options": "nosniff",
    ...headers,
  });
  res.end(bytes);
}
