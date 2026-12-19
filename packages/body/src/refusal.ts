import type { IncomingMessage, ServerResponse } from "node:http";

/**
 * Body bytes read and discarded after a refusal. 256 KiB is the ceiling Go's
 * `net/http` uses (`maxPostHandlerReadBytes`, 256 << 10) before it gives up
 * on an unread body. Go then half-closes and waits up to 500 ms
 * (`closeWriteAndWait`). This is not that close. Node's HTTP server already
 * closes the socket for a `Connection: close` response, so a body that ends
 * inside the budget is left to that path. Past the budget the request is
 * paused and `socket.destroy()` runs once the response has finished.
 *
 * Under the budget the body is read to its end, the response ends, and Node
 * closes the connection the way it closes any `Connection: close` response.
 * `finish` means the bytes were handed to the operating system, not that the
 * client read them. Above the budget the read is bounded and the status is
 * best effort: a peer that has already filled the socket can see a reset
 * before the status. A raw TCP client that queues its whole body in one
 * synchronous loop sees the status only under the budget. curl 8.x, reading
 * while it wrote, got 401 for 100 KiB, 512 KiB and 3 MiB content-length
 * bodies and a 3 MiB chunked body (20/20, Node 24.22.3) while the server
 * read at most about 384 KiB. That figure is a measurement. `pause()` does
 * not stop bytes Node has already buffered, so a read can pass this ceiling
 * by what is already in the stream. The listener only counts; it stores nothing.
 */
export const REFUSAL_DISCARD_BYTES = 256 * 1024;

/**
 * How long a refused body may take to end. A body still arriving after this
 * is treated as one past the byte budget: the read stops and the socket is
 * closed once the response has finished. Without this bound a client that
 * sends its body a byte at a time keeps the handler, and with it
 * `server.close()`, waiting; Node stops its request timeout checks once
 * `close()` has started.
 */
export const REFUSAL_DISCARD_MS = 2_000;

/**
 * How long the close past the budget waits for the response to finish. A
 * peer that stops reading can hold `finish` back; the socket is destroyed
 * after this either way.
 */
export const REFUSAL_FINISH_MS = 2_000;

/**
 * Called only after the token, revocation, and stale-bearer checks have
 * refused. Nothing is read on the way to that decision. The returned
 * promise settles when the body ends, when the budget is passed, when the
 * time bound is reached, or at once when the client has already gone.
 * The caller ends the response after that. Node closes the socket when a
 * `Connection: close` response finishes, so the discard has to be done
 * first or the rest of an under-budget body is cut off.
 *
 * A client that went away during the checks has already emitted `close`
 * on its socket; listeners added now would never hear it, so that case
 * returns before any listener is added.
 */
export function stopBufferingBody(req: IncomingMessage, res: ServerResponse): Promise<void> {
  if (!res.headersSent) res.setHeader("Connection", "close");
  const socket = req.socket;
  if (req.readableEnded || req.destroyed || socket === null || socket.destroyed) return Promise.resolve();
  return new Promise((resolve) => {
    let seen = 0;
    let settled = false;
    let bound: ReturnType<typeof setTimeout> | undefined;
    const done = (over: boolean): void => {
      if (settled) return;
      settled = true;
      if (bound !== undefined) clearTimeout(bound);
      req.off("data", onData);
      req.off("end", onStop);
      req.off("error", onStop);
      socket.off("close", onStop);
      if (over) {
        req.pause();
        const destroy = (): void => {
          if (!socket.destroyed) socket.destroy();
        };
        if (res.writableFinished) {
          destroy();
        } else {
          const cap = setTimeout(destroy, REFUSAL_FINISH_MS);
          cap.unref();
          res.once("finish", () => {
            clearTimeout(cap);
            destroy();
          });
        }
      }
      resolve();
    };
    const onStop = (): void => done(false);
    const onData = (chunk: Buffer | string): void => {
      if (settled) return;
      seen += typeof chunk === "string" ? Buffer.byteLength(chunk) : chunk.length;
      if (seen <= REFUSAL_DISCARD_BYTES) return;
      done(true);
    };
    req.on("data", onData);
    req.on("end", onStop);
    req.on("error", onStop);
    socket.once("close", onStop);
    bound = setTimeout(() => done(true), REFUSAL_DISCARD_MS);
    bound.unref();
    req.resume();
  });
}
