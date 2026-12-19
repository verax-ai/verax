import { strict as assert } from "node:assert";
import { globSync, mkdtempSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { connect, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { CLOSE_GRACE_MS, listen } from "../src/server.ts";
import { REFUSAL_DISCARD_BYTES, REFUSAL_DISCARD_MS, stopBufferingBody } from "../src/refusal.ts";
import { startDevIssuer } from "../../../tests/issuer-helper.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");

// The refusal reads and discards at most this many body bytes, then stops.
// 256 KiB is Go's net/http `maxPostHandlerReadBytes` (256 << 10). Go then
// half-closes and waits; this server does not. The constant comes from
// src/refusal.ts, and a test below pins it to 256 KiB.
// pause() does not cancel a read Node has already pulled in. The slack is
// two 64 KiB reads, the size of a socket read on this runtime. ~384 KiB was
// a measurement, not a promise that pause() stops at the constant.
const SOCKET_READ_BYTES = 64 * 1024;
const READ_CEILING = REFUSAL_DISCARD_BYTES + 2 * SOCKET_READ_BYTES;
const UNDER_BYTES = 100 * 1024;
const BODY_BYTES = 512 * 1024;
const CHUNK_BYTES = 3 * 1024 * 1024;
// Own limit for the status line. A missing 401 settles here and the close
// and byte asserts still run. Node's keep-alive timer is about 6s; the
// refusal has to finish inside this budget instead.
const RESPONSE_BUDGET_MS = 1_500;
const CLOSE_BUDGET_MS = 1_500;

type HttpRead = { status: number; body: string; connection: string; complete: boolean };

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Reads one HTTP/1.1 response. The timer, `close`, and `error` all settle,
 * including when the status never arrives, so the caller can still measure
 * the socket. `complete` is false when the body was cut off.
 */
function readResponse(socket: Socket): Promise<HttpRead> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let settled = false;
    const finish = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("close", finish);
      socket.off("error", finish);
      const raw = Buffer.concat(chunks);
      const split = raw.indexOf("\r\n\r\n");
      if (split < 0) {
        resolve({ status: 0, body: "", connection: "", complete: false });
        return;
      }
      const header = raw.subarray(0, split).toString("latin1");
      const status = Number(/^HTTP\/1\.1 (\d+)/.exec(header)?.[1] ?? "0");
      const length = Number(/content-length:\s*(\d+)/i.exec(header)?.[1] ?? "0");
      const connection = (/connection:\s*([^\r\n]+)/i.exec(header)?.[1] ?? "").trim().toLowerCase();
      const body = raw.subarray(split + 4);
      const complete = body.length >= length;
      resolve({
        status,
        body: body.subarray(0, Math.min(body.length, length)).toString("utf8"),
        connection,
        complete,
      });
    };
    const onData = (buf: Buffer): void => {
      chunks.push(buf);
      const raw = Buffer.concat(chunks);
      const split = raw.indexOf("\r\n\r\n");
      if (split < 0) return;
      const header = raw.subarray(0, split).toString("latin1");
      const length = Number(/content-length:\s*(\d+)/i.exec(header)?.[1] ?? "0");
      if (raw.length < split + 4 + length) return;
      finish();
    };
    const timer = setTimeout(finish, RESPONSE_BUDGET_MS);
    socket.on("data", onData);
    socket.on("close", finish);
    socket.on("error", finish);
  });
}

/**
 * Yields between pieces so the socket can deliver the response while the
 * body is still going out. A single synchronous write of an over-budget
 * body does not: the peer is reset before that client reads the status.
 * This stops on `close` or `error` so a reset does not hang the test.
 */
function writeWhileReading(socket: Socket, payload: Buffer, piece: number): Promise<void> {
  return new Promise((resolve) => {
    let offset = 0;
    let settled = false;
    const done = (): void => {
      if (settled) return;
      settled = true;
      socket.off("error", done);
      socket.off("close", done);
      resolve();
    };
    socket.on("error", done);
    socket.on("close", done);
    const step = (): void => {
      if (settled || socket.destroyed || offset >= payload.length) {
        done();
        return;
      }
      const end = Math.min(offset + piece, payload.length);
      let queued = false;
      try {
        queued = socket.write(payload.subarray(offset, end));
      } catch {
        done();
        return;
      }
      offset = end;
      if (offset >= payload.length) {
        done();
        return;
      }
      if (!queued) socket.once("drain", step);
      else setImmediate(step);
    };
    setImmediate(step);
  });
}

function mcpHeader(port: number, extra: string): string {
  return (
    `POST /mcp HTTP/1.1\r\n` +
    `Host: 127.0.0.1:${port}\r\n` +
    `content-type: application/json\r\n` +
    `accept: application/json, text/event-stream\r\n` +
    `authorization: Bearer not-a-token\r\n` +
    extra +
    `\r\n`
  );
}

async function openBody(): Promise<{
  port: number;
  server: Awaited<ReturnType<typeof listen>>;
  closeHttp: () => Promise<void>;
  close: () => Promise<void>;
}> {
  const stateDir = mkdtempSync(join(tmpdir(), "verax-unauth-body-"));
  const audience = "http://127.0.0.1/verax-test";
  const issuer = await startDevIssuer(0, audience);
  const server = await listen({
    issuer: issuer.issuer,
    jwksUrl: issuer.jwksUrl,
    audience,
    stateDir,
    bindHost: "127.0.0.1",
    bindPort: 0,
    policyFile,
    tlsTerminated: false,
  });
  const port = (server.address() as { port: number }).port;
  let httpClose: Promise<void> | undefined;
  const closeHttp = (): Promise<void> => {
    httpClose ??= new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
    return httpClose;
  };
  let closing: Promise<void> | undefined;
  return {
    port,
    server,
    closeHttp,
    close: () => {
      closing ??= (async () => {
        await closeHttp();
        await issuer.close();
      })();
      return closing;
    },
  };
}

function watchAccepted(server: Awaited<ReturnType<typeof listen>>): {
  socket: () => Socket | undefined;
  closed: () => boolean;
} {
  let accepted: Socket | undefined;
  let closed = false;
  server.on("connection", (socket) => {
    accepted = socket;
    socket.on("error", () => undefined);
    socket.once("close", () => {
      closed = true;
    });
  });
  return { socket: () => accepted, closed: () => closed };
}

async function untilConnected(socket: Socket): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", () => resolve());
    socket.once("error", reject);
  });
}

function assertRefusal(response: HttpRead): void {
  assert.equal(response.complete, true, `incomplete response status=${response.status}`);
  assert.equal(response.status, 401);
  assert.equal(JSON.parse(response.body).error, "unauthorized");
  assert.equal(response.connection, "close");
}

describe("unauthenticated POST /mcp", () => {
  it("bounds a 512 KiB refusal to the discard budget plus two socket reads, and closes", async () => {
    const body = await openBody();
    const accepted = watchAccepted(body.server);
    const client = connect(body.port, "127.0.0.1");
    client.on("error", () => undefined);
    try {
      await untilConnected(client);
      const payload = Buffer.alloc(BODY_BYTES, 0x61);
      // The listener is on before the body, and the write yields. Above the
      // budget that is still not enough for this client to read the status:
      // the socket is destroyed when the response finishes. The bounded read
      // and the close are what this test holds.
      const pending = readResponse(client);
      client.write(mcpHeader(body.port, `content-length: ${payload.length}\r\n`));
      const writing = writeWhileReading(client, payload, 16 * 1024);
      const response = await pending;
      await Promise.race([writing, wait(CLOSE_BUDGET_MS)]);
      const started = Date.now();
      while (!accepted.closed() && Date.now() - started < CLOSE_BUDGET_MS) await wait(20);
      const serverSocket = accepted.socket();
      assert.ok(serverSocket, "server did not accept the connection");
      assert.equal(accepted.closed(), true, `server left the refused connection open for ${Date.now() - started}ms`);
      assert.ok(
        serverSocket.bytesRead > REFUSAL_DISCARD_BYTES,
        `server read ${serverSocket.bytesRead}, which is under the ${REFUSAL_DISCARD_BYTES} discard budget`,
      );
      assert.ok(
        serverSocket.bytesRead <= READ_CEILING,
        `server read ${serverSocket.bytesRead} bytes; ceiling is ${READ_CEILING} ` +
          `(${REFUSAL_DISCARD_BYTES} discard plus two ${SOCKET_READ_BYTES}-byte reads)`,
      );
      // The reader is attached and the write yields, and the status is still
      // absent: destroy() after finish resets this socket before the bytes
      // are read (status 0). A curl client that reads while it writes got
      // the 401; this raw client cannot. A complete response would be the refusal.
      if (response.complete) assertRefusal(response);
    } finally {
      client.destroy();
      await body.close();
    }
  });

  it("bounds a 3 MiB chunked refusal to the same ceiling and closes", async () => {
    const body = await openBody();
    const accepted = watchAccepted(body.server);
    const client = connect(body.port, "127.0.0.1");
    client.on("error", () => undefined);
    try {
      await untilConnected(client);
      const payload = Buffer.alloc(CHUNK_BYTES, 0x62);
      const pending = readResponse(client);
      client.write(mcpHeader(body.port, `transfer-encoding: chunked\r\n`));
      client.write(`${payload.length.toString(16)}\r\n`);
      const writing = writeWhileReading(client, payload, 16 * 1024).then(() => {
        if (!client.destroyed) client.write("\r\n0\r\n\r\n");
      });
      const response = await pending;
      await Promise.race([writing, wait(CLOSE_BUDGET_MS)]);
      const started = Date.now();
      while (!accepted.closed() && Date.now() - started < CLOSE_BUDGET_MS) await wait(20);
      const serverSocket = accepted.socket();
      assert.ok(serverSocket, "server did not accept the connection");
      assert.equal(accepted.closed(), true, `server left the chunked refusal open for ${Date.now() - started}ms`);
      assert.ok(
        serverSocket.bytesRead > REFUSAL_DISCARD_BYTES,
        `server read ${serverSocket.bytesRead} of a chunked refusal, under the ${REFUSAL_DISCARD_BYTES} budget`,
      );
      assert.ok(
        serverSocket.bytesRead <= READ_CEILING,
        `server read ${serverSocket.bytesRead} bytes of a chunked refusal; ceiling is ${READ_CEILING}`,
      );
      // Same limit as the 512 KiB case: this client does not observe the 401.
      if (response.complete) assertRefusal(response);
    } finally {
      client.destroy();
      await body.close();
    }
  });

  it("answers 401 for a 100 KiB body, reads that body to the end, and closes on its own", async () => {
    const body = await openBody();
    const accepted = watchAccepted(body.server);
    let bodyBytes = 0;
    let ended = false;
    body.server.on("request", (req) => {
      req.on("data", (chunk: Buffer | string) => {
        bodyBytes += typeof chunk === "string" ? Buffer.byteLength(chunk) : chunk.length;
      });
      req.on("end", () => {
        ended = true;
      });
      req.on("error", () => undefined);
    });
    const client = connect(body.port, "127.0.0.1");
    client.on("error", () => undefined);
    try {
      await untilConnected(client);
      const payload = Buffer.alloc(UNDER_BYTES, 0x63);
      const pending = readResponse(client);
      // Under the budget a single queued write still gets the status.
      // socket.bytesRead counts the headers too, so the body is proved
      // with the data counter and the end event.
      client.write(mcpHeader(body.port, `content-length: ${payload.length}\r\n`));
      client.write(payload);
      const response = await pending;
      const started = Date.now();
      while ((!accepted.closed() || !ended) && Date.now() - started < CLOSE_BUDGET_MS) await wait(20);
      const serverSocket = accepted.socket();
      assert.ok(serverSocket, "server did not accept the connection");
      assert.equal(ended, true, `request end did not fire after ${bodyBytes} body bytes`);
      assert.equal(
        bodyBytes,
        UNDER_BYTES,
        `data listener saw ${bodyBytes} of ${UNDER_BYTES}; socket.bytesRead is ${serverSocket.bytesRead} and also counts the headers`,
      );
      assert.ok(
        serverSocket.bytesRead > bodyBytes,
        `bytesRead ${serverSocket.bytesRead} should sit above the ${bodyBytes} body bytes because it includes the headers`,
      );
      assert.equal(accepted.closed(), true, `server left the under-budget refusal open for ${Date.now() - started}ms`);
      assertRefusal(response);
    } finally {
      client.destroy();
      await body.close();
    }
  });

  it("finishes close while a refused over-budget body is still arriving", async () => {
    const body = await openBody();
    const accepted = watchAccepted(body.server);
    const client = connect(body.port, "127.0.0.1");
    client.on("error", () => undefined);
    // Under the 1 MiB content-length refusal, and over the discard budget,
    // so this is the authentication refusal rather than 413.
    const payload = Buffer.alloc(BODY_BYTES, 0x64);
    let offset = 0;
    let pumping = true;
    const pump = (): void => {
      if (!pumping || client.destroyed || offset >= payload.length) return;
      const end = Math.min(offset + 16 * 1024, payload.length);
      let queued = false;
      try {
        queued = client.write(payload.subarray(offset, end));
      } catch {
        return;
      }
      offset = end;
      if (!queued) client.once("drain", pump);
      else setTimeout(pump, 15);
    };
    try {
      await untilConnected(client);
      // Discard the response so a full send buffer cannot hold the socket open.
      client.on("data", () => undefined);
      client.write(mcpHeader(body.port, `content-length: ${payload.length}\r\n`));
      // More than the discard budget is queued immediately. The rest is still
      // arriving when close is asked for.
      const primed = Math.min(payload.length, REFUSAL_DISCARD_BYTES + 32 * 1024);
      client.write(payload.subarray(0, primed));
      offset = primed;
      pump();
      const ready = Date.now();
      while (Date.now() - ready < 400) {
        const sock = accepted.socket();
        if (sock && (sock.bytesRead > 32 * 1024 || accepted.closed())) break;
        await wait(10);
      }
      assert.ok(offset < payload.length, `the body finished before close (sent ${offset} of ${payload.length})`);
      const started = Date.now();
      const outcome = await Promise.race([
        body.closeHttp().then(() => "closed" as const),
        wait(CLOSE_BUDGET_MS).then(() => "timeout" as const),
      ]);
      pumping = false;
      assert.equal(outcome, "closed", `close still running after ${Date.now() - started}ms`);
      const waitClose = Date.now();
      while (!accepted.closed() && Date.now() - waitClose < CLOSE_BUDGET_MS) await wait(20);
      assert.equal(accepted.closed(), true, "refused socket still open after close");
      assert.ok(accepted.socket(), "server did not accept the connection");
    } finally {
      pumping = false;
      client.destroy();
      await body.close();
    }
  });

  it("the discard budget is Go's 256 KiB", () => {
    assert.equal(REFUSAL_DISCARD_BYTES, 256 * 1024);
    // The trickle test below waits REFUSAL_DISCARD_MS + 1.5 s; the close grace
    // must be longer, or it could pass that test on its own.
    assert.ok(REFUSAL_DISCARD_MS + 1_500 < CLOSE_GRACE_MS);
  });

  it("settles at once for a client that left before the refusal", async () => {
    let outcome = "handler did not run";
    let handled: () => void = () => undefined;
    const reached = new Promise<void>((resolve) => {
      handled = resolve;
    });
    // The handler waits for the client to go, as a slow bearer check would,
    // and only then refuses. The socket's close has fired before the call.
    const server = createServer(async (req, res) => {
      await new Promise<void>((resolve) => {
        if (req.socket.destroyed) resolve();
        else req.socket.once("close", () => resolve());
      });
      const started = Date.now();
      outcome = await Promise.race([
        stopBufferingBody(req, res).then(() => `settled in ${Date.now() - started} ms`),
        wait(1_000).then(() => "did not settle within 1000 ms"),
      ]);
      if (!res.writableEnded) res.end();
      handled();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;
    const client = connect(port, "127.0.0.1");
    client.on("error", () => undefined);
    try {
      await new Promise<void>((resolve) => client.once("connect", () => resolve()));
      client.write(`POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\ncontent-length: ${UNDER_BYTES}\r\n\r\n`);
      client.write(Buffer.alloc(1024, 0x61));
      await wait(50);
      client.destroy();
      await Promise.race([reached, wait(3_000)]);
    } finally {
      client.destroy();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    assert.match(outcome, /^settled in \d+ ms$/, outcome);
  });

  it("closes the server while a refused body trickles in under the budget", async () => {
    const body = await openBody();
    const client = connect(body.port, "127.0.0.1");
    client.on("error", () => undefined);
    await new Promise<void>((resolve) => client.once("connect", () => resolve()));
    client.write(
      `POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${body.port}\r\ncontent-type: application/json\r\n` +
        `authorization: Bearer not-a-token\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n`,
    );
    const drip = setInterval(() => {
      if (!client.destroyed) client.write("1\r\nx\r\n");
    }, 100);
    try {
      await wait(300);
      const started = Date.now();
      const result = await Promise.race([
        body.close().then(() => "closed"),
        // Under CLOSE_GRACE_MS, so the close grace cannot pass this test for the
        // refusal bound.
        wait(REFUSAL_DISCARD_MS + 1_500).then(() => "still open"),
      ]);
      assert.equal(result, "closed", `server close after ${Date.now() - started} ms`);
    } finally {
      clearInterval(drip);
      client.destroy();
    }
  });

  it("closes the server while a client sends its headers a line at a time", async () => {
    const body = await openBody();
    const client = connect(body.port, "127.0.0.1");
    client.on("error", () => undefined);
    await new Promise<void>((resolve) => client.once("connect", () => resolve()));
    client.write(`POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${body.port}\r\n`);
    let line = 0;
    const drip = setInterval(() => {
      if (!client.destroyed) client.write(`x-pad-${line++}: a\r\n`);
    }, 200);
    try {
      await wait(500);
      const started = Date.now();
      const result = await Promise.race([
        body.close().then(() => "closed"),
        wait(CLOSE_GRACE_MS + 5_000).then(() => "still open"),
      ]);
      assert.equal(result, "closed", `server close after ${Date.now() - started} ms`);
    } finally {
      clearInterval(drip);
      client.destroy();
    }
  });

  it("does not assign a method or a private field on a socket, request, or response", () => {
    // Pattern, per line, after // comments are stripped:
    //   (socket|request|response|req|res) . <prop> =     (not == or ===)
    // A hit is a prop that starts with "_", a prop in METHOD_NAMES, or a
    // right-hand side that is a function (`function` or `=>`).
    //
    // Named exception, and the only one: res.writeHead, res.write, and
    // res.end inside closeToTransport in packages/body/src/server.ts.
    // Those three have been there since 8e20984 so a thrown handler cannot
    // write a second answer over a 409 or a 507.
    //
    // This scan cannot see: an assignment split across lines; a computed
    // name (socket["destroy"] =); an alias (const s = req.socket; s.resume =);
    // Object.defineProperty, Reflect.set, or a prototype write; a method
    // whose name is not in METHOD_NAMES and whose right-hand side is not a
    // function literal; a receiver named something else (incoming, msg).
    const METHOD_NAMES = new Set([
      "addListener",
      "cork",
      "destroy",
      "destroySoon",
      "emit",
      "end",
      "on",
      "once",
      "pause",
      "pipe",
      "push",
      "read",
      "removeListener",
      "resume",
      "setEncoding",
      "setHeader",
      "setTimeout",
      "uncork",
      "unpipe",
      "unshift",
      "write",
      "writeHead",
    ]);
    const assignmentSource =
      String.raw`\b(socket|request|response|req|res)\s*\.\s*([A-Za-z_][A-Za-z0-9]*)\s*(?<![!=<>])=(?!=)`;
    const files = globSync("packages/*/src/**/*.ts", { cwd: root });
    const hits: string[] = [];
    const allowed: string[] = [];
    for (const file of files) {
      const text = readFileSync(join(root, file), "utf8");
      const lines = text.split(/\r?\n/);
      const span = closeToTransportSpan(lines);
      const normalized = file.replace(/\\/g, "/");
      let block = false;
      lines.forEach((line, index) => {
        const code = codeOf(line, block);
        block = code.block;
        const assignment = new RegExp(assignmentSource, "g");
        for (const match of code.text.matchAll(assignment)) {
          const receiver = match[1] ?? "";
          const prop = match[2] ?? "";
          const rhs = code.text.slice((match.index ?? 0) + match[0].length);
          const method = prop.startsWith("_") || METHOD_NAMES.has(prop) || /=>|\bfunction\b/.test(rhs);
          if (!method) continue;
          const named =
            span !== null &&
            normalized.endsWith("packages/body/src/server.ts") &&
            index >= span.start &&
            index <= span.end &&
            receiver === "res" &&
            (prop === "writeHead" || prop === "write" || prop === "end");
          if (named) {
            allowed.push(prop);
            continue;
          }
          hits.push(`${normalized}:${index + 1}:${receiver}.${prop}`);
        }
      });
    }
    assert.deepEqual(allowed, ["writeHead", "write", "end"]);
    assert.deepEqual(hits, []);
    const server = readFileSync(join(root, "packages", "body", "src", "server.ts"), "utf8");
    assert.match(server, /import \{ stopBufferingBody \} from "\.\/refusal\.ts";/);
  });
});

function codeOf(line: string, inBlock: boolean): { text: string; block: boolean } {
  let text = "";
  let block = inBlock;
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i] ?? "";
    const next = line[i + 1] ?? "";
    if (block) {
      if (ch === "*" && next === "/") {
        block = false;
        i += 1;
      }
      continue;
    }
    if (quote) {
      text += ch;
      if (ch === "\\") {
        text += next;
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "/" && next === "*") {
      block = true;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") break;
    if (ch === "'" || ch === '"' || ch === "`") quote = ch;
    text += ch;
  }
  return { text, block };
}

function closeToTransportSpan(lines: string[]): { start: number; end: number } | null {
  const start = lines.findIndex((line) => /\bfunction closeToTransport\b/.test(line));
  if (start < 0) return null;
  let depth = 0;
  let seen = false;
  for (let i = start; i < lines.length; i++) {
    const text = lines[i] ?? "";
    for (const ch of text) {
      if (ch === "{") {
        depth += 1;
        seen = true;
      } else if (ch === "}") {
        depth -= 1;
        if (seen && depth === 0) return { start, end: i };
      }
    }
  }
  return null;
}
