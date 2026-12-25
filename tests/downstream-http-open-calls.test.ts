import { strict as assert } from "node:assert";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { after, describe, it } from "node:test";

import { openDownstream, parseDownstreamJson } from "../packages/body/src/downstream.ts";

const TIMEOUT_MS = 400;
const closers: (() => Promise<void>)[] = [];
after(async () => {
  for (const close of closers) await close();
});

type Call = { id: unknown; res: ServerResponse };

/** A tool server on loopback that counts its open requests and answers a call the way `onCall` says. */
async function child(onCall: (call: Call) => void, onResume?: (lastEventId: string, res: ServerResponse) => void) {
  const open = new Set<ServerResponse>();
  const resumed: string[] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    open.add(res);
    res.on("close", () => open.delete(res));
    if (req.method === "GET") {
      const last = req.headers["last-event-id"];
      if (typeof last !== "string" || !onResume) return void res.writeHead(405).end();
      resumed.push(last);
      return onResume(last, res);
    }
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      const rpc = JSON.parse(raw) as { id?: unknown; method?: string };
      const answer = (result: unknown): void => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result }));
      };
      if (rpc.method === "initialize") return answer({ protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "slow", version: "1" } });
      if (rpc.method === "tools/list") return answer({ tools: [{ name: "ask", inputSchema: { type: "object" } }] });
      if (rpc.method === "tools/call") return onCall({ id: rpc.id, res });
      res.writeHead(202).end();
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  const { port } = server.address() as { port: number };
  const session = await openDownstream(parseDownstreamJson(JSON.stringify({ prefix: "slow", url: `http://127.0.0.1:${port}/mcp`, timeoutMs: TIMEOUT_MS })));
  closers.push(async () => {
    await session.close();
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  });
  const call = () => session.tools[0]!.fn({ name: "slow.ask", arguments: {} }, { brain: "b", scopes: new Set<string>() }, "r");
  return { call, open, resumed };
}

async function closesAll(open: Set<ServerResponse>): Promise<number> {
  for (const end = Date.now() + 5_000; open.size > 0 && Date.now() < end; ) await new Promise((done) => setTimeout(done, 50));
  return open.size;
}

const events = (res: ServerResponse): ServerResponse => res.writeHead(200, { "content-type": "text/event-stream" });
const event = (id: unknown, text: string, eventId = ""): string =>
  `${eventId === "" ? "" : `id: ${eventId}\n`}event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text }] } })}\n\n`;

describe("a tool server behind a URL that does not finish", () => {
  for (const [what, onCall] of [
    ["never answers", () => {}],
    ["sends headers and no body", ({ res }: Call) => res.writeHead(200, { "content-type": "application/json" }).flushHeaders()],
    ["keeps an event stream open", ({ res }: Call) => events(res).write(": wait\n\n")],
  ] as const) {
    it(`${what}: the connection ends with the call that ran out of time`, async () => {
      const slow = await child(onCall);
      const said = await Promise.allSettled(Array.from({ length: 8 }, slow.call));
      assert.ok(said.every((one) => one.status === "rejected" && /timed out/i.test(String(one.reason))), JSON.stringify(said[0]));
      assert.equal(await closesAll(slow.open), 0);
    });
  }

  it("a stream with event ids is not taken up again for a call that was given up", async () => {
    const slow = await child(
      ({ res }) => events(res).write("id: e1\ndata: \n\n"),
      (_last, res) => events(res).write(": still nothing\n\n"),
    );
    await assert.rejects(slow.call(), /timed out/i);
    assert.equal(await closesAll(slow.open), 0);
    await new Promise((done) => setTimeout(done, 1_500));
    assert.equal(slow.open.size, 0);
    assert.deepEqual(slow.resumed, []);
  });

  it("a stream that breaks while its call still waits is taken up again, and the call gets its answer", async () => {
    let asked: unknown;
    const slow = await child(
      ({ id, res }) => {
        asked = id;
        events(res).end("retry: 20\nid: e7\ndata: \n\n");
      },
      (_last, res) => events(res).end(event(asked, "after the break", "e8")),
    );
    const result = await slow.call();
    assert.deepEqual(result.content, [{ type: "text", text: "after the break" }]);
    assert.deepEqual(slow.resumed, ["e7"]);
  });
});
