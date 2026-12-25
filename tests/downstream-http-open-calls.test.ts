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

type Child = {
  onCall: (call: Call) => void;
  /** A GET with a last event id. Without this it is answered 405. */
  onResume?: (lastEventId: string, res: ServerResponse) => void;
  /** A GET without one: the stream the body keeps to a child it attached. Without this it is answered 405. */
  onListen?: (res: ServerResponse) => void;
  /** The message that attaches the child whose answer comes over a stream that broke. */
  breaks?: "initialize" | "tools/list";
  /** What the body answers to a request of the child's own. */
  onAnswer?: (res: ServerResponse) => void;
  timeoutMs?: number;
};

const ATTACH: Record<string, unknown> = {
  initialize: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "slow", version: "1" } },
  "tools/list": { tools: [{ name: "ask", inputSchema: { type: "object" } }] },
};

/** A tool server on loopback that counts its open requests and answers a call the way `onCall` says. */
async function child({ onCall, onResume, onListen, onAnswer, breaks, timeoutMs = TIMEOUT_MS }: Child) {
  let asked: unknown;
  const open = new Set<ServerResponse>();
  const resumed: string[] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    open.add(res);
    res.on("close", () => open.delete(res));
    if (req.method === "GET") {
      const last = req.headers["last-event-id"];
      if (typeof last === "string") resumed.push(last);
      if (breaks !== undefined && last === breaks) return void events(res).end(event(asked, ATTACH[breaks]));
      if (typeof last === "string" && onResume) return onResume(last, res);
      if (last === undefined && onListen) return onListen(res);
      return void res.writeHead(405).end();
    }
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      const rpc = JSON.parse(raw) as { id?: unknown; method?: string };
      if (rpc.method !== undefined && rpc.method === breaks) {
        asked = rpc.id;
        return void events(res).end(`retry: 20\nid: ${breaks}\ndata: \n\n`);
      }
      if (rpc.method !== undefined && rpc.method in ATTACH) {
        res.writeHead(200, { "content-type": "application/json" });
        return void res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: ATTACH[rpc.method] }));
      }
      if (rpc.method === "tools/call") return onCall({ id: rpc.id, res });
      if (rpc.method === undefined && onAnswer) return onAnswer(res);
      res.writeHead(202).end();
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  closers.push(async () => {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  });
  const { port } = server.address() as { port: number };
  const session = await openDownstream(parseDownstreamJson(JSON.stringify({ prefix: "slow", url: `http://127.0.0.1:${port}/mcp`, timeoutMs })));
  closers.unshift(() => session.close());
  const call = () => session.tools[0]!.fn({ name: "slow.ask", arguments: {} }, { brain: "b", scopes: new Set<string>() }, "r");
  return { call, open, resumed };
}

/** How many requests are open once they are down to `rest`, or after five seconds. */
async function closesAll(open: Set<ServerResponse>, rest = 0): Promise<number> {
  for (const end = Date.now() + 5_000; open.size > rest && Date.now() < end; ) await later(50);
  return open.size;
}

const events = (res: ServerResponse): ServerResponse => res.writeHead(200, { "content-type": "text/event-stream" });
const event = (id: unknown, result: unknown): string => `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id, result })}\n\n`;
const text = (said: string) => ({ content: [{ type: "text", text: said }] });
const later = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms));

describe("a tool server behind a URL that does not finish", () => {
  for (const [what, onCall] of [
    ["never answers", () => {}],
    ["sends headers and no body", ({ res }: Call) => res.writeHead(200, { "content-type": "application/json" }).flushHeaders()],
    ["keeps an event stream open", ({ res }: Call) => events(res).write(": wait\n\n")],
  ] as const) {
    it(`${what}: the connection ends with the call that ran out of time`, async () => {
      const slow = await child({ onCall });
      const said = await Promise.allSettled(Array.from({ length: 8 }, slow.call));
      assert.ok(said.every((one) => one.status === "rejected" && /timed out/i.test(String(one.reason))), JSON.stringify(said[0]));
      assert.equal(await closesAll(slow.open), 0);
    });
  }

  it("a stream with event ids is not taken up again for a call that was given up", async () => {
    const slow = await child({
      onCall: ({ res }) => events(res).write("id: e1\ndata: \n\n"),
      onResume: (_last, res) => events(res).write(": still nothing\n\n"),
    });
    await assert.rejects(slow.call(), /timed out/i);
    assert.equal(await closesAll(slow.open), 0);
    await later(1_500);
    assert.equal(slow.open.size, 0);
    assert.deepEqual(slow.resumed, []);
  });

  it("nor when the child sends its event id only after the call was given up", async () => {
    const slow = await child({
      onCall: ({ res }) => {
        events(res).write("retry: 20\n: wait\n\n");
        setTimeout(() => res.end("id: late\ndata: \n\n"), TIMEOUT_MS + 300);
      },
      onResume: (_last, res) => events(res).write(": still nothing\n\n"),
    });
    await assert.rejects(slow.call(), /timed out/i);
    await later(1_500);
    assert.deepEqual(slow.resumed, []);
    assert.equal(slow.open.size, 0);
  });

  it("a stream taken up again that then names no event ends with its call too", async () => {
    const slow = await child({
      onCall: ({ res }) => events(res).end("retry: 20\nid: e1\ndata: \n\n"),
      onResume: (_last, res) => events(res).end(": nothing yet\n\n"),
      onListen: (res) => events(res).write(": still nothing\n\n"),
    });
    await Promise.allSettled(Array.from({ length: 4 }, slow.call));
    assert.ok(slow.resumed.length >= 4);
    // The standing stream is the one request left.
    assert.equal(await closesAll(slow.open, 1), 1);
  });

  it("a stream left open behind its answer is closed", async () => {
    const slow = await child({ onCall: ({ id, res }) => events(res).write(event(id, text("done"))) });
    assert.deepEqual((await slow.call()).content, text("done").content);
    assert.equal(await closesAll(slow.open), 0);
  });

  it("a stream left open behind its answer is closed while more calls keep coming", async () => {
    const streams: ServerResponse[] = [];
    const slow = await child({
      onCall: ({ id, res }) => {
        streams.push(events(res));
        setTimeout(() => res.write(event(id, text("done"))), 200);
      },
    });
    const calls: Promise<unknown>[] = [];
    for (const end = Date.now() + 2_500; Date.now() < end; await later(100)) calls.push(slow.call());
    assert.equal(slow.open.has(streams[0]!), false);
    await Promise.allSettled(calls);
  });

  for (const breaks of ["initialize", "tools/list"] as const) {
    it(`a child whose answer to ${breaks} comes over a stream that broke is still attached`, async () => {
      const slow = await child({ breaks, onCall: ({ id, res }) => events(res).end(event(id, text("attached"))) });
      assert.deepEqual(slow.resumed, [breaks]);
      assert.deepEqual((await slow.call()).content, text("attached").content);
    });
  }

  it("an answer to a question of the child's own, which the child never takes, does not stay open", async () => {
    let answers = 0;
    const slow = await child({
      onCall: ({ id, res }) => events(res).end(event(id, text("still served"))),
      onListen: (res) => {
        const ping = (id: number): string => `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id, method: "ping" })}\n\n`;
        events(res).write(Array.from({ length: 20 }, (_, i) => ping(i)).join(""));
      },
      onAnswer: () => void (answers += 1),
    });
    for (const end = Date.now() + 5_000; answers < 20 && Date.now() < end; ) await later(20);
    assert.equal(answers, 20);
    assert.equal(await closesAll(slow.open, 1), 1);
    assert.deepEqual((await slow.call()).content, text("still served").content);
  });

  for (const [how, bring] of [
    ["comes on the stream of another call", (b: ServerResponse, answer: string) => void setTimeout(() => b.write(answer), 1_500)],
    ["comes on the stream of another call that broke", (b: ServerResponse) => void setTimeout(() => b.end("retry: 20\nid: e1\ndata: \n\n"), 300)],
  ] as const) {
    it(`an answer that ${how} arrives, although that call is over`, async () => {
      const calls: Call[] = [];
      let late = "";
      const slow = await child({
        timeoutMs: 2_500,
        onCall: (call) => {
          calls.push(call);
          if (calls.length < 2) return;
          const [a, b] = calls as [Call, Call];
          for (const { res } of calls) events(res).write(": wait\n\n");
          late = event(a.id, text("late"));
          a.res.write(event(b.id, text("at once")));
          bring(b.res, late);
        },
        onResume: (_last, res) => events(res).end(late),
      });
      const said = await Promise.all([slow.call(), slow.call()]);
      assert.deepEqual(said.map((one) => (one.content[0] as { text: string }).text).sort(), ["at once", "late"]);
      assert.equal(await closesAll(slow.open), 0);
    });
  }

  it("a stream taken up again without a name still brings the answer", async () => {
    let asked: unknown;
    const slow = await child({
      onCall: ({ id, res }) => {
        asked = id;
        events(res).end("retry: 20\nid: e1\ndata: \n\n");
      },
      onResume: (_last, res) => events(res).end(": nothing yet\n\n"),
      onListen: (res) => (asked === undefined ? events(res).write(": standing\n\n") : events(res).end(event(asked, text("without a name")))),
    });
    assert.deepEqual((await slow.call()).content, text("without a name").content);
  });

  it("a stream that breaks while its call still waits is taken up again, and the call gets its answer", async () => {
    let asked: unknown;
    const slow = await child({
      onCall: ({ id, res }) => {
        asked = id;
        events(res).end("retry: 20\nid: e7\ndata: \n\n");
      },
      onResume: (_last, res) => events(res).end(`id: e8\n${event(asked, text("after the break"))}`),
    });
    const result = await slow.call();
    assert.deepEqual(result.content, text("after the break").content);
    assert.deepEqual(slow.resumed, ["e7"]);
  });
});
