import { strict as assert } from "node:assert";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { after, describe, it } from "node:test";

import { openDownstream, parseDownstreamJson } from "../packages/body/src/downstream.ts";

/** For what has to be answered, on however slow a machine. */
const LONG_MS = 30_000;
/** For calls that have to run out of time. The child is attached under the same limit. */
const SHORT_MS = 3_000;
/** How many connections stay open whose call is over. */
const LEFT_OPEN = 64;
/** How many messages wait for a child to take them. No call waits for these. */
const UNTAKEN = 64;
/** More than either, and no more than it takes: every one is a connection, and Windows keeps its port for two minutes. */
const MANY = 84;
const closers: (() => Promise<void>)[] = [];
after(async () => {
  for (const close of closers) await close();
});

type Call = { id: unknown; res: ServerResponse };

type Child = {
  onCall: (call: Call) => void;
  /** Instead of the answer to `initialize`. */
  onInitialize?: (call: Call, answer: string) => void;
  /** A GET with a last event id. Without this it is answered 405. */
  onResume?: (lastEventId: string, res: ServerResponse) => void;
  /** A GET without one: the stream the body keeps to a child it attached. Without this it is answered 405. */
  onListen?: (res: ServerResponse) => void;
  /** The message that attaches the child whose answer comes over a stream that broke. */
  breaks?: "initialize" | "tools/list";
  /** The answer to `tools/list` comes on a stream that is then left open, and handed over here. */
  onListed?: (res: ServerResponse) => void;
  /** The body cancels a call, or answers a request of the child's own. Without this the child takes the message. */
  onMessage?: (res: ServerResponse) => void;
  timeoutMs?: number;
};

const ATTACH: Record<string, unknown> = {
  initialize: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "slow", version: "1" } },
  "tools/list": { tools: [{ name: "ask", inputSchema: { type: "object" } }] },
};

/** A tool server on loopback that counts its open requests and answers a call the way `onCall` says. It serves nobody who has not said `initialized`. */
async function child({ onCall, onInitialize, onResume, onListen, onListed, onMessage, breaks, timeoutMs = LONG_MS }: Child) {
  let asked: unknown;
  let initialized = false;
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
      if (rpc.method === "initialize" && onInitialize) return onInitialize({ id: rpc.id, res }, event(rpc.id, ATTACH.initialize));
      if (rpc.method === "notifications/initialized") initialized = true;
      if (rpc.method === "tools/list" && !initialized) {
        res.writeHead(200, { "content-type": "application/json" });
        return void res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, error: { code: -32600, message: "not initialized" } }));
      }
      if (rpc.method === "tools/list" && onListed) {
        events(res).write(event(rpc.id, ATTACH["tools/list"]));
        return onListed(res);
      }
      if (rpc.method !== undefined && rpc.method in ATTACH) {
        res.writeHead(200, { "content-type": "application/json" });
        return void res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: ATTACH[rpc.method] }));
      }
      if (rpc.method === "tools/call") return onCall({ id: rpc.id, res });
      if (rpc.method !== "notifications/initialized" && onMessage) return onMessage(res);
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
  const call = async (): Promise<string> => {
    const result = await session.tools[0]!.fn({ name: "slow.ask", arguments: {} }, { brain: "b", scopes: new Set<string>() }, "r");
    return (result.content[0] as { text: string }).text;
  };
  return { call, open, resumed, close: () => session.close() };
}

/** A count once it is where it should be, or has not moved for ten seconds. However slow the machine is, it moves. */
async function settles(count: () => number, there: (now: number) => boolean): Promise<number> {
  let now = count();
  for (let since = Date.now(); !there(now) && Date.now() - since < 10_000; ) {
    await later(20);
    if (count() === now) continue;
    now = count();
    since = Date.now();
  }
  return now;
}

/** How many requests are open once they are down to `rest`. */
const closesDownTo = (rest: number, open: Set<ServerResponse>): Promise<number> => settles(() => open.size, (now) => now <= rest);

/** What a count comes to: `expected`, unless it does not get there or soon goes past it. */
async function comesTo(expected: number, count: () => number): Promise<number> {
  await settles(count, (now) => now >= expected);
  await later(300);
  return count();
}

const events = (res: ServerResponse): ServerResponse => res.writeHead(200, { "content-type": "text/event-stream" });
const event = (id: unknown, result: unknown): string => `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id, result })}\n\n`;
const ping = (id: number): string => `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id, method: "ping" })}\n\n`;
const PINGS = Array.from({ length: MANY }, (_, id) => ping(id)).join("");
const text = (said: string) => ({ content: [{ type: "text", text: said }] });
const later = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms));

describe("a tool server behind a URL that does not finish", { concurrency: 4 }, () => {
  for (const [what, onCall] of [
    ["never answers", () => {}],
    ["sends headers and no body", ({ res }: Call) => res.writeHead(200, { "content-type": "application/json" }).flushHeaders()],
    ["keeps an event stream open", ({ res }: Call) => events(res).write(": wait\n\n")],
  ] as const) {
    it(`${what}: calls that ran out of time leave a bounded number of connections`, async () => {
      const slow = await child({ onCall, timeoutMs: SHORT_MS });
      for (let round = 0; round < 2; round += 1) {
        const said = await Promise.allSettled(Array.from({ length: MANY / 2 }, slow.call));
        assert.ok(said.every((one) => one.status === "rejected" && /timed out/i.test(String(one.reason))), JSON.stringify(said[0]));
      }
      const left = await closesDownTo(LEFT_OPEN, slow.open);
      assert.ok(left <= LEFT_OPEN, `${left} open`);
      await slow.close();
      assert.equal(await closesDownTo(0, slow.open), 0);
    });
  }

  it("streams left open behind their answers are bounded too, and every call gets its answer", async () => {
    const slow = await child({ onCall: ({ id, res }) => events(res).write(event(id, text(`for ${String(id)}`))) });
    const said = new Set<string>();
    for (let i = 0; i < MANY; i += 1) said.add(await slow.call());
    assert.equal(said.size, MANY);
    assert.equal(await closesDownTo(LEFT_OPEN, slow.open), LEFT_OPEN);
  });

  it("a call that waits keeps its connection, however many wait", async () => {
    const calls: Call[] = [];
    const slow = await child({
      onCall: (call) => {
        calls.push(call);
        if (calls.length === MANY) for (const { id, res } of calls) events(res).end(event(id, text("answered")));
      },
    });
    const said = await Promise.all(Array.from({ length: MANY }, slow.call));
    assert.ok(said.every((one) => one === "answered"));
  });

  describe("no more than a bounded number of messages wait for a child to take them", () => {
    it("when it asks for them on the stream the body listens on", async () => {
      let messages = 0;
      const slow = await child({
        onCall: ({ id, res }) => events(res).end(event(id, text("still served"))),
        onListen: (res) => events(res).write(PINGS),
        onMessage: () => void (messages += 1),
      });
      assert.equal(await comesTo(UNTAKEN, () => messages), UNTAKEN);
      assert.equal(await slow.call(), "still served");
    });

    it("when it asks for them before it is attached, and what attaches it is sent all the same", async () => {
      let messages = 0;
      const slow = await child({
        onInitialize: ({ res }, answer) => {
          events(res).write(PINGS);
          // The answers to them are on their way first.
          void settles(() => messages, (now) => now >= UNTAKEN).then(() => res.write(answer));
        },
        onCall: ({ id, res }) => events(res).end(event(id, text("attached"))),
        onMessage: () => void (messages += 1),
      });
      assert.equal(await slow.call(), "attached");
      assert.equal(await comesTo(UNTAKEN, () => messages), UNTAKEN);
    });

    it("when it asks for them on the stream of a call that still waits", async () => {
      let messages = 0;
      let waiting: Call;
      const slow = await child({
        onCall: (call) => {
          waiting = call;
          events(call.res).write(PINGS);
        },
        onMessage: () => void (messages += 1),
      });
      const said = slow.call();
      assert.equal(await comesTo(UNTAKEN, () => messages), UNTAKEN);
      waiting!.res.end(event(waiting!.id, text("answered after all")));
      assert.equal(await said, "answered after all");
    });

    it("when they cancel calls it never answered", async () => {
      let messages = 0;
      const slow = await child({ timeoutMs: SHORT_MS, onCall: () => {}, onMessage: () => void (messages += 1) });
      const said = await Promise.allSettled(Array.from({ length: MANY }, slow.call));
      assert.ok(said.every((one) => one.status === "rejected"));
      assert.equal(await comesTo(UNTAKEN, () => messages), UNTAKEN);
      const open = await closesDownTo(LEFT_OPEN + UNTAKEN, slow.open);
      assert.ok(open <= LEFT_OPEN + UNTAKEN, `${open} open`);
    });

    it("but a child that takes them, or breaks them off, gets every one", async () => {
      // Of each kind more than may wait.
      let messages = 0;
      let ask: () => void;
      await child({
        onCall: () => {},
        onListen: (res) => {
          events(res);
          ask = () => void res.write(ping(messages));
          ask();
        },
        onMessage: (res) => {
          if (messages % 3 === 2) res.destroy();
          else res.writeHead(messages % 3 === 0 ? 202 : 204).end();
          messages += 1;
          if (messages < 4 * UNTAKEN) ask();
        },
      });
      assert.equal(await comesTo(4 * UNTAKEN, () => messages), 4 * UNTAKEN);
    });
  });

  it("the stream of a call that was given up is not taken up again for ever", async () => {
    const slow = await child({
      timeoutMs: SHORT_MS,
      onCall: ({ res }) => events(res).end("retry: 5\nid: e0\ndata: \n\n"),
      onResume: (_last, res) => events(res).end(`id: e${slow.resumed.length}\ndata: \n\n`),
    });
    await assert.rejects(slow.call(), /timed out/i);
    const atTheEnd = slow.resumed.length;
    assert.ok(atTheEnd > 0);
    const after = await comesTo(16, () => slow.resumed.length - atTheEnd);
    // One can have been on its way when the call ended.
    assert.ok(after === 16 || after === 17, `${after} more`);
  });

  describe("an answer arrives, although it comes on the stream", { concurrency: 4 }, () => {
    const crossed = async (between: number, bring: (first: ServerResponse, answer: string) => void): Promise<string[]> => {
      const calls: Call[] = [];
      let answer = "";
      const slow = await child({
        onCall: ({ id, res }) => {
          calls.push({ id, res });
          events(res).write(": wait\n\n");
          if (calls.length < 2) {
            // Its own answer comes on its own stream, which then stays open.
            if (between > 0) res.write(event(id, text("first")));
            return;
          }
          if (between === 0) calls[1]!.res.write(event(calls[0]!.id, text("first")));
          answer = event(id, text("second"));
          bring(calls[0]!.res, answer);
        },
        onResume: (_last, res) => events(res).end(answer),
      });
      const first = slow.call();
      assert.equal(await settles(() => calls.length, (now) => now > 0), 1);
      if (between > 0) {
        await first;
        await later(between);
      }
      return Promise.all([first, slow.call()]);
    };

    it("of a call that is over", async () => {
      assert.deepEqual(await crossed(0, (first, answer) => void setTimeout(() => first.write(answer), 1_500)), ["first", "second"]);
    });
    it("of a call that is over, and that stream broke", async () => {
      assert.deepEqual(await crossed(0, (first) => void setTimeout(() => first.end("retry: 20\nid: e1\ndata: \n\n"), 300)), ["first", "second"]);
    });
    it("of a call that was over long before this one began", async () => {
      assert.deepEqual(await crossed(1_500, (first, answer) => void setTimeout(() => first.write(answer), 100)), ["first", "second"]);
    });
    for (const [which, pick] of [
      ["of the call before it", (calls: Call[]) => calls.at(-2)!.res],
      ["the body listens on", (_calls: Call[], standing: ServerResponse) => standing],
    ] as const) {
      it(`${which}, after more calls than may leave theirs open`, async () => {
        const calls: Call[] = [];
        let standing: ServerResponse;
        const slow = await child({
          onListen: (res) => {
            standing = events(res);
            res.write(": standing\n\n");
          },
          onCall: (call) => {
            calls.push(call);
            if (calls.length <= MANY) return void events(call.res).write(event(call.id, text("on its own")));
            events(call.res).write(": wait\n\n");
            pick(calls, standing).write(event(call.id, text("on the other")));
          },
        });
        for (let i = 0; i < MANY; i += 1) assert.equal(await slow.call(), "on its own");
        assert.equal(await slow.call(), "on the other");
      });
    }
    it("of the tool list, after many calls", async () => {
      let listed: ServerResponse;
      let calls = 0;
      const slow = await child({
        onListed: (res) => (listed = res),
        onCall: ({ id, res }) => {
          calls += 1;
          if (calls <= MANY) return void events(res).end(event(id, text("on its own")));
          events(res).write(": wait\n\n");
          listed.write(event(id, text("on the list's stream")));
        },
      });
      for (let i = 0; i < MANY; i += 1) assert.equal(await slow.call(), "on its own");
      assert.equal(await slow.call(), "on the list's stream");
    });
  });

  for (const breaks of ["initialize", "tools/list"] as const) {
    it(`a child whose answer to ${breaks} comes over a stream that broke is still attached`, async () => {
      const slow = await child({ breaks, onCall: ({ id, res }) => events(res).end(event(id, text("attached"))) });
      assert.deepEqual(slow.resumed, [breaks]);
      assert.equal(await slow.call(), "attached");
    });
  }

  it("a stream that breaks while its call still waits is taken up again, and the call gets its answer", async () => {
    let asked: unknown;
    const slow = await child({
      onCall: ({ id, res }) => {
        asked = id;
        events(res).end("retry: 20\nid: e7\ndata: \n\n");
      },
      onResume: (_last, res) => events(res).end(`id: e8\n${event(asked, text("after the break"))}`),
    });
    assert.equal(await slow.call(), "after the break");
    assert.deepEqual(slow.resumed, ["e7"]);
  });

  it("also when it is taken up again without a name the second time", async () => {
    let asked: unknown;
    const slow = await child({
      onCall: ({ id, res }) => {
        asked = id;
        events(res).end("retry: 20\nid: e1\ndata: \n\n");
      },
      onResume: (_last, res) => events(res).end(": nothing yet\n\n"),
      onListen: (res) => (asked === undefined ? events(res).write(": standing\n\n") : events(res).end(event(asked, text("without a name")))),
    });
    assert.equal(await slow.call(), "without a name");
  });
});
