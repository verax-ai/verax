// The MCP library goes through a whole message and has a text for every wrong part of it. A list of a million wrong ones, inside
// every bound on bytes, held the body for seconds, and one of 10 MiB from a child took all the memory that the process may have.
// Since 1.32.3 the library stops at ten wrong entries of a list. It still has a text for every name at the top of a message that it
// does not know, and takes all the messages of a list in one go: the body counts those while the message comes.

import { strict as assert } from "node:assert";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { createRequire } from "node:module";
import { type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

import { loadConfig } from "../packages/body/src/config.ts";
import { listDownstreamOnce, openDownstream } from "../packages/body/src/downstream.ts";
import { listen } from "../packages/body/src/server.ts";
import { topCounter } from "../packages/body/src/wide.ts";

const MIB = 1024 * 1024;
const TOOL = { name: "echo", inputSchema: { type: "object" } };
const GOOD: Record<string, unknown> = {
  initialize: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "shop", version: "1" } },
  "tools/list": { tools: [TOOL] },
  "tools/call": { content: [{ type: "text", text: "ok" }] },
};
const many = (count: number, one: string): string => `[${`${one},`.repeat(count - 1)}${one}]`;
const BLOCK = '{"type":"text","text":"a"}';

const servers: Server[] = [];
after(() => {
  for (const server of servers) {
    server.close();
    server.closeAllConnections();
  }
});

/** ID is the id of the request. `get` is the body of the answer to a GET, which others refuse. */
type Whole = { whole: string; events?: boolean; status?: number; type?: string; get?: string };

/** A child that answers `method` with this result, given as JSON text, or with this text as it is. Everything else is in good order. */
async function child(method: string, result: string | Whole, events = false): Promise<{ prefix: string; url: string }> {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    if (req.method === "GET" && typeof result === "object" && result.get !== undefined) {
      return void res.writeHead(200, { "content-type": result.type ?? "text/event-stream" }).write(result.get);
    }
    if (req.method !== "POST") return void res.writeHead(405).end();
    const asked = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id?: unknown; method: string };
    if (asked.id === undefined) return void res.writeHead(202).end();
    if (asked.method === method && typeof result === "object") {
      const type = result.events ? "text/event-stream" : result.get === undefined ? (result.type ?? "application/json") : "application/json";
      res.writeHead(result.status ?? 200, { "content-type": type });
      return void res.end(result.whole.replaceAll("ID", JSON.stringify(asked.id)));
    }
    const text = `{"jsonrpc":"2.0","id":${JSON.stringify(asked.id)},"result":${asked.method === method ? result : JSON.stringify(GOOD[asked.method])}}`;
    res.writeHead(200, { "content-type": events ? "text/event-stream" : "application/json" }).end(events ? `data: ${text}\n\n` : text);
  });
  servers.push(server);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return { prefix: "shop", url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp` };
}

/** What a call of the child's tool comes to: its text, or the error. */
async function called(result: string | Whole, events = false): Promise<string> {
  const session = await openDownstream(await child("tools/call", result, events));
  try {
    const { content } = await session.tools[0]!.fn({ name: "shop.echo", arguments: {} }, { brain: "a", scopes: new Set<string>() }, "ref-1");
    return content.map((block) => block.text ?? "").join("");
  } catch (err) {
    return (err as Error).message;
  } finally {
    await session.close();
  }
}

/** What the library says of a list that is wrong all through, when it stops at ten entries. Up to 1.32.2 each of these was megabytes long. */
function short(text: string, start: RegExp): void {
  assert.match(text.slice(0, 200), start);
  assert.ok(text.length < 100_000, `${text.length} characters`);
}

describe("a wide answer of a child", { timeout: 120_000 }, () => {
  for (const [name, result] of [
    ["no blocks at all", `{"content":${many(10_000, "0")}}`],
    ["blocks of another kind", `{"content":${many(10_000, '{"a":1}')}}`],
    ["wrong ones behind right ones", `{"content":[${BLOCK},${BLOCK},${many(10_000, "{}").slice(1)}}`],
    ["one block with a list in it that is wrong all through", `{"content":[${BLOCK},{"type":"text","text":"a","annotations":{"audience":${many(10_000, "0")}}}]}`],
    ["one link with as many pictures", `{"content":[{"type":"resource_link","name":"a","uri":"a:b","icons":${many(10_000, "0")}}]}`],
  ] as const) {
    it(`${name}: what the library says of it is short`, async () => {
      for (const events of [false, true]) short(await called(result, events), /^downstream-call-failed:shop\.echo:\[/);
    });
  }

  it("an answer in good order is taken, however many blocks it has and whatever stands beside them", async () => {
    assert.equal(await called(`{"content":${many(100_000, BLOCK)}}`), "a".repeat(100_000));
    assert.equal(await called(`{"content":[${BLOCK}],"structuredContent":{"rows":${many(MIB, "0")}},"_meta":{"seen":${many(MIB, "0")}},"more":${many(MIB, "0")}}`), "a");
    assert.equal(await called(`{"content":[{"type":"text","text":"a","_meta":{"seen":${many(9_000, "0")}}}]}`), "a");
    const large = { name: "large", inputSchema: { type: "object", properties: { a: { enum: Array(50_000).fill(0) } } } };
    const { tools } = await listDownstreamOnce({ ...(await child("tools/list", JSON.stringify({ tools: [TOOL, large] }))), tools: ["echo"] });
    assert.deepEqual(Object.keys(tools), ["echo"]);
  });

  it("more names at the top of its messages than any has: the child is detached, as for a message with too many bytes", async () => {
    const some = (count: number): string => Array.from({ length: count }, (_, n) => `"k${n}":0`).join(",");
    const names = some(200_000);
    const answer = '"jsonrpc":"2.0","id":ID,"result":{"content":[]}';
    // The library is still the one who says that a name is wrong.
    assert.match(await called({ whole: `{${answer},${some(997)}}` }), /^downstream-call-failed:shop\.echo:\[/);
    for (const whole of [
      { whole: `{${answer},${some(998)}}` },
      { whole: `{${answer},${names}}` },
      { whole: `[{${answer},${names}}]` },
      { whole: many(100_000, '{"jsonrpc":"2.0","id":5,"method":"ping"}') },
      { whole: `data: {${answer},${names}}\n\n`, events: true },
    ]) {
      const session = await openDownstream(await child("tools/call", whole));
      try {
        for (let n = 0; n < 2; n += 1) {
          await assert.rejects(session.tools[0]!.fn({ name: "shop.echo", arguments: {} }, { brain: "a", scopes: new Set<string>() }, "ref-1"), {
            message: "downstream-call-failed:shop.echo:downstream-message-too-large",
          });
        }
      } finally {
        await session.close();
      }
    }
  });

  it("the stream of a GET is read as events whatever its media type says, and is counted like that", async () => {
    const names = Array.from({ length: 200_000 }, (_, n) => `"k${n}":0`).join(",");
    const good = `{"jsonrpc":"2.0","id":ID,"result":{"content":[${BLOCK}]}}`;
    for (const type of ["text/event-stream", "application/json", "text/plain"]) {
      const spec = await child("tools/call", { whole: good, type, get: `x: "\ndata: {"jsonrpc":"2.0",${names}}\n\n` });
      let said = "";
      // The client opens that stream beside its own requests: the attach can end by it, or one of the calls.
      const session = await openDownstream(spec).catch((err: Error) => void (said = err.message));
      for (let n = 0; n < 200 && said === ""; n += 1) {
        await session!.tools[0]!.fn({ name: "shop.echo", arguments: {} }, { brain: "a", scopes: new Set<string>() }, "ref-1").catch((err: Error) => (said = err.message));
        await new Promise((done) => setTimeout(done, 10));
      }
      await session?.close();
      assert.match(said, /^downstream-(call-failed:shop\.echo:downstream-message-too-large|message-too-large:shop)$/, type);
    }
  });

  it("an answer that is not read as a message is not counted", async () => {
    const page = `{${Array.from({ length: 2_000 }, (_, n) => `"k${n}":0`).join(",")}}`;
    assert.match(await called({ whole: page, status: 500 }), /^downstream-call-failed:shop\.echo:.*Error POSTing to endpoint/);
    assert.match(await called({ whole: page, type: "text/html" }), /^downstream-call-failed:shop\.echo:.*Unexpected content type: text\/html/);
  });

  it("a list of messages in good order is taken, and a stream of many more", async () => {
    const answer = `{"jsonrpc":"2.0","id":ID,"result":{"content":[${BLOCK}]}}`;
    const notice = '{"jsonrpc":"2.0","method":"notifications/x"}';
    assert.equal(await called({ whole: `[${many(300, notice).slice(1, -1)},${answer}]` }), "a");
    assert.equal(await called({ whole: `${`data: ${notice}\n\n`.repeat(20_000)}data: ${answer}\n\n`, events: true }), "a");
  });

  it("everybody else has a turn between two pieces of a stream", async () => {
    let turns = 0;
    let next = setImmediate(function turn() {
      turns += 1;
      next = setImmediate(turn);
    });
    const notice = 'data: {"jsonrpc":"2.0","method":"notifications/x"}\n\n';
    const count = Math.floor((8 * MIB) / notice.length);
    try {
      assert.equal(await called({ whole: `${notice.repeat(count)}data: {"jsonrpc":"2.0","id":ID,"result":{"content":[${BLOCK}]}}\n\n`, events: true }), "a");
    } finally {
      clearImmediate(next);
    }
    // A piece is what the socket gives at once, 128 KiB or less. Read in one go these events left 11 turns.
    assert.ok(turns >= 40, String(turns));
  });

  it("a tool list or a greeting of that kind attaches no child, and is no list to pin", async () => {
    for (const [method, result] of [
      ["tools/list", `{"tools":${many(10_000, "0")}}`],
      ["tools/list", `{"tools":[${JSON.stringify(TOOL)},{"name":"b","inputSchema":{"type":"object","required":${many(10_000, "0")}}}]}`],
      ["initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"a","version":"1","icons":${many(10_000, "0")}}}`],
    ] as const) {
      const spec = await child(method, result);
      for (const attach of [openDownstream, listDownstreamOnce]) {
        await assert.rejects(attach(spec), (err: Error) => (short(err.message, /^\[\n/), true), `${method} ${attach.name}`);
      }
    }
  });
});

describe("a wide request of an agent", { timeout: 120_000 }, () => {
  const icons = (count: number): string =>
    `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"a","version":"1","icons":${many(count, "0")}}}}`;

  /** What a body answers to these bodies of a POST, each from an agent with a token in good order. */
  async function answers(...texts: string[]): Promise<{ status: number; text: string }[]> {
    const dir = mkdtempSync(join(tmpdir(), "verax-wide-"));
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const jwks = { keys: [{ ...(await exportJWK(publicKey)), alg: "ES256", use: "sig", kid: "wide" }] };
    const audience = "http://127.0.0.1/wide";
    const policy = { version: 1, default: "deny", rules: [{ id: "get", tool: "memory.get", requires: ["verax:read"], text: "t" }] };
    for (const [name, value] of Object.entries({ "jwks.json": jwks, "policy.json": policy })) writeFileSync(join(dir, name), JSON.stringify(value));
    const config = loadConfig({
      VERAX_STATE_DIR: join(dir, "state"),
      VERAX_POLICY_FILE: join(dir, "policy.json"),
      VERAX_JWKS_FILE: join(dir, "jwks.json"),
      VERAX_ISSUER: "https://issuer.example",
      VERAX_AUDIENCE: audience,
      VERAX_BIND: "127.0.0.1:0",
    });
    assert.ok(config.ok);
    const body = await listen(config.value);
    const { port } = body.address() as AddressInfo;
    try {
      const token = await new SignJWT({ scope: "verax:read", tenant: "t" })
        .setProtectedHeader({ alg: "ES256", kid: "wide", typ: "JWT" })
        .setIssuer("https://issuer.example").setAudience(audience).setSubject("agent-a").setJti("j-1").setIssuedAt().setExpirationTime("5m").sign(privateKey);
      const said = [];
      for (const text of texts) {
        const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
          method: "POST",
          headers: { authorization: `Bearer ${token}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
          body: text,
        });
        said.push({ status: res.status, text: await res.text() });
      }
      return said;
    } finally {
      body.closeAllConnections();
      await new Promise((done) => body.close(done));
      rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  }

  it("gets a short answer too", async () => {
    const [said] = await answers(icons(10_000));
    assert.equal(said!.status, 200);
    short(said!.text, /^\{"jsonrpc":"2\.0","id":1,"error":\{"code":-32603,/);
  });
});

describe("the count at the top of a message, as it comes", () => {
  const says = (text: string | Uint8Array, most: number, events = false, size = Infinity): boolean => {
    const bytes = typeof text === "string" ? Buffer.from(text) : text;
    const more = topCounter(most, events);
    for (let at = 0; at < bytes.length; at += size) if (more(bytes.subarray(at, at + size))) return true;
    return false;
  };

  it("counts the names of one message, or of all in a list, and nothing that they hold", () => {
    for (const [text, names] of [
      ['{"a":0}', 1],
      ['{"a":0,"b":0,"c":0}', 3],
      ['{"a":{"x":0,"y":[1,2,3]},"b":[{"x":0,"y":0},5,6],"c":0}', 3],
      ['{"a":"\\",\\\\,","b,c,d":0,"\\\\":"{[,"}', 3],
      ['[{"a":0,"b":0},{"a":[0,0,0],"b":{"x":0,"y":0},"c":0}]', 5],
      ["[0,0,0,0]", 4],
      [' \n{ "a" : 0 ,\t"b" : 0 }', 2],
      ['\uFEFF{"é,":"ü,","b":0}', 2],
    ] as const) {
      for (const size of [Infinity, 1, 3]) {
        assert.equal(says(text, names, false, size), false, text);
        assert.equal(says(text, names - 1, false, size), names > 1, text);
      }
    }
  });

  it("in an event stream it counts what the library reads as one event, whatever stands between its lines", () => {
    const load = createRequire(createRequire(import.meta.url).resolve("@modelcontextprotocol/sdk/client/index.js"));
    const { createParser } = load("eventsource-parser") as { createParser: (on: { onEvent: (event: { data: string }) => unknown }) => { feed: (text: string) => void } };
    let seed = 7;
    const random = (below: number): number => (seed = (seed * 48_271) % 2_147_483_647) % below;
    const pick = <T>(from: readonly T[]): T => from[random(from.length)]!;
    const ASIDE = ["event: x", 'xxxx:"', "xxxx:}", 'event:"', ":", ':{"', "id: 1", "retry: 1", "data", 'x:{{"', "é", 'datas: {"', ' data: {"', "[[", '"', "\\"] as const;
    /** What the library is given: the text of each piece, but for one that ends before a character does. */
    const texts = (bytes: Uint8Array, size: number): string[] => {
      const decoder = new TextDecoder();
      return Array.from({ length: Math.ceil(bytes.length / size) || 1 }, (_, n) => decoder.decode(bytes.subarray(n && n * size, (n + 1) * size), { stream: true })).filter((text) => text !== "");
    };
    // The decoder passes over one mark of the byte order. The library passes over the bytes of that mark as three characters, when
    // they come in one piece. In more than one it takes them for the name of the first line, so nobody can say what that line is.
    const MARK = [0xef, 0xbb, 0xbf];
    const THREE = [...Buffer.from("\u00ef\u00bb\u00bf")];
    for (const before of [[], MARK]) {
      const bytes = Buffer.from([...before, ...THREE, ...Buffer.from('data: {"a":0}\n\n')]);
      const events = [Infinity, 1].map((size) => {
        let count = 0;
        const parser = createParser({ onEvent: () => (count += 1) });
        for (const text of texts(bytes, size)) parser.feed(text);
        return count;
      });
      assert.deepEqual(events, [1, 0]);
      for (const size of [Infinity, 1, 2, 7]) assert.equal(says(bytes, 1_000, true, size), true, String(size));
    }
    const STARTS = [
      [], [], [], MARK, [...MARK, ...MARK], [...MARK, 0x0a], [0xef], [0xef, 0xbb], [0xc3], [0xff],
      THREE.slice(0, 2), THREE.slice(0, 5), [...THREE.slice(0, 2), 0x0a], [0xef, 0x0d, 0x0a], [...MARK, ...THREE.slice(0, 2)], [...Buffer.from("\u00f6zet: demo\n")],
    ];
    const most = 4;
    /** The most names that the library reads in one event, and whether one of the events is no JSON. */
    const reads = (bytes: Uint8Array, size: number): { found: number; broken: boolean } => {
      let [found, broken] = [0, false];
      const parser = createParser({
        onEvent: ({ data }) => {
          try {
            found = Math.max(found, Object.keys(JSON.parse(data) as object).length);
          } catch {
            // The library goes no further with it either.
            broken = true;
          }
        },
      });
      for (const text of texts(bytes, size)) parser.feed(text);
      parser.feed("\n");
      return { found, broken };
    };
    let wide = 0;
    let narrow = 0;
    let more = 0;
    for (let round = 0; round < 20_000; round += 1) {
      const start = pick(STARTS);
      /** The text of each event, with what stands between it and the one before. */
      const parts: string[] = [];
      /** How many names the first of them was made with, those of the objects in it as well: without its first line they stand at the top. */
      let made = 0;
      let aside = "";
      const add = (text: string, count = 0): void => {
        if (parts.length === 0) made = count;
        parts.push(aside + text);
        aside = "";
      };
      for (let events = random(3) + 1; events > 0; events -= 1) {
        let stream = "";
        if (random(4) === 0) add(`data: ${pick(['"', "{", "[[", '{"a":"', '"\\', '"\\\\', "}}", '{"a":[0,'])}\n\n`);
        // The first name can be the empty one: a backslash that is left from the event before would take its end away.
        const names = Array.from({ length: random(7) + 1 }, (_, n) => `"${n === 0 && random(2) === 0 ? "" : `${pick(["k", ",", "{", "\\\\", '\\"'])}${n}`}":${pick(["0", '"a,b"', "[0,0]", '{"x":0,"y":0}'])}`);
        // Only between two parts of the JSON text can a line end.
        const words = ["{", ...names.flatMap((name, n) => (n > 0 ? [",", name] : [name])), "}"];
        let line = `data:${pick(["", " "])}`;
        for (const part of words) {
          if (random(4) === 0) {
            stream += line + pick(["\n", "\r", "\r\n"]);
            while (random(2) === 0) stream += pick(ASIDE) + pick(["\n", "\r", "\r\n"]);
            line = `data:${pick(["", " "])}`;
          }
          line += part;
        }
        // A CR and a LF beside each other are one end of a line.
        add(stream + line + pick(["\n\n", "\r\r", "\r\n\r\n", "\n\r\n", "\n\r", "\r\n\n", "\r\r\n"]), names.join("").split('":').length - 1);
        while (random(3) === 0) aside += pick(ASIDE) + pick(["\n", "\r", "\r\n"]);
      }
      const size = pick([Infinity, 1, 2, 7]);
      const [first, rest, whole] = [parts[0]!, parts.slice(1).join("") + aside, parts.join("") + aside];
      const begins = (text: string): Buffer => Buffer.from([...start, ...Buffer.from(text)]);
      const { found } = reads(begins(whole), size);
      const said = says(begins(whole), most, true, size);
      const what = `${String(start)} ${JSON.stringify(whole)} ${size} ${found}`;
      // What is left of the first message, when the library passes over its first line, is no JSON and nothing to lose. Only there
      // more can be counted, and no more than it was made with.
      const over = said && found <= most;
      if (over) assert.ok(start.length > 0 && made > most && reads(begins(first), size).broken, what);
      else assert.equal(said, found > most, what);
      assert.equal(says(Buffer.from(rest), most, true, size), reads(Buffer.from(rest), size).found > most, what);
      if (found > most) wide += 1;
      else narrow += 1;
      if (over) more += 1;
    }
    assert.ok(wide > 2_000 && narrow > 2_000 && more > 0 && more < 2_000, `${wide} ${narrow} ${more}`);
  });
});
