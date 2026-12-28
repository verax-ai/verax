import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Readable } from "node:stream";
import { canonical } from "@cedulon/core";
import type { SignedEffectExtract } from "@cedulon/effect-extract";
import { DISPLAY_ESCAPE_CLASS, effectDescriptor, samePublicKey, sha256Canonical, terminalText, thirdPartyReceiptRejection } from "@verax-ai/proxy";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { getDefaultEnvironment, StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { CallToolResultSchema, LATEST_PROTOCOL_VERSION, ListToolsResultSchema } from "@modelcontextprotocol/sdk/types.js";
import type { Principal, ToolCall, ToolResult } from "@verax-ai/proxy";
import { topCounter } from "./wide.ts";

export type DownstreamToolFn = (
  call: ToolCall,
  principal: Principal,
  ref?: string,
) => Promise<ToolResult>;

/**
 * One child, reached one of two ways. `command` spawns it over stdio;
 * `url` speaks Streamable HTTP to one already running. Exactly one of the
 * two: a document naming both does not say which the operator meant, and a
 * document naming neither says nothing at all.
 */
export type DownstreamSpec = {
  prefix: string;
  /** Operator-pinned downstream Ed25519 SPKI public key. */
  effectKeyPem?: string;
  /** stdio: the process to start. */
  command?: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  /** HTTP: the MCP endpoint of a server already running. */
  url?: string;
  /** HTTP: headers the operator sends to the child, such as its own bearer. */
  headers?: Record<string, string>;
  /**
   * HTTP only. The operator wrote that this child may be called with no
   * credential. Absent, a body that enforces the check refuses a child that
   * has no `headers`, that answers an initialize without them, or whose
   * probe cannot decide.
   */
  unauthenticated?: "acknowledged";
  timeoutMs?: number;
  /**
   * stdio only. The operator wrote that this child runs as the same user
   * as the body and can read the body's signing keys. Required on stdio;
   * forbidden on HTTP.
   */
  trust?: "same-user";
  /**
   * Child tool names to attach, unprefixed. Only these enter the registry
   * and only these are held to the bounds; a name the child does not offer
   * stops the attach. Absent means every tool the child lists.
   */
  tools?: string[];
  /**
   * Content address of the manifest the operator approved: `sha256:` and 64
   * lowercase hex digits. Absent means the child is attached without
   * comparing definitions.
   */
  pins?: string;
  /**
   * Finding ids from the description scan. Read when the policy's
   * `toolDescriptionFindings` is `refuse`: a finding whose id is not listed
   * stops the attach.
   */
  ackFindings?: string[];
  /**
   * Child tool name to labels. A key that is present is a label, including
   * an empty list (neither). A missing key is unlabelled.
   */
  labels?: Readonly<Record<string, readonly ("reads-untrusted" | "egress")[]>>;
};

export type DownstreamTool = {
  name: string;
  /** The child's own description, as `tools/list` gave it. */
  description?: string;
  /** The child's input schema, object keys in canonical order. */
  inputSchema?: unknown;
  fn: DownstreamToolFn;
};

export type DownstreamSession = {
  prefix: string;
  tools: readonly DownstreamTool[];
  close(): Promise<void>;
};

const PREFIX_RE = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/;
/** `sha256:` plus 64 lowercase hex digits. The capture is the file name. */
const PINS_RE = /^sha256:([0-9a-f]{64})$/;
export const CHILD_TOOL_RE = /^[A-Za-z][A-Za-z0-9._-]{0,63}$/;
/** Prefixed name a caller may put on extraTools: `prefix.childName`. */
const EXTRA_NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{0,31}\.[A-Za-z][A-Za-z0-9._-]{0,63}$/;
// Sanity bound, not a capacity claim. A child that lists more than this is
// hostile or broken; the body is not a registry for thousands of names.
const MAX_CHILD_TOOLS = 256;
const MAX_TOOL_BYTES = 64 * 1024;
/**
 * One message from a child: a line on stdio, an HTTP response body, or one
 * SSE event. A whole `tools/list` answer is one message, so this also caps
 * the list the per-tool bounds are then applied to.
 */
const MAX_CHILD_MESSAGE_BYTES = 10 * 1024 * 1024;
/** The names at the top of one message, or of all the messages of a list. MCP has six for a message. */
const MAX_TOP_NAMES = 1_000;
const MESSAGE_TOO_LARGE = "downstream-message-too-large";
/** What a timer holds. Node fires a longer one at once, so no child could attach under it. */
const MAX_TIMEOUT_MS = 2_147_483_647;

/** Set when a child sent a message over the bound. The child is then detached. */
type Overflow = { hit: boolean; detach: () => void };

/** A request to a child, for as long as its answer is not read to its end. */
type Connection = { close: () => void };

/**
 * One tool call to a child, or the request for its tool list. An attempt to take its broken event
 * stream up again runs in the call's context, so it is known without asking the child, which
 * chooses its event ids.
 */
type ChildCall = { over: boolean; resumed: number; open: Set<Connection> };
const childCall = new AsyncLocalStorage<ChildCall>();

/** Whether what is being sent is a message nothing waits for: a cancellation, or the answer to what the child asks. */
const sentAside = new AsyncLocalStorage<boolean>();

/**
 * How many connections to one child may stay open whose call is over. A child may still use one, for
 * instance to answer another call on it, so none is closed for its age. But a child that never
 * finishes would gather them, one for every call, so past this many the oldest is closed.
 */
const MAX_LEFT_OPEN = 64;
/** How often the stream of a call that is over is taken up again. A child can break it at once, every time. */
const MAX_LATE_RESUMES = 16;
/**
 * How many messages nothing waits for may wait for one child to take them. Past this many no more
 * are sent. Closing the oldest for the newest would not do here: a child asks as fast as it likes,
 * and every message is a new connection.
 */
const MAX_UNTAKEN = 64;

function leaveOpen(left: Set<Connection>, connection: Connection): void {
  left.add(connection);
  if (left.size <= MAX_LEFT_OPEN) return;
  const [oldest] = left;
  oldest!.close();
}

async function asChildCall<T>(left: Set<Connection>, send: () => Promise<T>): Promise<T> {
  const call: ChildCall = { over: false, resumed: 0, open: new Set() };
  try {
    return await childCall.run(call, send);
  } finally {
    call.over = true;
    for (const connection of call.open) leaveOpen(left, connection);
  }
}

let turn: Promise<void> = Promise.resolve();
/** The next turn of the event loop that no other piece of a child's answer has. */
function nextTurn(): Promise<void> {
  turn = turn.then(() => new Promise((done) => void setImmediate(done)));
  return turn;
}

function tripOverflow(overflow: Overflow): void {
  if (overflow.hit) return;
  overflow.hit = true;
  overflow.detach();
}

function assertEffectKey(pem: unknown): asserts pem is string {
  try {
    if (typeof pem !== "string" || !pem.trim().startsWith("-----BEGIN PUBLIC KEY-----") ||
        createPublicKey(pem).asymmetricKeyType !== "ed25519") throw new Error();
  } catch { throw new Error("downstream-effect-key-invalid"); }
}

export class DownstreamCallError extends Error {
  readonly prefix: string;
  readonly tool: string;
  constructor(prefix: string, tool: string, cause?: unknown) {
    const detail = cause instanceof Error ? cause.message : "call-failed";
    super(`downstream-call-failed:${prefix}.${tool}:${detail}`);
    this.name = "DownstreamCallError";
    this.prefix = prefix;
    this.tool = tool;
    if (cause !== undefined) this.cause = cause;
  }
}

export function prefixedName(prefix: string, childName: string): string {
  return `${prefix}.${childName}`;
}

export function extraToolNameOk(name: string): boolean {
  return EXTRA_NAME_RE.test(name);
}

/**
 * The operator wrote `"trust": "same-user"` on a stdio child. Missing ack
 * refuses start. One rule, two call sites — do not duplicate the predicate.
 */
function parseDownstreamLabels(
  raw: unknown,
  tools: readonly string[] | undefined,
): Readonly<Record<string, readonly ("reads-untrusted" | "egress")[]>> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("downstream-labels-invalid");
  }
  const out: Record<string, ("reads-untrusted" | "egress")[]> = {};
  for (const [name, value] of Object.entries(raw as Record<string, unknown>)) {
    if (!CHILD_TOOL_RE.test(name)) throw new Error("downstream-labels-invalid");
    if (tools !== undefined && !tools.includes(name)) throw new Error(`downstream-labels-unknown:${name}`);
    if (!Array.isArray(value)) throw new Error("downstream-labels-invalid");
    const labels: ("reads-untrusted" | "egress")[] = [];
    for (const item of value) {
      if (item !== "reads-untrusted" && item !== "egress") throw new Error("downstream-labels-invalid");
      if (!labels.includes(item)) labels.push(item);
    }
    out[name] = labels;
  }
  return out;
}

function assertStdioTrusted(spec: DownstreamSpec): void {
  if (spec.command !== undefined && spec.trust !== "same-user") {
    // The prefix is the operator's own name for the child and names WHICH entry
    // to fix in a document with several. Nothing else about the child goes in:
    // not the command, the arguments or the environment.
    throw new Error(`downstream-stdio-trust-required:${spec.prefix}`);
  }
}

export function parseDownstreamJson(raw: string, bodyPublicKeyPems: readonly string[] = []): DownstreamSpec {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("downstream-json-invalid");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("downstream-json-not-object");
  }
  const rec = parsed as Record<string, unknown>;
  if (typeof rec.prefix !== "string" || !PREFIX_RE.test(rec.prefix)) {
    throw new Error("downstream-prefix-invalid");
  }
  const cmdVar = rec.command !== undefined;
  const urlVar = rec.url !== undefined;
  if (cmdVar && urlVar) throw new Error("downstream-transport-ambiguous");
  if (!cmdVar && !urlVar) throw new Error("downstream-transport-missing");
  const spec: DownstreamSpec = { prefix: rec.prefix };
  if (rec.effectKeyPem !== undefined) {
    assertEffectKey(rec.effectKeyPem);
    if (bodyPublicKeyPems.some(key => samePublicKey(key, rec.effectKeyPem as string))) {
      throw new Error(`downstream-effect-key-not-independent:${spec.prefix}`);
    }
    spec.effectKeyPem = rec.effectKeyPem;
  }
  if (cmdVar) {
    if (typeof rec.command !== "string" || rec.command.trim() === "") {
      throw new Error("downstream-command-invalid");
    }
    spec.command = rec.command;
  } else {
    if (typeof rec.url !== "string" || rec.url.trim() === "") {
      throw new Error("downstream-url-invalid");
    }
    let parsed: URL;
    try {
      parsed = new URL(rec.url);
    } catch {
      throw new Error("downstream-url-invalid");
    }
    // Only the two schemes the SDK transport speaks. A `file:` or `ftp:` URL
    // would be read as a fetch target by something later, so it is refused here.
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("downstream-url-invalid");
    }
    spec.url = rec.url;
    if (rec.headers !== undefined) {
      if (rec.headers === null || typeof rec.headers !== "object" || Array.isArray(rec.headers)) {
        throw new Error("downstream-headers-invalid");
      }
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(rec.headers as Record<string, unknown>)) {
        if (typeof v !== "string") throw new Error("downstream-headers-invalid");
        headers[k] = v;
      }
      spec.headers = headers;
    }
  }
  if (rec.args !== undefined) {
    if (!Array.isArray(rec.args) || rec.args.some((a) => typeof a !== "string")) {
      throw new Error("downstream-args-invalid");
    }
    spec.args = rec.args as string[];
  }
  if (rec.cwd !== undefined) {
    if (typeof rec.cwd !== "string" || rec.cwd === "") {
      throw new Error("downstream-cwd-invalid");
    }
    spec.cwd = rec.cwd;
  }
  if (rec.env !== undefined) {
    if (rec.env === null || typeof rec.env !== "object" || Array.isArray(rec.env)) {
      throw new Error("downstream-env-invalid");
    }
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(rec.env as Record<string, unknown>)) {
      if (typeof v !== "string") throw new Error("downstream-env-invalid");
      env[k] = v;
    }
    spec.env = env;
  }
  if (rec.timeoutMs !== undefined) {
    if (typeof rec.timeoutMs !== "number" || !Number.isInteger(rec.timeoutMs) || rec.timeoutMs <= 0 || rec.timeoutMs > MAX_TIMEOUT_MS) {
      throw new Error("downstream-timeout-invalid");
    }
    spec.timeoutMs = rec.timeoutMs;
  }
  if (rec.trust !== undefined) {
    // HTTP + any trust, or a value other than "same-user", is the same
    // refusal: the field is not a claim about a remote host, and it is
    // not a free-form string.
    if (spec.url !== undefined || rec.trust !== "same-user") {
      throw new Error("downstream-trust-invalid");
    }
    spec.trust = "same-user";
  }
  if (rec.tools !== undefined) {
    const names = rec.tools;
    if (
      !Array.isArray(names) ||
      names.length === 0 ||
      names.length > MAX_CHILD_TOOLS ||
      !names.every((n) => typeof n === "string" && CHILD_TOOL_RE.test(n)) ||
      new Set(names).size !== names.length
    ) {
      throw new Error("downstream-tools-invalid");
    }
    spec.tools = [...(names as string[])];
  }
  if (rec.pins !== undefined) {
    if (typeof rec.pins !== "string" || !PINS_RE.test(rec.pins)) {
      throw new Error(`downstream-pins-invalid:${spec.prefix}`);
    }
    spec.pins = rec.pins;
  }
  if (rec.ackFindings !== undefined) {
    const ids = rec.ackFindings;
    if (
      !Array.isArray(ids) ||
      ids.some((id) => typeof id !== "string" || id === "") ||
      new Set(ids).size !== ids.length
    ) {
      throw new Error(`downstream-ack-findings-invalid:${spec.prefix}`);
    }
    spec.ackFindings = [...(ids as string[])];
  }
  if (rec.labels !== undefined) {
    spec.labels = parseDownstreamLabels(rec.labels, spec.tools);
  }
  if (rec.unauthenticated !== undefined) {
    // The value is not echoed: a document can put anything in this field.
    if (spec.url === undefined || rec.unauthenticated !== "acknowledged") {
      throw new Error(`downstream-unauthenticated-invalid:${spec.prefix}`);
    }
    spec.unauthenticated = "acknowledged";
  }
  assertStdioTrusted(spec);
  return spec;
}

/**
 * The `VERAX_DOWNSTREAM` document: one child, or an array of them. An empty
 * array is a document that attaches nothing, which is not the same as no
 * document at all — the operator wrote it, so it is honoured.
 */
export function parseDownstreamDocument(raw: string, bodyPublicKeyPems: readonly string[] = []): DownstreamSpec[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("downstream-json-invalid");
  }
  const items = Array.isArray(parsed) ? parsed : [parsed];
  const specs: DownstreamSpec[] = [];
  const prefixes = new Set<string>();
  for (const item of items) {
    const spec = parseDownstreamJson(JSON.stringify(item), bodyPublicKeyPems);
    if (prefixes.has(spec.prefix)) {
      throw new Error(`downstream-prefix-duplicate:${spec.prefix}`);
    }
    prefixes.add(spec.prefix);
    specs.push(spec);
  }
  return specs;
}

// The SDK result is a union (current shape with an index signature, or the
// legacy { toolResult } shape), so it is narrowed here rather than trusted.
function asTextResult(raw: unknown): ToolResult {
  const rec: Record<string, unknown> =
    raw !== null && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  const content: ToolResult["content"] = [];
  const items: unknown[] = Array.isArray(rec.content) ? rec.content : [];
  for (const item of items) {
    if (item !== null && typeof item === "object") {
      const block = item as Record<string, unknown>;
      if (block.type === "text" && typeof block.text === "string") {
        content.push({ type: "text", text: block.text });
        continue;
      }
      if (
        (block.type === "image" || block.type === "audio") &&
        typeof block.data === "string" &&
        typeof block.mimeType === "string"
      ) {
        content.push({ type: block.type, data: block.data, mimeType: block.mimeType });
        continue;
      }
    }
    content.push({ type: "text", text: JSON.stringify(item) });
  }
  return {
    content: content.length > 0 ? content : [{ type: "text", text: "" }],
    isError: rec.isError === true,
  };
}

type ChildTransport = StdioClientTransport | StreamableHTTPClientTransport;

async function shut(client: Client, transport: ChildTransport): Promise<void> {
  await client.close().catch(() => undefined);
  await transport.close().catch(() => undefined);
}

/**
 * Spawns the child. Stderr is drained so a chatty child cannot block it.
 * Pass `stderrChunks` to keep the bytes instead (the pin command shows them);
 * the same cap, and collection stops at the cap instead of growing without bound.
 */
function stdioTransport(spec: DownstreamSpec, stderrChunks?: Buffer[]): StdioClientTransport {
  if (spec.command === undefined || spec.command.trim() === "") {
    throw new Error("downstream-command-invalid");
  }
  // Last check before the spawn: openDownstream can be called without parse.
  assertStdioTrusted(spec);
  // Safe inherit + operator overlay. Not process.env: that would copy
  // VERAX_* tokens the body already holds.
  const env = { ...getDefaultEnvironment(), ...(spec.env ?? {}) };
  const transport = new StdioClientTransport({
    command: spec.command,
    args: spec.args,
    cwd: spec.cwd,
    env,
    stderr: "pipe",
    // The client's own default is the same number; it is stated here so the
    // bound is this file's and not a dependency's.
    maxBufferSize: MAX_CHILD_MESSAGE_BYTES,
  });
  // The SDK types the pipe as Stream; only a Readable can be drained.
  const stderr = transport.stderr;
  if (stderr instanceof Readable) {
    if (stderrChunks === undefined) stderr.resume();
    else collectStderr(stderr, stderrChunks);
  }
  return transport;
}

function collectStderr(stderr: Readable, chunks: Buffer[]): void {
  stderr.on("data", (chunk: Buffer | string) => {
    if (chunks.reduce((n, c) => n + c.length, 0) >= MAX_CHILD_MESSAGE_BYTES) return;
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  });
}

/**
 * Talks to a server already running. The headers are the operator's, from the
 * document — the body's own bearer is never forwarded, for the same
 * confused-deputy reason the stdio child does not inherit `VERAX_*`.
 */
/** A non-empty header value is the credential the probe must not send. */
export function downstreamHasCredential(spec: DownstreamSpec): boolean {
  if (spec.headers === undefined) return false;
  return Object.values(spec.headers).some((value) => value.trim() !== "");
}

/** What the headerless requests came back as. `refused` is a 401 or a 403 to every one of them. */
export type HttpProbeOutcome = "answered" | "refused" | "undecided";

/**
 * Installed attach refuses this HTTP child. An acknowledgement is the only
 * way past it. No header, or a JSON-RPC result (a 2xx the probe could not
 * read counts the same way), is `downstream-http-credential-required`. Any
 * other outcome is `downstream-http-credential-undecided`. A 401 or 403 with
 * a header is not a finding.
 */
export function httpCredentialFinding(
  spec: DownstreamSpec,
  outcome: HttpProbeOutcome,
): { id: string; detail: string } | null {
  if (spec.url === undefined || spec.unauthenticated === "acknowledged") return null;
  const prefix = spec.prefix;
  const required = `downstream-http-credential-required:${prefix}`;
  const notSeen =
    `child ${prefix} was not seen to refuse ${PROBE_REQUESTS} sent with no credential. ` +
    "An agent that can reach it can call it with no decision record.";
  if (!downstreamHasCredential(spec)) {
    return {
      id: required,
      detail: outcome === "answered" ? notSeen : `child ${prefix} has no credential in headers.`,
    };
  }
  if (outcome === "answered") return { id: required, detail: notSeen };
  if (outcome === "undecided") {
    return {
      id: `downstream-http-credential-undecided:${prefix}`,
      detail:
        `child ${prefix}: the probe could not decide whether ${PROBE_REQUESTS} sent with no credential were each refused. ` +
        "An agent that can reach it can call it with no decision record. " +
        "Let it, or the proxy before it, answer 401 or 403 to every request without the credential.",
    };
  }
  return null;
}

/**
 * Local mode only warns. `verax install` sets `installed` (`VERAX_INSTALLED=1`
 * in verax.env). A JWKS file without that flag is `verax init --local`, not an install.
 */
export function httpCredentialIsLocal(input: { jwksFile?: string | null; installed?: boolean }): boolean {
  const file = typeof input.jwksFile === "string" ? input.jwksFile.trim() !== "" : Boolean(input.jwksFile);
  return file && input.installed !== true;
}

const PROBE_BODY_CAP = 1024 * 1024;
/**
 * The first request id a new SDK client uses. `Protocol` starts at 0.
 * Only a message carrying this id is the probe's.
 */
const PROBE_ID = 0;
/**
 * The live HTTP connection (`openDownstream`). The probe's `initialize` is
 * built from this same client, so a child cannot answer one and refuse the
 * other. `StreamableHTTPClientTransport.send` sets the two header values.
 */
const HTTP_DOWNSTREAM_CLIENT_INFO = { name: "verax-downstream", version: "0.0.0" };
const HTTP_DOWNSTREAM_ACCEPT = "application/json, text/event-stream";
const HTTP_DOWNSTREAM_CONTENT_TYPE = "application/json";

function httpDownstreamClient(): Client {
  return new Client({ name: HTTP_DOWNSTREAM_CLIENT_INFO.name, version: HTTP_DOWNSTREAM_CLIENT_INFO.version });
}

/**
 * The object `Client.connect` hands to `Protocol.request` for that client.
 * Field order is the SDK's: the request fields, then `jsonrpc`, then `id`.
 */
function httpDownstreamInitializeMessage(): {
  method: "initialize";
  params: {
    protocolVersion: typeof LATEST_PROTOCOL_VERSION;
    capabilities: Record<string, never>;
    clientInfo: { name: string; version: string };
  };
  jsonrpc: "2.0";
  id: number;
} {
  return {
    method: "initialize",
    params: {
      protocolVersion: LATEST_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: HTTP_DOWNSTREAM_CLIENT_INFO.name, version: HTTP_DOWNSTREAM_CLIENT_INFO.version },
    },
    jsonrpc: "2.0",
    id: PROBE_ID,
  };
}

/** No server has this tool: the probe asks whether a call is let in, and must not run one. */
const PROBE_TOOL = "verax-credential-probe-no-such-tool";
const PROBE_REQUESTS = "an initialize, a tools/list and a tools/call for a tool that does not exist";

type ProbeBodyCall = "answered" | "rpc-error" | "no-decision";
type ProbeClass = "answered" | "rpc-error" | "ignore";

/**
 * A JSON-RPC result for the probe's id, including `"error": null`. An error
 * on that id is not a refusal. Any other id, or a value that is not an
 * object, is ignored so the decision does not depend on neighbouring messages.
 */
function classifyProbeValue(value: unknown): ProbeClass {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return "ignore";
  const msg = value as { id?: unknown; error?: unknown };
  if (msg.id !== PROBE_ID) return "ignore";
  if ("result" in msg && msg.error == null) return "answered";
  if ("error" in msg && msg.error != null) return "rpc-error";
  return "ignore";
}

/** Index of the next LF or bare CR. A CRLF is one break. */
function lineBreak(text: string): { at: number; next: number } | null {
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    if (c === 0x0a) return { at: i, next: i + 1 };
    if (c === 0x0d) return { at: i, next: text.charCodeAt(i + 1) === 0x0a ? i + 2 : i + 1 };
  }
  return null;
}

/**
 * Reads a 2xx until the message whose id is the probe's request. A result
 * returns immediately, including one whose stream stays open. An error on
 * that id is not a refusal. A message for another id is skipped, including
 * when the next chunk has not arrived yet. Past the cap, on a timeout, or
 * when that message never arrives, a 2xx counts as answered: the child was
 * not seen to refuse.
 */
class ProbeBody {
  private buf = "";
  private total = 0;
  private readonly decoder = new TextDecoder();
  private readonly sse: boolean;
  private readonly max: number;
  constructor(sse: boolean, max: number) {
    this.sse = sse;
    this.max = max;
  }

  push(chunk: Uint8Array, eof: boolean): ProbeBodyCall | "pending" {
    const room = this.max - this.total;
    if (room > 0 && chunk.byteLength > 0) {
      const slice = chunk.byteLength > room ? chunk.subarray(0, room) : chunk;
      this.total += slice.byteLength;
      this.buf += this.decoder.decode(slice, { stream: true });
    }
    const end = eof || this.total >= this.max;
    if (end) this.buf += this.decoder.decode();
    return this.sse ? this.scanSse(end) : this.scanJson(end);
  }

  private scanJson(end: boolean): ProbeBodyCall | "pending" {
    const trimmed = this.buf.trim();
    if (trimmed === "") return end ? "no-decision" : "pending";
    try {
      const call = classifyProbeValue(JSON.parse(trimmed));
      if (call === "answered" || call === "rpc-error") return call;
      return "no-decision";
    } catch {
      return end ? "no-decision" : "pending";
    }
  }

  private scanSse(end: boolean): ProbeBodyCall | "pending" {
    const lines: string[] = [];
    let rest = this.buf;
    while (rest.length > 0) {
      const br = lineBreak(rest);
      if (br === null) break;
      lines.push(rest.slice(0, br.at));
      rest = rest.slice(br.next);
    }
    if (end && rest.length > 0) {
      lines.push(rest);
      rest = "";
    }
    this.buf = rest;
    for (const line of lines) {
      if (!line.startsWith("data:")) continue;
      const payload = line.slice(5).trim();
      if (payload === "" || payload === "[DONE]") continue;
      let call: ProbeClass;
      try {
        call = classifyProbeValue(JSON.parse(payload));
      } catch {
        continue;
      }
      if (call === "answered" || call === "rpc-error") return call;
    }
    return end ? "no-decision" : "pending";
  }
}

async function readProbe(res: Response, max: number): Promise<ProbeBodyCall> {
  if (res.body === null) return "no-decision";
  const sse = ((res.headers.get("content-type") ?? "").split(";")[0] ?? "").trim().toLowerCase() === "text/event-stream";
  const reader = res.body.getReader();
  const probe = new ProbeBody(sse, max);
  try {
    while (true) {
      const { done, value } = await reader.read();
      const call = probe.push(value ?? new Uint8Array(), done);
      if (call !== "pending") return call;
      if (done) return "no-decision";
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

/**
 * One `initialize`, the same one `httpDownstreamClient` sends, and none of
 * the operator's headers. A child may guard that one method and no other, so
 * after a refusal a `tools/list` and a `tools/call` go out the same way, and
 * each has to be refused too. When an answer carries `Mcp-Session-Id`, one
 * `DELETE` for that session, again with none of those headers. A JSON-RPC
 * result means the child is reachable with no credential. A 2xx the probe
 * cannot read counts the same way. Only 401 and 403 are a refusal. Every
 * other outcome (another status, a JSON-RPC error, a connection error, a
 * timeout before the headers) is undecided. Header values are not sent and
 * are not written into an error.
 */
export async function probeHttpDownstream(spec: DownstreamSpec): Promise<HttpProbeOutcome> {
  if (spec.url === undefined) return "refused";
  const { url, timeoutMs = 10_000 } = spec;
  const first = await probeRequest(url, timeoutMs, httpDownstreamInitializeMessage());
  if (first !== "refused") return first;
  const later = await Promise.all(
    [
      { method: "tools/list", params: {}, jsonrpc: "2.0", id: PROBE_ID },
      { method: "tools/call", params: { name: PROBE_TOOL, arguments: {} }, jsonrpc: "2.0", id: PROBE_ID },
    ].map((message) => probeRequest(url, timeoutMs, message, { "mcp-protocol-version": LATEST_PROTOCOL_VERSION })),
  );
  return later.find((outcome) => outcome === "answered") ?? later.find((outcome) => outcome === "undecided") ?? "refused";
}

async function probeRequest(
  url: string,
  timeoutMs: number,
  message: object,
  headers: Record<string, string> = {},
): Promise<HttpProbeOutcome> {
  let res: Response;
  try {
    res = await fetch(url, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        accept: HTTP_DOWNSTREAM_ACCEPT,
        "content-type": HTTP_DOWNSTREAM_CONTENT_TYPE,
        ...headers,
      },
      body: JSON.stringify(message),
    });
  } catch {
    return "undecided";
  }
  const sessionId = res.headers.get("mcp-session-id");
  let outcome: HttpProbeOutcome;
  try {
    outcome = await probeCall(res);
  } finally {
    if (sessionId) await deleteProbeSession(url, sessionId, timeoutMs);
  }
  return outcome;
}

/** The credential decision. The session, if the server opened one, is closed by the caller. */
async function probeCall(res: Response): Promise<HttpProbeOutcome> {
  if (res.status === 401 || res.status === 403) {
    await res.body?.cancel().catch(() => undefined);
    return "refused";
  }
  if (res.status < 200 || res.status >= 300) {
    await res.body?.cancel().catch(() => undefined);
    return "undecided";
  }
  try {
    const body = await readProbe(res, PROBE_BODY_CAP);
    return body === "rpc-error" ? "undecided" : "answered";
  } catch {
    // A 2xx that timed out or broke after the headers was not seen to refuse.
    return "answered";
  }
}

/**
 * Streamable HTTP ends a session with `DELETE` and `Mcp-Session-Id`.
 * The configured headers stay off this request. A failure here does not
 * change the credential decision: the initialize was already classified.
 */
async function deleteProbeSession(url: string, sessionId: string, timeoutMs: number): Promise<void> {
  try {
    const res = await fetch(url, {
      method: "DELETE",
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
      headers: { "mcp-session-id": sessionId },
    });
    await res.body?.cancel().catch(() => undefined);
  } catch {
    /* the initialize outcome stands */
  }
}

/** Requests are waited for, and so is the `initialized` that attaches the child. */
class ChildHttpTransport extends StreamableHTTPClientTransport {
  override send(...given: Parameters<StreamableHTTPClientTransport["send"]>): Promise<void> {
    const aside = [given[0]].flat().every((message) => !("method" in message) || message.method === "notifications/cancelled");
    return sentAside.run(aside, () => super.send(...given));
  }
}

function httpTransport(spec: DownstreamSpec, overflow: Overflow, left: Set<Connection>): StreamableHTTPClientTransport {
  if (spec.url === undefined) throw new Error("downstream-url-invalid");
  return new ChildHttpTransport(new URL(spec.url), {
    fetch: boundedFetch(overflow, left),
    requestInit: {
      // The child's address is the operator's document, not a place the
      // child may name. Following a redirect would rewrite that document
      // at run time. The egress list does not see it: egress is for hosts
      // the brain picks.
      redirect: "error",
      ...(spec.headers ? { headers: spec.headers } : {}),
    },
  });
}

/**
 * Counts what a child's response carries as it is read, so an answer over the
 * bound is refused at the bound instead of after it has been held and parsed.
 * A JSON answer is one message. On an event stream each event is one, and an
 * empty line ends it; a stream that ends its lines with a bare CR is counted
 * as a single message.
 *
 * It also bounds the connections no call waits for. A call that ran out of time is answered by the
 * client, which leaves its request open and takes a broken event stream up again.
 */
function boundedFetch(overflow: Overflow, left: Set<Connection>): (url: string | URL, init?: RequestInit) => Promise<Response> {
  const untaken = new Set<Connection>();
  return async (url, init) => {
    const call = childCall.getStore();
    const aside = init?.method === "POST" && sentAside.getStore() === true;
    // 202 is how a server takes a message.
    if (aside && untaken.size >= MAX_UNTAKEN) return new Response(null, { status: 202 });
    // 405 is how a server without such a stream answers, and the client then leaves it.
    if (call?.over && init?.method === "GET" && (call.resumed += 1) > MAX_LATE_RESUMES) return new Response(null, { status: 405 });
    const ending = new AbortController();
    const transport = init?.signal;
    const done = (): void => {
      transport?.removeEventListener("abort", close);
      untaken.delete(connection);
      call?.open.delete(connection);
      left.delete(connection);
    };
    const close = (): void => {
      done();
      ending.abort();
    };
    const connection: Connection = { close };
    transport?.addEventListener("abort", close);
    if (aside) untaken.add(connection);
    else if (call?.over) leaveOpen(left, connection);
    // Outside a call this is what attaches the child, or the stream the body listens on. That one stays as long as the child is attached.
    else call?.open.add(connection);
    if (transport?.aborted) close();
    let res: Response;
    try {
      res = await fetch(url, { ...init, signal: ending.signal });
    } catch (err) {
      done();
      throw err;
    }
    if (res.body === null) {
      done();
      return res;
    }
    // Events only where every version of the client reads events: a success
    // whose media type is exactly this. An error answer is read whole as text,
    // and so is a JSON answer whose parameters merely mention the name; an
    // empty line inside either must not restart the count.
    const mediaType = (res.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
    const events = res.ok && mediaType === "text/event-stream";
    // The client reads what it is given for a GET as events, whatever its media type is.
    const read = events || init?.method === "GET";
    const wideTop = res.ok ? topCounter(MAX_TOP_NAMES, read) : () => false;
    let count = 0;
    let lineEmpty = true;
    let first = true;
    const counted = new TransformStream<Uint8Array, Uint8Array>({
      async transform(chunk, controller) {
        // The client goes through all that a piece holds in one go.
        if (!first) await nextTurn();
        first = false;
        if (!events) {
          count += chunk.byteLength;
        } else {
          let at = 0;
          while (at < chunk.byteLength && count <= MAX_CHILD_MESSAGE_BYTES) {
            const newline = chunk.indexOf(0x0a, at);
            const end = newline === -1 ? chunk.byteLength : newline;
            const length = end - at;
            if (length > 1 || (length === 1 && chunk[at] !== 0x0d)) lineEmpty = false;
            count += length;
            if (newline === -1) break;
            count += 1;
            if (lineEmpty) count = 0;
            lineEmpty = true;
            at = newline + 1;
          }
        }
        if (count > MAX_CHILD_MESSAGE_BYTES || wideTop(chunk)) {
          tripOverflow(overflow);
          controller.error(new Error(MESSAGE_TOO_LARGE));
          return;
        }
        controller.enqueue(chunk);
      },
    });
    // Settles when the answer was read to its end, broke, or is not read any further. It hears the signal itself: in
    // Node 22 a request may no longer hear its own once the headers are there (undici issue 4627).
    void res.body.pipeTo(counted.writable, { signal: ending.signal }).then(done, done);
    return new Response(counted.readable, { status: res.status, statusText: res.statusText, headers: res.headers });
  };
}

/**
 * `connect` does not take a timeout option. Race it, close the transport
 * when the clock wins, and drop the timer so a settled attach cannot keep
 * the process alive.
 */
async function connectWithDeadline(
  client: Client,
  transport: ChildTransport,
  timeoutMs: number,
  prefix: string,
): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await new Promise<void>((resolve, reject) => {
      timer = setTimeout(() => {
        void shut(client, transport);
        reject(new Error(`downstream-attach-timeout:${prefix}`));
      }, timeoutMs);
      client.connect(transport).then(resolve, reject);
    });
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Object keys in the order `canonical` uses. Array order stays: it can carry
 * meaning. Two schemas that differ only by key order are then published the same.
 */
function sortedObject(value: unknown): unknown {
  return JSON.parse(canonical(value)) as unknown;
}

type PinnedManifest = {
  prefix: unknown;
  selected: unknown;
  tools: Record<string, unknown>;
  unauthenticated: "acknowledged" | null;
};

function manifestInvalid(prefix: string): never {
  throw new Error(`downstream-manifest-invalid:${prefix}`);
}

/** One read. The digest is of those bytes, not of a re-encoded document. */
function readPinnedManifest(prefix: string, pins: string, definitionsDir: string | undefined): PinnedManifest {
  const digest = PINS_RE.exec(pins)?.[1];
  if (digest === undefined) throw new Error(`downstream-pins-invalid:${prefix}`);
  if (definitionsDir === undefined || definitionsDir === "") manifestInvalid(prefix);
  let bytes: Buffer;
  try {
    bytes = readFileSync(join(definitionsDir, "definitions", `${digest}.json`));
  } catch (err) {
    // A missing or corrupt file is not the same fact as a file this account
    // is not allowed to read.
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EACCES" || code === "EPERM") throw new Error(`downstream-manifest-unreadable:${prefix}`);
    manifestInvalid(prefix);
  }
  if (createHash("sha256").update(bytes).digest("hex") !== digest) manifestInvalid(prefix);
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString("utf8"));
  } catch {
    manifestInvalid(prefix);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) manifestInvalid(prefix);
  const rec = parsed as Record<string, unknown>;
  if (rec.v !== 1) manifestInvalid(prefix);
  if (rec.tools === null || typeof rec.tools !== "object" || Array.isArray(rec.tools)) manifestInvalid(prefix);
  let unauthenticated: "acknowledged" | null = null;
  if (rec.unauthenticated !== undefined && rec.unauthenticated !== null) {
    if (rec.unauthenticated !== "acknowledged") manifestInvalid(prefix);
    unauthenticated = "acknowledged";
  }
  return { prefix: rec.prefix, selected: rec.selected, tools: rec.tools as Record<string, unknown>, unauthenticated };
}

/** Both absent (no `tools`, and `selected` null or missing) is the same selection. */
function sameSelection(specTools: string[] | undefined, selected: unknown): boolean {
  const left = specTools === undefined ? null : specTools;
  const right = selected === undefined || selected === null ? null : selected;
  if (left === null || right === null) return left === null && right === null;
  if (!Array.isArray(right) || right.some((name) => typeof name !== "string")) return false;
  const wanted = new Set(left);
  const pinned = new Set(right);
  if (wanted.size !== pinned.size) return false;
  for (const name of wanted) if (!pinned.has(name)) return false;
  return true;
}

/**
 * With no selection the listed names and the pinned names are one set.
 * With a selection only those names are compared; a selected name with no
 * pin is unpinned. The digest is the whole parsed entry, not a list of fields.
 */
function assertPinnedDefinitions(
  spec: DownstreamSpec,
  offered: readonly { name: string }[],
  manifestTools: Record<string, unknown>,
): void {
  const listedNames = offered.map((tool) => tool.name);
  if (spec.tools === undefined) {
    for (const name of listedNames) {
      if (!Object.hasOwn(manifestTools, name)) {
        throw new Error(`downstream-tool-unpinned:${spec.prefix}.${name}`);
      }
    }
    const listed = new Set(listedNames);
    for (const name of Object.keys(manifestTools)) {
      if (!listed.has(name)) throw new Error(`downstream-tool-unlisted:${spec.prefix}.${name}`);
    }
  } else {
    for (const name of spec.tools) {
      if (!Object.hasOwn(manifestTools, name)) {
        throw new Error(`downstream-tool-unpinned:${spec.prefix}.${name}`);
      }
    }
  }
  const byName = new Map(offered.map((tool) => [tool.name, tool]));
  for (const name of spec.tools ?? listedNames) {
    const listed = byName.get(name);
    if (listed === undefined || !Object.hasOwn(manifestTools, name)) continue;
    let listedDigest: string;
    let pinnedDigest: string;
    try {
      listedDigest = sha256Canonical(listed);
      pinnedDigest = sha256Canonical(manifestTools[name]);
    } catch {
      throw new Error(`downstream-definition-unencodable:${spec.prefix}.${name}`);
    }
    if (listedDigest !== pinnedDigest) {
      throw new Error(`downstream-definition-changed:${spec.prefix}.${name}`);
    }
  }
}

function attachTimeoutError(err: unknown, prefix: string): Error {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.startsWith("downstream-attach-timeout:")) {
    return err instanceof Error ? err : new Error(`downstream-attach-timeout:${prefix}`);
  }
  if (/timed?\s*out|timeout/i.test(msg)) {
    return new Error(`downstream-attach-timeout:${prefix}`);
  }
  return err instanceof Error ? err : new Error(msg);
}

/**
 * A child string that has not passed the name pattern, as it may be printed.
 * JSON quotes it and writes controls, quotes and backslashes as escapes; the
 * display class then writes every remaining mark, unassigned, private-use or
 * surrogate code point as `\uXXXX`, one escape per UTF-16 unit, the same
 * shape the pin command uses. A name that already matched the pattern is not
 * passed through here.
 */
function shown(text: string): string {
  return JSON.stringify(text).replace(new RegExp(`[${DISPLAY_ESCAPE_CLASS}]`, "gu"), (ch) => {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp <= 0xffff) return `\\u${cp.toString(16).padStart(4, "0")}`;
    const rest = cp - 0x10000;
    const high = 0xd800 + (rest >> 10);
    const low = 0xdc00 + (rest & 0x3ff);
    return `\\u${high.toString(16).padStart(4, "0")}\\u${low.toString(16).padStart(4, "0")}`;
  });
}

/**
 * The child's `tools/list`, held to one set of bounds. A `tools` selection
 * is applied first: anything not selected is never read past its name (no
 * size check, no collision check). Both attach and the pin command use this,
 * so a name, a size, or a collision the body would refuse is refused here too.
 */
function acceptedTools<T extends { name: string }>(spec: DownstreamSpec, listed: readonly T[]): T[] {
  if (listed.length > MAX_CHILD_TOOLS) {
    throw new Error(`downstream-too-many-tools:${spec.prefix}:${listed.length}`);
  }
  const wanted = spec.tools === undefined ? null : new Set(spec.tools);
  const offered = wanted === null ? [...listed] : listed.filter((tool) => wanted.has(tool.name));
  if (wanted !== null) {
    for (const name of wanted) {
      if (!offered.some((tool) => tool.name === name)) {
        throw new Error(`downstream-tool-missing:${spec.prefix}.${name}`);
      }
    }
  }
  const seen = new Set<string>();
  for (const tool of offered) {
    if (!CHILD_TOOL_RE.test(tool.name)) {
      throw new Error(`downstream-child-name-invalid:${shown(tool.name)}`);
    }
    const toolBytes = Buffer.byteLength(JSON.stringify(tool), "utf8");
    if (toolBytes > MAX_TOOL_BYTES) {
      throw new Error(`downstream-tool-too-large:${spec.prefix}.${tool.name}:${toolBytes}`);
    }
    const published = prefixedName(spec.prefix, tool.name);
    if (seen.has(published)) {
      throw new Error(`downstream-name-collision:${published}`);
    }
    seen.add(published);
    // Canonical JSON refuses a non-finite number and a lone surrogate. That
    // entry cannot be pinned or republished.
    try {
      canonical(tool);
    } catch {
      throw new Error(`downstream-definition-unencodable:${spec.prefix}.${tool.name}`);
    }
  }
  return offered;
}

function plainTool(tool: unknown): Record<string, unknown> {
  const parsed = JSON.parse(canonical(tool)) as unknown;
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("downstream-child-name-invalid");
  }
  return parsed as Record<string, unknown>;
}

/** Entries keyed by the child's own name. A null prototype keeps `__proto__` and `constructor` ordinary. */
function snapshotRecord(offered: readonly { name: string }[]): Record<string, unknown> {
  const tools: Record<string, unknown> = Object.create(null);
  for (const tool of offered) tools[tool.name] = plainTool(tool);
  return tools;
}

// Asked as a plain request, not through client.listTools: that call compiles every
// outputSchema the child lists into a validator, and client.callTool then runs it
// on the child's own result inside this process. A child's schema is the child's
// input; a backtracking pattern in it held the body for seconds per call.
function requestToolList(client: Client, timeoutMs: number): ReturnType<Client["listTools"]> {
  return client.request({ method: "tools/list" }, ListToolsResultSchema, { timeout: timeoutMs });
}

/**
 * Connects the child once, takes `tools/list` under the same bounds as
 * `openDownstream`, collects stderr, and closes. The returned tools are the
 * snapshot that is shown and, after the operator types yes, written. Listing
 * again would let the child answer differently from the text that was read.
 * On failure the error carries `stderr` when the child wrote any.
 */
export async function listDownstreamOnce(
  spec: DownstreamSpec,
): Promise<{ tools: Record<string, unknown>; stderr: string }> {
  const timeoutMs = spec.timeoutMs ?? 10_000;
  const overflow: Overflow = { hit: false, detach: () => undefined };
  const stderrChunks: Buffer[] = [];
  const left = new Set<Connection>();
  const transport = spec.url !== undefined ? httpTransport(spec, overflow, left) : stdioTransport(spec, stderrChunks);
  const client = new Client({ name: "verax-downstream-pin", version: "0.0.0" });
  overflow.detach = () => void transport.close().catch(() => undefined);
  // On stdio the client's read buffer enforces the bound and closes the child.
  // This is where it says so; the text is the client's.
  client.onerror = (err) => {
    if (/ReadBuffer exceeded maximum size/.test(err.message)) overflow.hit = true;
  };
  const stderrNow = () => Buffer.concat(stderrChunks).toString("utf8");
  try {
    await connectWithDeadline(client, transport, timeoutMs, spec.prefix);
    const listed = await asChildCall(left, () => requestToolList(client, timeoutMs));
    return { tools: snapshotRecord(acceptedTools(spec, listed.tools)), stderr: stderrNow() };
  } catch (err) {
    const stderr = stderrNow();
    const message = err instanceof Error ? err.message : "";
    if (overflow.hit && !message.startsWith("downstream-")) {
      const tooLarge = new Error(`${MESSAGE_TOO_LARGE}:${spec.prefix}`) as Error & { stderr?: string };
      tooLarge.stderr = stderr;
      throw tooLarge;
    }
    if (err instanceof Error) {
      (err as Error & { stderr?: string }).stderr = stderr;
      throw err;
    }
    const wrapped = new Error("downstream-pin-failed") as Error & { stderr?: string };
    wrapped.stderr = stderr;
    throw wrapped;
  } finally {
    await shut(client, transport);
  }
}

export async function openDownstream(
  spec: DownstreamSpec,
  opts?: { definitionsDir?: string },
): Promise<DownstreamSession> {
  if (spec.effectKeyPem !== undefined) assertEffectKey(spec.effectKeyPem);
  if (!PREFIX_RE.test(spec.prefix)) {
    throw new Error("downstream-prefix-invalid");
  }
  if (spec.command !== undefined && spec.url !== undefined) {
    throw new Error("downstream-transport-ambiguous");
  }
  if (spec.command === undefined && spec.url === undefined) {
    throw new Error("downstream-transport-missing");
  }
  const timeoutMs = spec.timeoutMs ?? 10_000;
  const overflow: Overflow = { hit: false, detach: () => undefined };
  const left = new Set<Connection>();
  const transport = spec.url !== undefined ? httpTransport(spec, overflow, left) : stdioTransport(spec);
  const client = httpDownstreamClient();
  // Closing the transport ends every call still waiting on this child at once,
  // an event stream included, instead of at its timeout.
  overflow.detach = () => void transport.close().catch(() => undefined);
  // On stdio the client's read buffer enforces the bound and closes the child.
  // This is where it says so; the text is the client's, and the stdio cases
  // of `attack-r26-child-message-bound` fail if it changes.
  client.onerror = (err) => {
    if (/ReadBuffer exceeded maximum size/.test(err.message)) overflow.hit = true;
  };
  let listed: Awaited<ReturnType<Client["listTools"]>>;
  try {
    await connectWithDeadline(client, transport, timeoutMs, spec.prefix);
    listed = await asChildCall(left, () => requestToolList(client, timeoutMs));
  } catch (err) {
    await shut(client, transport);
    if (overflow.hit) throw new Error(`${MESSAGE_TOO_LARGE}:${spec.prefix}`);
    throw attachTimeoutError(err, spec.prefix);
  }
  // With a `tools` list the rest of the child's list is never read past its
  // name: no size check, no registry entry, nothing republished.
  let offered: Awaited<ReturnType<Client["listTools"]>>["tools"];
  try {
    offered = acceptedTools(spec, listed.tools);
  } catch (err) {
    await shut(client, transport);
    throw err;
  }
  const tools: DownstreamTool[] = [];
  for (const tool of offered) {
    const name = prefixedName(spec.prefix, tool.name);
    const childName = tool.name;
    // Key order is published sorted. The encodability of the whole entry was
    // already refused above; a schema that still cannot be written closes the child.
    let inputSchema: unknown;
    try {
      if (tool.inputSchema !== undefined) inputSchema = sortedObject(tool.inputSchema);
    } catch {
      await shut(client, transport);
      throw new Error(`downstream-definition-unencodable:${spec.prefix}.${childName}`);
    }
    tools.push({
      name,
      ...(typeof tool.description === "string" ? { description: tool.description } : {}),
      ...(inputSchema !== undefined ? { inputSchema } : {}),
      fn: async (call, _principal, ref) => {
        // A child that sent one message over the bound is not asked again.
        if (overflow.hit) throw new DownstreamCallError(spec.prefix, childName, new Error(MESSAGE_TOO_LARGE));
        let raw: Awaited<ReturnType<Client["callTool"]>>;
        try {
          // Mutation check: stub this call and the allow test expecting
          // "pong":true from the child goes red.
          raw = await asChildCall(left, () => client.request(
            { method: "tools/call",
              params: { name: childName, arguments: call.arguments,
                ...(spec.effectKeyPem ? { _meta: { "io.cedulon/decision": { ref, deciderId: "verax-proxy", prefix: spec.prefix } } } : {}),
              },
            },
            CallToolResultSchema,
            { timeout: timeoutMs },
          ));
        } catch (err) {
          throw new DownstreamCallError(spec.prefix, childName, overflow.hit ? new Error(MESSAGE_TOO_LARGE) : err);
        }
        const result = asTextResult(raw);
        if (result.isError) {
          throw new DownstreamCallError(spec.prefix, childName, textOf(result) || "isError");
        }
        if (spec.effectKeyPem) {
          const receipt = raw._meta?.["io.cedulon/effect-extract"];
          const reason = thirdPartyReceiptRejection(receipt, spec.effectKeyPem, ref, name,
            sha256Canonical(effectDescriptor(name, call.arguments)));
          if (reason) process.stderr.write(`verax-body: third-party receipt rejected: ${terminalText(reason)}\n`);
          else {
            // The rest of what came is nobody's signed word, and can be made so that no ledger can write the row.
            const { body, signature } = receipt as SignedEffectExtract;
            result.effectReceipt = { body, signature: Buffer.from(signature, "base64").toString("base64"), publicKeyPem: spec.effectKeyPem };
          }
        }
        return result;
      },
    });
  }
  // A child can keep a tool's name and change what that name means. The pin
  // names the manifest of the definitions the operator read; the bytes of
  // that file, its prefix and selection, and each listed entry are compared
  // with what this child just returned, so a changed definition cannot attach
  // under the same name.
  if (spec.pins !== undefined) {
    try {
      const manifest = readPinnedManifest(spec.prefix, spec.pins, opts?.definitionsDir);
      if (
        manifest.prefix !== spec.prefix ||
        !sameSelection(spec.tools, manifest.selected) ||
        manifest.unauthenticated !== (spec.unauthenticated ?? null)
      ) {
        throw new Error(`downstream-manifest-mismatch:${spec.prefix}`);
      }
      assertPinnedDefinitions(spec, offered, manifest.tools);
    } catch (err) {
      await shut(client, transport);
      throw err;
    }
  }
  tools.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  let closed = false;
  return {
    prefix: spec.prefix,
    tools,
    async close() {
      if (closed) return;
      closed = true;
      await shut(client, transport);
    },
  };
}

function textOf(result: ToolResult): string {
  return result.content.map((c) => (c.type === "text" ? c.text : "")).join("");
}
