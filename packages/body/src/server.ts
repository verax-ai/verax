import { AsyncLocalStorage } from "node:async_hooks";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { Server as McpServer } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { bodyVersion } from "./body-version.ts";
import { assertAlarmWebhookUrl } from "./alarm-webhook.ts";
import { isLoopbackHost, type BodyConfig } from "./config.ts";
import { stopBufferingBody } from "./refusal.ts";
import {
  contentLengthOverLimit,
  MAX_BODY_BYTES,
  operatorDoorHandlersSettled,
  readJsonBody,
  requestsSettled,
  send,
  trackRequest,
} from "./http-io.ts";
import { openOperatorDoor } from "./operator-door.ts";
import { handleApprove, handleApproveChallenge, handleControl, type OperatorRequest } from "./operator-handlers.ts";
import { boundOnDisk } from "./approval-bound.ts";
import {
  approvalDispatchArgs,
  explain,
  LedgerDenyUnrecorded,
  loadApprovalLinesFromDir,
  terminalText,
  type ApprovalRow,
  type LedgerCounts,
} from "@verax-ai/proxy";
import { createVerifier, readBearer, resourceMetadataUrl, wwwAuthenticate } from "./auth.ts";
import { bumpMetric, bumpUnauthenticated } from "./metrics.ts";
import { isRevokedJti, revocationRefusal } from "./revoke.ts";
import { canonicalizeDirPath, loadOrCreateSigners, resolveKeysDir } from "./keys.ts";
import { matchingInputs } from "./inputs-read.ts";
import { readPolicySnapshots } from "./policy-store.ts";
import { readHeartbeat, readInstallHealthNonce, readWitnessPulse } from "./health-extras.ts";
import { agentsWindow } from "./agents.ts";
import { copyDefinition } from "./definitions.ts";
import { recordBodyStart, startHeartbeat } from "./heartbeat.ts";
import { inventoryHealth, readInventoryFile } from "./inventory-file.ts";
import { createModelGate, type ModelGate } from "./model-pin.ts";
import { createBodyServices, loadBodyPolicy, TOOL_NAMES } from "./wiring.ts";
import {
  httpCredentialFinding,
  httpCredentialIsLocal,
  openDownstream,
  parseDownstreamDocument,
  probeHttpDownstream,
  type DownstreamSession,
  type DownstreamSpec,
  type DownstreamTool,
} from "./downstream.ts";
import { scanAttachedTools, unacknowledgedIds, type ToolDescriptionFinding } from "./tool-description-scan.ts";
import { createUpdateCheck, type UpdateCheck } from "./update-check.ts";

// What a brain reads before it calls. Each description says what the tool is
// for, what it does and does not do, what the gate may answer, and what comes
// back; each parameter says its format and its bounds. The answers named here
// are the proxy's: `denied:<reason>:<ref>`, `deferred:approval-required:<ref>`
// and `allowed:<ref>` (packages/proxy/src/proxy.ts).
const ID_FORMAT =
  "1 to 128 characters of letters, digits, '.', '_' or '-', starting with a letter or digit; case-sensitive.";
const REF_FORMAT = "1 to 64 characters of letters, digits, '.', '_' or '-', starting with a letter or digit.";
const REF_PARAM = {
  type: "string",
  description:
    "Optional reference you choose for this call, " +
    REF_FORMAT +
    " Resend the same call with the same _ref after an operator approved it to receive allowed:<ref>; " +
    "a _ref reused for a different call is refused with denied:ref-reuse.",
};

export const TOOL_META = [
  {
    name: "memory.get",
    description:
      "Reads one memory item this tenant stored earlier with memory.put, by its id. " +
      "Use it to recall a fact, a setting or a note before acting on it; nothing is written. " +
      "Like every call it passes the policy gate and leaves a signed decision record; an id that belongs to another tenant is answered with a signed deny. " +
      "Returns the stored item as JSON: {id, revision, body, source, validFromMs, validUntilMs, versionHash} when it matches the signed memory commit for this tenant. " +
      "Outside the validity window the body is withheld: {stale: true, id, validUntilMs} after it, {notYetValid: true, id, validFromMs} before it. " +
      'An unknown id answers {error: "not-found", id}. ' +
      'A changed, missing, or uncommitted item answers {error: "memory-integrity-mismatch"|"memory-integrity-missing"|"memory-integrity-unattested"|"memory-integrity-history-unavailable", id} and does not include body or source.',
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        id: { type: "string", description: "The id given to memory.put: " + ID_FORMAT },
      },
      required: ["id"],
    },
  },
  {
    name: "memory.put",
    description:
      "Writes one memory item for this tenant, or replaces the item with the same id, in the body's state directory on this machine. " +
      "Use it to keep a fact for a later memory.get together with where it came from and how long it holds, so a stale fact is not served later. " +
      "The call passes the policy gate and is recorded; the record carries the item's versionHash, a SHA-256 over a v2 envelope of tenant, id, revision, body, source and validity window. " +
      "Each write is a new revision file; the previous file is removed only after a signed commit line is appended. " +
      "Returns {ok: true, id, revision, versionHash}. " +
      'A missing source answers {error: "source-required"}, a missing validUntilMs {error: "validUntilMs-required"}, a malformed id {error: "id-invalid"}.',
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        id: {
          type: "string",
          description:
            "Identifier to store under and read back with memory.get: " +
            ID_FORMAT +
            " An existing item with this id is replaced.",
        },
        body: {
          description:
            "The value to keep, as any JSON: object, array, string, number or boolean. Stored as given and returned as given by memory.get.",
        },
        source: {
          type: "object",
          description:
            'Where the value came from, as a JSON object of your choosing, for example {"kind": "document", "ref": "invoice-2026-09.pdf"}. Required; stored with the item so a later reader can weigh it.',
        },
        validFromMs: {
          type: "number",
          description:
            "Optional. Unix time in milliseconds from which the item may be served; before it memory.get answers notYetValid. Omit to serve it at once.",
        },
        validUntilMs: {
          type: "number",
          description:
            "Required. Unix time in milliseconds after which memory.get answers stale and withholds the body. Pick the moment the fact should no longer be trusted.",
        },
      },
      required: ["id", "body", "source", "validUntilMs"],
    },
  },
  {
    name: "audit.explain",
    description:
      "Reads one decision back from the signed ledger by its ref and explains it. " +
      "Use it to check what the body decided about an earlier call and whether the recorded effect matched, before repeating a call or reporting on it; read-only, and the lookup itself is recorded too. " +
      "Returns JSON with record (the signed decision's claims: tool, verdict, policy hash, timestamps), effect (the reconciled effect row), finding (match, mismatch or missing), witnessClass, guarantee, warnings, trustRoot (which key verified the signatures), and for a held call pair with its defer and resolution records. " +
      "A ref that does not exist, or belongs to another tenant, is answered with the same signed deny, so neither case reveals the other.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        ref: {
          type: "string",
          description:
            "The decision reference: the ref returned by an earlier call, also the tail of a denied:… or deferred:… answer; " +
            REF_FORMAT,
        },
      },
      required: ["ref"],
    },
  },
  {
    name: "message.read",
    description:
      "Reads this tenant's inbox, the messages placed for it in the body's state directory on this machine, and returns them as a JSON array in arrival order, oldest first. " +
      "Use it to see what has arrived before deciding what to answer. " +
      "Takes no arguments; read-only; the call is recorded like every other. An empty or absent inbox answers []. " +
      "After this call returns, this token's session is tainted: a later message.send or spend is held for an operator until the operator clears the taint.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
  {
    name: "message.send",
    description:
      "Queues one message in this tenant's outbox on this machine for the delivery step the operator runs; this call opens no network connection and nothing leaves the body from it. " +
      "Use it to hand off a message, not to deliver one. " +
      "Like every call it passes the policy gate and leaves a signed decision record. " +
      "The gate reads the host after the last '@' in to and allows it only when it is on the policy's egress allow-list; otherwise the call is refused with denied:egress-blocked, or denied:egress-host-missing when no host can be read. " +
      "A policy rule in approve mode holds the call for an operator instead and answers deferred:approval-required:<ref>. " +
      "If this token's session is tainted, the call is held for an operator even when this rule would allow it. " +
      "Returns {queued: true, ref}, where ref is the decision reference for audit.explain.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        to: {
          type: "string",
          description:
            "Recipient address with a host after the last '@', for example ops@example.com. The host, lower-cased, is matched against the policy's egress list.",
        },
        text: { type: "string", description: "The message body as plain text. Stored as given in the outbox row." },
        _ref: REF_PARAM,
      },
      required: ["to", "text"],
    },
  },
  {
    name: "spend",
    description:
      "Asks the body to authorize a payment and records the decision; the body never moves money, so authorized: true is a signed permission for a later payment step, not a transfer. " +
      "Use it before any payment so that amount, currency, payee and reference are checked against the policy: the one currency the policy names, a cap per call, a payee list and a daily limit. " +
      "A call outside those bounds is refused with a signed deny naming the bound: denied:spend-cap, denied:spend-payee, denied:spend-currency or denied:spend-daily. " +
      "A call within them is held for an operator on this machine and answers deferred:approval-required:<ref>; once that ref is approved (verax approve, or the panel), resending the same call with the same _ref answers allowed:<ref>, and the authorization is recorded as {authorized: true, ref, amountMinor, currency, payee, reference}. " +
      "Without a spend rule in the policy every call answers denied:spend-not-wired. " +
      "If this token's session is tainted, the hold still names the call that tainted it.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        amountMinor: {
          type: "integer",
          description:
            "Amount in the currency's minor unit as a positive integer: cents, kuruş or pence, so 1250 means 12.50. Compared against the policy's cap per call and daily limit.",
        },
        currency: {
          type: "string",
          description: "ISO 4217 code in upper case, for example USD, EUR or TRY. Must equal the currency the policy's spend rule names.",
        },
        payee: {
          type: "string",
          description: "Who is to be paid, spelled exactly as the policy's payee list spells it (a merchant or account name). A payee off the list is refused.",
        },
        reference: {
          type: "string",
          description:
            "Your own reference for this payment, such as an invoice or order id. Recorded with the authorization; verax reconcile does not read it, and matches a card statement row by a verax:<ref> in its description, amount, currency and time.",
        },
        _ref: REF_PARAM,
      },
      required: ["amountMinor", "currency", "payee", "reference"],
    },
  },
];

// Node's default requestTimeout is 300s. A stalled body would otherwise stay
// authorised until that default. Headers are bounded tighter than the body.
const REQUEST_TIMEOUT_MS = 30_000;
const HEADERS_TIMEOUT_MS = 20_000;
/**
 * Amount, currency and payee on a ledger approval are the arguments only when
 * those arguments still hash to the signed request on the defer. Otherwise
 * the copies are left off and the row is marked unbound.
 */
async function approvalsForLedger(stateDir: string): Promise<{
  rows: Array<Omit<ApprovalRow, "amount" | "currency" | "payee"> & {
    bound: boolean;
    amount?: unknown;
    currency?: unknown;
    payee?: unknown;
  }>;
  unreadLines: number;
}> {
  const isBound = await boundOnDisk(stateDir);
  const read = loadApprovalLinesFromDir(stateDir);
  return {
    unreadLines: read.unread,
    rows: read.rows.map((row) => {
      const bound = isBound(row);
      const shown = approvalDispatchArgs(row);
      if (!bound) {
        const { amount: _amount, currency: _currency, payee: _payee, ...rest } = row;
        return { ...rest, bound: false, args: shown };
      }
      return {
        ...row,
        bound: true,
        args: shown,
        amount: shown.amountMinor,
        currency: shown.currency,
        payee: shown.payee,
      };
    }),
  };
}

// Unbounded GET /api/ledger stringified ~690 MB at 200k rows and threw Invalid string length (HTTP 500).
const DEFAULT_LEDGER_LIMIT = 1000;
const MAX_LEDGER_LIMIT = 5000;
const responseSlot = new AsyncLocalStorage<ServerResponse>();

/** `malformed` falls through so `Host: [` stays the existing bad-request. */
export function loopbackHostDecision(hostHeader: string | undefined, bindPort: number): "allow" | "deny" | "malformed" {
  if (hostHeader === undefined || hostHeader.trim() === "") return "deny";
  const raw = hostHeader.trim();
  if (raw.startsWith("[") && !raw.includes("]")) return "malformed";
  let name = raw;
  let port: number | undefined;
  if (raw.startsWith("[")) {
    const end = raw.indexOf("]");
    name = raw.slice(1, end);
    const rest = raw.slice(end + 1);
    if (rest === "") port = undefined;
    else if (/^:[0-9]+$/.test(rest)) port = Number(rest.slice(1));
    else return "deny";
  } else {
    const colon = raw.lastIndexOf(":");
    if (colon > 0 && /^[0-9]+$/.test(raw.slice(colon + 1))) {
      name = raw.slice(0, colon);
      port = Number(raw.slice(colon + 1));
    }
  }
  const lowered = name.toLowerCase();
  if (lowered !== "127.0.0.1" && lowered !== "localhost" && lowered !== "::1") return "deny";
  if (port === undefined) return bindPort === 80 ? "allow" : "deny";
  return port === bindPort ? "allow" : "deny";
}

/**
 * Second look at a bearer that already verified. The first look runs before
 * the body is read; this one runs after the body and before dispatch or
 * approval. `exp` is seconds since the epoch. A passed `exp` is dead even
 * inside the verifier's clock tolerance: that tolerance applied at the door,
 * and the body has since arrived. A missing `exp` is dead too.
 */
export function bearerStillLive(payload: { jti?: unknown; exp?: unknown }, stateDir: string): boolean {
  const jti = typeof payload.jti === "string" ? payload.jti : "";
  if (jti === "" || isRevokedJti(stateDir, jti)) return false;
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) return false;
  return payload.exp * 1000 > Date.now();
}

function isProtectedResourcePath(pathname: string, audience: string): boolean {
  // RFC 9728 names the resource by URL; a non-URL audience has no metadata to serve.
  const metadata = resourceMetadataUrl(audience);
  if (metadata === null) return false;
  const want = new URL(metadata).pathname;
  return pathname === want || pathname === "/.well-known/oauth-protected-resource";
}

/**
 * The body has answered on a response the MCP transport also holds. The
 * transport still writes its own answer when the handler throws; a second
 * `writeHead` would throw, and its adapter would print the stack and destroy
 * the socket under the answer already sent. After this, those writes go
 * nowhere. The adapter's own already-sent header is read from the Response
 * the transport builds, which the body does not hold.
 */
function closeToTransport(res: ServerResponse): void {
  res.writeHead = (() => res) as ServerResponse["writeHead"];
  res.write = (() => true) as ServerResponse["write"];
  res.end = (() => res) as ServerResponse["end"];
}

/**
 * Republishes a child's own `tools/list` entry under its prefixed name. The
 * description is the child's; the sentence added here says what changes by
 * going through the body, because the answers a caller gets back
 * (`denied:…`, `deferred:…`) are the gate's, not the child's.
 */
function downstreamMeta(tool: DownstreamTool): {
  name: string;
  description: string;
  inputSchema: unknown;
} {
  const own = typeof tool.description === "string" && tool.description !== "" ? `${tool.description} ` : "";
  return {
    name: tool.name,
    description:
      own +
      "Forwarded by this body to the downstream server that published it: the call passes the same policy gate " +
      "and leaves the same signed decision under this name, so it may be answered with denied:<reason>:<ref> or " +
      "deferred:approval-required:<ref> before the downstream server ever sees it.",
    inputSchema: tool.inputSchema ?? { type: "object" },
  };
}

async function closeAll(sessions: readonly DownstreamSession[]): Promise<void> {
  for (const session of sessions) {
    await session.close().catch(() => undefined);
  }
}

/**
 * What an operator may see about the attached children: the prefix they call
 * by, how the body reaches them, and the names it will accept.
 *
 * Deliberately not the address. A child's URL can carry its token in the path
 * — the live Conarium's does — and a command line names a path on this host.
 * Neither is needed to answer "what is standing behind this gate", so neither
 * is published. The `tests/downstream-visible` guard asserts their absence.
 */
function downstreamPublic(
  sessions: readonly DownstreamSession[],
  specs: readonly DownstreamSpec[],
): { prefix: string; transport: "stdio" | "http"; tools: string[] }[] {
  return sessions.map((session) => {
    const spec = specs.find((s) => s.prefix === session.prefix);
    return {
      prefix: session.prefix,
      transport: spec?.url !== undefined ? ("http" as const) : ("stdio" as const),
      tools: session.tools.map((t) => t.name),
    };
  });
}

/**
 * Opens every child the document names. One child that refuses to attach
 * closes the ones already open and throws: a half-attached body would serve a
 * tool list its operator never wrote.
 */
/**
 * One line per child. The count is the findings the scan kept, and the ids
 * are those findings. A child with none still gets a line, so a quiet attach
 * is a scan that found nothing. `terminalText` escapes the line at the write.
 */
function writeAttachFindings(specs: readonly DownstreamSpec[], findings: readonly ToolDescriptionFinding[]): void {
  for (const spec of specs) {
    const ids = findings.filter((finding) => finding.prefix === spec.prefix).map((finding) => finding.id);
    ids.sort();
    const body =
      ids.length === 0
        ? `verax: tool-description-findings:${spec.prefix}:0`
        : `verax: tool-description-findings:${spec.prefix}:${ids.length}:${ids.join(",")}`;
    process.stderr.write(`${terminalText(body)}\n`);
  }
}

function findingCounts(findings: readonly ToolDescriptionFinding[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const finding of findings) counts.set(finding.prefix, (counts.get(finding.prefix) ?? 0) + 1);
  return counts;
}

async function attachDownstream(
  file: string | null,
  bodyPublicKeyPems: readonly string[],
  findingsMode: "record" | "refuse",
  opts: { local: boolean },
): Promise<{ sessions: DownstreamSession[]; specs: DownstreamSpec[]; findings: ToolDescriptionFinding[] }> {
  if (file === null || file.trim() === "") return { sessions: [], specs: [], findings: [] };
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    // The path stays raw. main() prints a downstream- refusal as one escaped line.
    throw new Error(`downstream-document-unreadable:${file}`);
  }
  const specs = parseDownstreamDocument(text, bodyPublicKeyPems);
  const sessions: DownstreamSession[] = [];
  for (const spec of specs) {
    try {
      // The manifest sits beside the operator's document. An installed body
      // cannot write the state directory, so the pin is read from here.
      // Local mode is not a boundary: the same finding is one stderr line
      // here and a doctor warning. `installed` is VERAX_INSTALLED, which
      // `verax install` writes. A JWKS file without that line is local mode.
      // A body with no JWKS file is not.
      if (spec.url !== undefined) {
        const finding = httpCredentialFinding(spec, await probeHttpDownstream(spec));
        if (finding) {
          if (opts.local) process.stderr.write(`verax-body: ${terminalText(spec.prefix)}: ${terminalText(finding.id)}\n`);
          else throw new Error(finding.id);
        }
      }
      sessions.push(await openDownstream(spec, { definitionsDir: dirname(file) }));
    } catch (err) {
      await closeAll(sessions);
      const detail = err instanceof Error ? err.message : "attach-failed";
      throw new Error(`downstream-attach-failed:${spec.prefix}:${detail}`);
    }
  }
  // The scan sees every attached tool, so a description on one child can name
  // a tool published by another. Record mode still scans; only refuse stops
  // the start, and only for an id the child's document does not list. Either
  // way the operator sees the count and the ids: on stderr when the body
  // attaches, and in the refusal when it does not.
  const findings = scanAttachedTools(sessions);
  const missing = unacknowledgedIds(specs, findings);
  if (findingsMode === "refuse" && missing !== null) {
    await closeAll(sessions);
    throw new Error(
      `downstream-attach-failed:${missing.prefix}:downstream-findings-unacknowledged:${missing.prefix}:${missing.ids.join(",")}`,
    );
  }
  writeAttachFindings(specs, findings);
  return { sessions, specs, findings };
}

function pinDigest(prefix: string, pins: string): string {
  const digest = /^sha256:([0-9a-f]{64})$/.exec(pins)?.[1];
  if (digest === undefined) throw new Error(`downstream-manifest-invalid:${prefix}`);
  return digest;
}

/**
 * One entry per child, in document order. Pinned manifests are copied into
 * the state directory before the caller writes the start row that names them.
 */
function definitionsForStart(
  stateDir: string,
  definitionsDir: string,
  specs: readonly DownstreamSpec[],
  counts: ReadonlyMap<string, number>,
): { prefix: string; manifest: string | null; findings?: number }[] {
  const downstream = specs.map((spec) => {
    const count = counts.get(spec.prefix) ?? 0;
    const entry: { prefix: string; manifest: string | null; findings?: number } = {
      prefix: spec.prefix,
      manifest: spec.pins === undefined ? null : pinDigest(spec.prefix, spec.pins),
    };
    // A zero is left out, so a start with nothing to report keeps the shape
    // a row had before the count existed.
    if (count > 0) entry.findings = count;
    return entry;
  });
  for (const child of downstream) {
    if (child.manifest !== null) copyDefinition(stateDir, definitionsDir, child.manifest);
  }
  return downstream;
}

/** Prefixed names the downstream document labelled, including an empty list. */
function downstreamLabelArgs(
  specs: readonly DownstreamSpec[],
): { downstreamLabels?: Record<string, readonly ("reads-untrusted" | "egress")[]> } {
  const downstreamLabels: Record<string, readonly ("reads-untrusted" | "egress")[]> = {};
  for (const spec of specs) {
    if (!spec.labels) continue;
    for (const [child, labels] of Object.entries(spec.labels)) {
      downstreamLabels[`${spec.prefix}.${child}`] = labels;
    }
  }
  return Object.keys(downstreamLabels).length > 0 ? { downstreamLabels } : {};
}

/**
 * The witness keys a downstream signer must not hold: the checkpoint key and
 * the extract key. The witness writes them under `<stateDir>/keys`; a body
 * with `keysDir` elsewhere reads both places, the same directory once. A file
 * that is not there is skipped.
 */
function witnessPublicKeysFor(stateDir: string, keysDir: string): string[] {
  const own = join(stateDir, "keys");
  const dirs = canonicalizeDirPath(own) === canonicalizeDirPath(keysDir) ? [own] : [own, keysDir];
  const found: string[] = [];
  for (const dir of dirs) {
    for (const name of ["witness.public.pem", "witness-extract.public.pem"]) {
      try {
        found.push(readFileSync(join(dir, name), "utf8"));
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      }
    }
  }
  return found;
}

/**
 * Node stops its header and request timeouts once `close()` has started, so a
 * client that sends its headers or its body a line at a time could hold the
 * close for as long as it keeps sending. After this grace the remaining
 * connections of both listeners are closed. Handlers that are already running
 * still finish, and the ledger still waits for them before it closes.
 */
export const CLOSE_GRACE_MS = 5_000;

type JsonBody =
  | { ok: true; value: unknown }
  | { ok: false; tooLarge: true }
  | { ok: false; bad: true };

/**
 * What an aborted message already holds. `read` does not ask the socket for
 * more, so a bearer that has not passed cannot be used to pull the rest.
 */
function takeBuffered(req: IncomingMessage): Buffer | "too-large" | undefined {
  const parts: Buffer[] = [];
  let seen = 0;
  try {
    for (;;) {
      const chunk = req.read() as Buffer | string | null;
      if (chunk === null) break;
      const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      seen += buf.length;
      if (seen > MAX_BODY_BYTES) return "too-large";
      parts.push(buf);
    }
  } catch {
    return undefined;
  }
  if (parts.length === 0) return undefined;
  const only = parts[0];
  if (parts.length === 1 && only !== undefined) return only;
  return Buffer.concat(parts, seen);
}

function jsonFromBytes(buf: Buffer | undefined): JsonBody {
  if (buf === undefined || buf.length === 0) return { ok: true, value: undefined };
  if (buf.length > MAX_BODY_BYTES) return { ok: false, tooLarge: true };
  try {
    return { ok: true, value: JSON.parse(buf.toString("utf8")) };
  } catch {
    return { ok: false, bad: true };
  }
}

export type ListenHooks = {
  /** Test hook. One instance is shared by the main listener and the door. */
  updateCheck?: UpdateCheck;
};

export async function listen(config: BodyConfig, hooks?: ListenHooks): Promise<Server> {
  if (config.alarmWebhookUrl) assertAlarmWebhookUrl(config.alarmWebhookUrl);
  const updateCheck = hooks?.updateCheck ?? createUpdateCheck({ env: process.env });
  // Keys first: a weights mismatch signs its incident with the record key
  // and posts it, when a webhook is configured, before the throw. Listen
  // does not open. A file that changes after a clean start is refused on
  // the next decision, without hashing while the size and modification time
  // are unchanged. A roster that is missing is no declaration. A roster
  // that exists and cannot be parsed throws model-roster-invalid only when
  // a manifest is in models/ beside it, the last good read had a model, or
  // the state directory records a verified pin or a pin refusal.
  const keysDir = resolveKeysDir(config.stateDir, config.keysDir);
  const signers = loadOrCreateSigners(config.stateDir, keysDir);
  const inventoryFile = config.inventoryFile?.trim() ?? "";
  let modelGate: ModelGate | undefined;
  if (inventoryFile !== "") {
    modelGate = createModelGate({
      inventoryFile,
      stateDir: config.stateDir,
      publicKeyPem: signers.recordSigner.publicKeyPem,
      privateKeyPem: signers.recordSigner.privateKeyPem,
      ...(config.alarmWebhookUrl ? { alarmWebhookUrl: config.alarmWebhookUrl } : {}),
    });
    await modelGate.assertStart();
  }
  const bodyPublicKeyPems = [signers.recordSigner.publicKeyPem, signers.effectSigner.publicKeyPem];
  if (config.downstreamFile) bodyPublicKeyPems.push(...witnessPublicKeysFor(config.stateDir, keysDir));
  // Signer independence is configuration of the downstream document. It is
  // decided before the policy file is opened. The one snapshot taken after
  // that check is the version the attach decision and the recorded policy share.
  // An unreadable document is left to attach, so a missing policy is still
  // reported first.
  if (config.downstreamFile && config.downstreamFile.trim() !== "") {
    let downstreamText: string | undefined;
    try {
      downstreamText = readFileSync(config.downstreamFile, "utf8");
    } catch {
      downstreamText = undefined;
    }
    if (downstreamText !== undefined) parseDownstreamDocument(downstreamText, bodyPublicKeyPems);
  }
  // The children are attached before the door opens. A named document the body
  // cannot honour stops the start: a body that serves six tools while its
  // operator wrote seven is answering for a gate it does not have.
  const policySnapshot = loadBodyPolicy(config.policyFile);
  const { sessions, specs: downstreamSpecs, findings: attachFindings } = await attachDownstream(
    config.downstreamFile ?? null,
    bodyPublicKeyPems,
    policySnapshot.policy.toolDescriptionFindings ?? "record",
    { local: httpCredentialIsLocal(config) },
  );
  const extraTools = sessions.flatMap((session) => session.tools);
  let services: ReturnType<typeof createBodyServices>;
  try {
    services = createBodyServices({
      stateDir: config.stateDir,
      policySnapshot,
      recordSigner: signers.recordSigner,
      effectSigner: signers.effectSigner,
      keysDir,
      ...(config.headDir ? { headDir: config.headDir } : {}),
      ...(config.alarmWebhookUrl ? { alarmWebhookUrl: config.alarmWebhookUrl } : {}),
      ...(config.alarmRetryMs !== undefined ? { alarmRetryMs: config.alarmRetryMs } : {}),
      ...(extraTools.length > 0 ? { extraTools } : {}),
      ...(modelGate ? { modelGate } : {}),
      ...downstreamLabelArgs(downstreamSpecs),
    });
  } catch (err) {
    await closeAll(sessions);
    throw err;
  }
  try {
    // This must precede syncControlRecords: those records pulse too.
    // The state copy is written first: the start row names those bytes, and
    // a copy that cannot be made stops the start. No children, no field.
    const downstream =
      downstreamSpecs.length === 0
        ? undefined
        : definitionsForStart(
            config.stateDir,
            dirname(config.downstreamFile ?? ""),
            downstreamSpecs,
            findingCounts(attachFindings),
          );
    recordBodyStart(
      config.stateDir,
      services.ledger.startedAtMs,
      signers.recordSigner,
      downstream === undefined ? undefined : { downstream },
    );
  } catch (err) {
    await Promise.resolve(services.stopAlarms()).catch(() => undefined);
    try {
      await services.ledger.close();
    } catch (closeErr) {
      process.stderr.write(
        `verax: ledger close: ${terminalText(closeErr instanceof Error ? closeErr.message : "fault")}\n`,
      );
    }
    await closeAll(sessions);
    throw err;
  }
  try {
    await services.proxy.syncControlRecords();
  } catch (err) {
    // syncControlRecords reports its own failure and does not throw. This
    // catch is the door: a sync miss must not close the ledger or refuse to listen.
    const message = (err instanceof Error ? err.message : String(err)).replace(/[\r\n]+/g, " ");
    process.stderr.write(`verax-proxy: control sync failed: ${terminalText(message)}\n`);
  }
  const toolMeta = [...TOOL_META, ...extraTools.map(downstreamMeta)];
  const verify = createVerifier(config.jwksUrl, config.issuer, config.audience, config.jwksFile, config.jwksPin);
  const repeatedLedgerLine = (err: unknown): string | null => {
    const message = err instanceof Error ? err.message : "";
    return message.startsWith("ledger-line-repeated-member:") ||
      message.startsWith("approvals-line-repeated-member:") ||
      message.startsWith("inputs-line-repeated-member:")
      ? message
      : null;
  };

  const attachHandlers = (mcp: McpServer) => {
    mcp.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: toolMeta }));
    mcp.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
      const auth = extra?.authInfo;
      const scopes = new Set(auth?.scopes ?? []);
      const bag = (auth?.extra ?? {}) as Record<string, unknown>;
      const brain = typeof bag.sub === "string" ? bag.sub : (auth?.clientId ?? "unknown");
      try {
        return await services.proxy.call(
          { name: request.params.name, arguments: (request.params.arguments ?? {}) as Record<string, unknown> },
          {
            brain,
            scopes,
            ...(typeof bag.iss === "string" ? { iss: bag.iss } : {}),
            ...(typeof bag.tenant === "string" ? { tenant: bag.tenant } : {}),
            ...(typeof bag.org === "string" ? { org: bag.org } : {}),
            ...(typeof bag.jti === "string" ? { jti: bag.jti } : {}),
          },
        );
      } catch (err) {
        if (err instanceof LedgerDenyUnrecorded) {
          await bumpMetric(config.stateDir, "disk_deny_unrecorded");
          const res = responseSlot.getStore();
          if (res && !res.headersSent) {
            send(res, 507, { error: "insufficient-storage" });
            closeToTransport(res);
          }
          throw err;
        }
        const repeated = repeatedLedgerLine(err);
        if (repeated) {
          // The SDK would otherwise write a tool error and the status would
          // stay 200. The name is the answer, the same way a contest answers 409.
          const res = responseSlot.getStore();
          if (res && !res.headersSent) {
            send(res, 409, { error: repeated });
            closeToTransport(res);
          }
          throw err;
        }
        throw err;
      }
    });
  };

  const inflight = new Set<Promise<void>>();
  // The port from listen. server.address() is null once close has started.
  let boundPort = 0;
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    trackRequest(inflight, (async () => {
    try {
      if (isLoopbackHost(config.bindHost)) {
        const hostHeader = Array.isArray(req.headers.host) ? req.headers.host[0] : req.headers.host;
        // close() clears server.address() while a connection can still deliver
        // one more request. The host check keeps the port from listen.
        const listenPort = boundPort;
        const hostDecision = loopbackHostDecision(hostHeader, listenPort);
        if (hostDecision === "deny") {
          send(res, 400, { error: "host-not-allowed" });
          req.resume();
          return;
        }
      }
      if (req.headers.origin !== undefined) {
        const origin = Array.isArray(req.headers.origin) ? (req.headers.origin[0] ?? "") : req.headers.origin;
        const allowed = config.allowedOrigins ?? [];
        if (!allowed.includes(origin)) {
          send(res, 403, { error: "origin-not-allowed" });
          req.resume();
          return;
        }
      }
      const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "127.0.0.1"}`);
      if (req.method === "POST" && contentLengthOverLimit(req)) {
        send(res, 413, { error: "payload-too-large" });
        req.resume();
        return;
      }
      // Bytes a POST /mcp client had already delivered if it dropped the socket
      // while the bearer was being checked. The socket is not read until
      // verify, the revocation check and the stale check have passed.
      // No token, no read.
      let carried: Buffer | undefined;
      let carriedTooLarge = false;
      let retainCarried = false;
      if (req.method === "GET" && url.pathname === "/healthz") {
      // Local mode reads VERAX_JWKS_FILE. Any process that can read that key
      // file can mint verax:audit, so counts are not a door here: liveness only.
      const installNonce = readInstallHealthNonce(config.stateDir);
      const nonceField = installNonce === null ? {} : { nonce: installNonce };
      if (config.jwksFile) {
        send(res, 200, { ok: true, ...nonceField });
        return;
      }
      const token = readBearer(req.headers.authorization);
      let canRead = false;
      if (token) {
        try {
          const verified = await verify(token);
          // Counts name how often and when the body worked. `verax:read` is a
          // brain scope, so it cannot be the key here; the operator session
          // carries `verax:audit`. A revoked or jti-less token is an
          // unauthenticated probe: liveness only.
          const jti = typeof verified.payload.jti === "string" ? verified.payload.jti : "";
          canRead =
            jti !== "" &&
            !isRevokedJti(config.stateDir, jti) &&
            verified.principal.scopes.has("verax:audit");
        } catch {
          canRead = false;
        }
      }
      if (!canRead) {
        send(res, 200, { ok: true, ...nonceField });
        return;
      }
      // The ledger counts its own lines as it writes them; asking it is free.
      // Reading both files back to count them was one second per call on a
      // 100k-decision ledger, five times a minute for as long as a panel was open.
      // When the active piece cannot be read back, the fallback below counts
      // the merged files; it cannot tell which rows sit in the active piece,
      // so the piece fields stay out of that degraded answer.
      let counted: LedgerCounts | Omit<LedgerCounts, "activeDecisions" | "pieces"> | null =
        services.ledger.counts();
      if (!counted) {
        try {
          const decisions = await services.ledger.decisions();
          const effects = await services.ledger.effects();
          const last = decisions[decisions.length - 1];
          counted = {
            decisions: decisions.length,
            effects: effects.length,
            lastDecisionMs: last ? last.claims.timestampMs : null,
          };
        } catch (err) {
          const repeated = repeatedLedgerLine(err);
          if (!repeated) throw err;
          // /healthz has no other unhealthy status. A repeated member is not a
          // generic fault, so this answer is 503 and names the line.
          send(res, 503, {
            ok: false,
            ...nonceField,
            ledgerUnreadable: repeated,
            lock: services.ledger.lockStatus(),
            heartbeat: readHeartbeat(config.stateDir),
            witness: readWitnessPulse(config.stateDir),
            inventory: inventoryHealth(readInventoryFile(config.inventoryFile)),
            downstream: downstreamPublic(sessions, downstreamSpecs),
          });
          return;
        }
      }
      send(res, 200, {
        ok: true,
        ...nonceField,
        ...counted,
        lock: services.ledger.lockStatus(),
        heartbeat: readHeartbeat(config.stateDir),
        witness: readWitnessPulse(config.stateDir),
        inventory: inventoryHealth(readInventoryFile(config.inventoryFile)),
        // Always an array, empty when nothing is attached: a missing field
        // would read as "this body is too old to tell you".
        downstream: downstreamPublic(sessions, downstreamSpecs),
      });
      return;
    }
    if (req.method === "GET" && isProtectedResourcePath(url.pathname, config.audience)) {
      send(res, 200, {
        resource: config.audience,
        authorization_servers: [config.issuer],
        bearer_methods_supported: ["header"],
        scopes_supported: [
          "verax:read",
          "verax:memory",
          "verax:act",
          "verax:pay",
          "verax:audit",
          "verax:approve",
        ],
      });
      return;
    }
    const apiLedger = req.method === "GET" && url.pathname === "/api/ledger";
    const apiInventory = url.pathname === "/api/inventory";
    const contest = req.method === "POST" && url.pathname.startsWith("/api/contest/");
    const apiApprove = req.method === "POST" && url.pathname === "/api/approve";
    const apiApproveChallenge = req.method === "GET" && url.pathname === "/api/approve/challenge";
    const apiAgents = req.method === "GET" && url.pathname === "/api/agents";
    const apiUpdate = url.pathname === "/api/update";
    const apiHalt = url.pathname === "/api/halt" && (req.method === "GET" || req.method === "POST");
    const apiResume = req.method === "POST" && url.pathname === "/api/resume";
    const apiControlChallenge =
      req.method === "GET" && (url.pathname === "/api/halt/challenge" || url.pathname === "/api/resume/challenge");
    if (
      url.pathname !== "/mcp" &&
      !apiLedger &&
      !apiInventory &&
      !contest &&
      !apiApprove &&
      !apiApproveChallenge &&
      !apiAgents &&
      !apiUpdate &&
      !apiHalt &&
      !apiResume &&
      !apiControlChallenge
    ) {
      await stopBufferingBody(req, res);
      send(res, 404, { error: "not-found" });
      return;
    }
    const token = readBearer(req.headers.authorization);
    if (!token) {
      await stopBufferingBody(req, res);
      await bumpUnauthenticated(config.stateDir);
      send(res, 401, { error: "unauthorized" }, { "www-authenticate": wwwAuthenticate(config.audience) });
      return;
    }
    if (req.method === "POST" && url.pathname === "/mcp") {
      retainCarried = true;
      req.once("aborted", () => {
        if (!retainCarried) return;
        const taken = takeBuffered(req);
        if (taken === "too-large") {
          carriedTooLarge = true;
          carried = undefined;
          return;
        }
        carried = taken;
      });
    }
    let verified: Awaited<ReturnType<typeof verify>>;
    try {
      verified = await verify(token);
    } catch {
      retainCarried = false;
      carried = undefined;
      carriedTooLarge = false;
      await stopBufferingBody(req, res);
      await bumpUnauthenticated(config.stateDir);
      send(res, 401, { error: "unauthorized" }, { "www-authenticate": wwwAuthenticate(config.audience) });
      return;
    }
    const jti = typeof verified.payload.jti === "string" ? verified.payload.jti : "";
    const refusal = revocationRefusal(config.stateDir, jti);
    if (refusal === "revocation-unreadable") {
      retainCarried = false;
      carried = undefined;
      carriedTooLarge = false;
      await stopBufferingBody(req, res);
      process.stderr.write("verax: revocation-unreadable\n");
      await bumpUnauthenticated(config.stateDir);
      send(res, 401, { error: "revocation-unreadable" }, { "www-authenticate": wwwAuthenticate(config.audience) });
      return;
    }
    if (jti === "" || refusal === "revoked") {
      retainCarried = false;
      carried = undefined;
      carriedTooLarge = false;
      await stopBufferingBody(req, res);
      await bumpUnauthenticated(config.stateDir);
      send(res, 401, { error: "unauthorized" }, { "www-authenticate": wwwAuthenticate(config.audience) });
      return;
    }
    const dropCarried = (): void => {
      retainCarried = false;
      carried = undefined;
      carriedTooLarge = false;
    };
    const refuseStaleBearer = async (): Promise<boolean> => {
      if (bearerStillLive(verified.payload, config.stateDir)) return false;
      dropCarried();
      await stopBufferingBody(req, res);
      await bumpUnauthenticated(config.stateDir);
      send(res, 401, { error: "unauthorized" }, { "www-authenticate": wwwAuthenticate(config.audience) });
      return true;
    };
    // Local mode: any process that can read the key file can mint
    // verax:approve or verax:audit, so those scopes are not honoured at all.
    // Nothing is written; the refusal is the whole answer.
    if (
      config.jwksFile &&
      (verified.principal.scopes.has("verax:approve") || verified.principal.scopes.has("verax:audit"))
    ) {
      dropCarried();
      await stopBufferingBody(req, res);
      send(res, 403, { error: "local-mode-operator-scope" });
      return;
    }
    try {
      if (await refuseStaleBearer()) return;
      const operatorRequest: OperatorRequest = {
        req,
        res,
        url,
        stateDir: config.stateDir,
        services,
        subject: verified.principal.brain,
        scopes: verified.principal.scopes,
        refuseStale: refuseStaleBearer,
        env: process.env,
      };
      if (apiHalt || apiResume || apiControlChallenge) {
        await handleControl(operatorRequest, {
          resuming: apiResume || url.pathname === "/api/resume/challenge",
          challenge: apiControlChallenge,
        });
        return;
      }
      if (apiApproveChallenge) {
        await handleApproveChallenge(operatorRequest);
        return;
      }
      if (apiApprove) {
        await handleApprove(operatorRequest);
        return;
      }
      if (apiLedger || apiInventory || contest || apiAgents || apiUpdate) {
        if (await refuseStaleBearer()) return;
        // The audit doors hand out the whole ledger: every tenant's decisions, the
        // inputs documents that name their principals, and the approval snapshots
        // that carry spend arguments. `verax:read` is a brain scope, so it cannot be
        // the key here; the operator session carries `verax:audit`.
        if (!verified.principal.scopes.has("verax:audit")) {
          send(res, 403, { error: "scope-missing" });
          return;
        }
        if (apiInventory) {
          if (req.method !== "GET") {
            send(res, 405, { error: "method-not-allowed" });
            return;
          }
          send(res, 200, readInventoryFile(config.inventoryFile));
          return;
        }
        if (apiUpdate) {
          if (req.method !== "GET") {
            send(res, 405, { error: "method-not-allowed" });
            return;
          }
          send(res, 200, await updateCheck.ask());
          return;
        }
        if (apiAgents) {
          // The last day unless the caller names a window; the roster's
          // agents are on the list whether or not they acted in it.
          const now = Date.now();
          const fromRaw = url.searchParams.get("from");
          const toRaw = url.searchParams.get("to");
          const from = fromRaw === null ? now - 86_400_000 : Number(fromRaw);
          const to = toRaw === null ? now : Number(toRaw);
          if (!Number.isFinite(from) || !Number.isFinite(to)) {
            send(res, 400, { error: "bad-window" });
            return;
          }
          send(
            res,
            200,
            await agentsWindow({
              ledger: services.ledger,
              stateDir: config.stateDir,
              inventoryFile: config.inventoryFile,
              fromMs: from,
              toMs: to,
            }),
          );
          return;
        }
        if (apiLedger) {
          const from = Number(url.searchParams.get("from") ?? "0");
          const to = Number(url.searchParams.get("to") ?? String(Number.MAX_SAFE_INTEGER));
          const limitRaw = url.searchParams.get("limit");
          const parsedLimit = limitRaw === null ? undefined : Number(limitRaw);
          if (
            !Number.isFinite(from) ||
            !Number.isFinite(to) ||
            (parsedLimit !== undefined && (!Number.isFinite(parsedLimit) || parsedLimit < 0))
          ) {
            send(res, 400, { error: "bad-window" });
            return;
          }
          const limit =
            parsedLimit === undefined ? DEFAULT_LEDGER_LIMIT : Math.min(MAX_LEDGER_LIMIT, Math.floor(parsedLimit));
          // The window is read from the end of the files, so a day costs a
          // day whatever the ledger's age. With a limit, the newest rows of
          // the window come back and `more` says the rest is there to ask for.
          const { rows: decisions, more, piecesTouched, unread: decisionsUnread } = await services.ledger.decisionsWindowUnread(from, to, limit);
          // Effects belong to the decisions returned. When the limit cut the
          // window, the oldest decision returned is where their window starts.
          const effectsFrom = more && decisions.length > 0 ? decisions[0]!.claims.timestampMs : from;
          const { rows: effects, unread: effectsUnread } = await services.ledger.effectsWindowUnread(effectsFrom, to);
          const hashes = [...new Set(decisions.map((d) => d.claims.policyHash))];
          const approvals = await approvalsForLedger(config.stateDir);
          const ledgerUnreadLines = decisionsUnread + effectsUnread;
          send(res, 200, {
            decisions,
            effects,
            policy: { hash: services.policyHash, document: services.policyDocument },
            policies: readPolicySnapshots(config.stateDir, hashes),
            inputs: await matchingInputs(config.stateDir, decisions),
            approvals: approvals.rows,
            ...(approvals.unreadLines > 0 ? { unreadLines: approvals.unreadLines } : {}),
            ...(ledgerUnreadLines > 0 ? { ledgerUnreadLines } : {}),
            more,
            piecesTouched,
            limit,
          });
          return;
        }
        const ref = decodeURIComponent(url.pathname.slice("/api/contest/".length));
        const result = await explain(services.ledger, ref, await services.explainOpts());
        send(res, 200, { ...result, reAuditedAt: Date.now() });
        return;
      }
      if (req.method === "GET") {
        // Stateless: no standalone SSE. The SDK client treats 405 as "no GET stream".
        res.writeHead(405, {
          allow: "POST, DELETE",
          "content-type": "application/json",
          "x-content-type-options": "nosniff",
        });
        res.end(JSON.stringify({ error: "method-not-allowed" }));
        return;
      }
      const mcp = new McpServer({ name: "verax-body", version: bodyVersion() }, { capabilities: { tools: {} } });
      attachHandlers(mcp);
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      await mcp.connect(transport);
      if (await refuseStaleBearer()) return;
      // This handler is already in the in-flight set. The read starts only
      // after verify, revocation and the stale check, so a close that is
      // waiting stays on the same handler and still sees this read.
      // A client that dropped during the check left its already-received
      // bytes on the message; those are parsed here and the socket is not read.
      let parsed: JsonBody;
      if (req.method !== "POST") {
        parsed = { ok: true, value: undefined };
      } else if (carriedTooLarge) {
        parsed = { ok: false, tooLarge: true };
      } else if (req.aborted) {
        parsed = jsonFromBytes(carried);
      } else {
        parsed = await readJsonBody(req, MAX_BODY_BYTES);
      }
      if (await refuseStaleBearer()) return;
      if (parsed.ok === false && "tooLarge" in parsed) {
        send(res, 413, { error: "payload-too-large" });
        req.destroy();
        return;
      }
      if (parsed.ok === false) {
        send(res, 400, { error: "bad-request" });
        return;
      }
      try {
        await responseSlot.run(res, async () => {
          try {
            await transport.handleRequest(
              Object.assign(req, {
                auth: {
                  token,
                  clientId: verified.principal.brain,
                  scopes: [...verified.principal.scopes],
                  extra: {
                    sub: verified.principal.brain,
                    ...(verified.principal.iss ? { iss: verified.principal.iss } : {}),
                    ...(verified.principal.tenant ? { tenant: verified.principal.tenant } : {}),
                    ...(verified.principal.org ? { org: verified.principal.org } : {}),
                    ...(typeof verified.payload.jti === "string" ? { jti: verified.payload.jti } : {}),
                  },
                },
              }),
              res,
              parsed.value,
            );
          } catch (err) {
            if (res.headersSent && (res.statusCode === 507 || res.statusCode === 409)) return;
            throw err;
          }
        });
      } catch (err) {
        if (err instanceof LedgerDenyUnrecorded) {
          if (!res.headersSent) {
            await bumpMetric(config.stateDir, "disk_deny_unrecorded");
            send(res, 507, { error: "insufficient-storage" });
          }
          return;
        }
        if (res.headersSent && (res.statusCode === 507 || res.statusCode === 409)) {
          return;
        }
        const detail = err instanceof Error ? err.message : "fault";
        const repeated = repeatedLedgerLine(err);
        if (repeated) {
          if (!res.headersSent) send(res, 409, { error: repeated });
          return;
        }
        process.stderr.write(`verax-transport: ${terminalText(detail)}\n`);
        if (!res.headersSent) {
            send(res, 500, { error: "transport" });
        }
      } finally {
        await transport.close();
      }
    } catch (err) {
      if (res.headersSent) return;
      const msg = err instanceof Error ? err.message : "";
      if (msg.startsWith("explain-unknown-ref:")) {
        send(res, 404, { error: "unknown-ref" });
        return;
      }
      if (
        msg.startsWith("checkpoint-line-repeated-member:") ||
        msg.startsWith("ledger-line-repeated-member:") ||
        msg.startsWith("approvals-line-repeated-member:") ||
        msg.startsWith("inputs-line-repeated-member:")
      ) {
        send(res, 409, { error: msg });
        return;
      }
      if (err instanceof URIError) {
        send(res, 400, { error: "bad-request" });
        return;
      }
      process.stderr.write(`verax-handler: ${terminalText(msg || "fault")}\n`);
      send(res, 500, { error: "fault" });
    }
    } catch (err) {
      if (res.headersSent) return;
      if (err instanceof TypeError) {
        send(res, 400, { error: "bad-request" });
        return;
      }
      process.stderr.write(`verax-handler: ${terminalText(err instanceof Error ? err.message : "fault")}\n`);
      send(res, 500, { error: "fault" });
    } finally {
      // Swallow so a bad Host cannot reject the request listener.
    }
    })());
  });

  server.requestTimeout = REQUEST_TIMEOUT_MS;
  server.headersTimeout = HEADERS_TIMEOUT_MS;

  // Closing the ledger can fail, on a disk that has gone read-only for one.
  // That is said on stderr and goes no further: thrown from a close listener
  // it would stop the listeners after it and take the process down, and
  // thrown after a failed start it would replace the reason the start failed.
  const stopAlarms = async (): Promise<void> => {
    try {
      await Promise.resolve(services.stopAlarms());
    } catch {
      // A stuck retry timer must not hide the ledger close.
    }
  };
  const closeLedger = async (): Promise<void> => {
    try {
      await services.ledger.close();
    } catch (err) {
      process.stderr.write(`verax: ledger close: ${terminalText(err instanceof Error ? err.message : "fault")}\n`);
    }
  };
  // The door is opened below. Close reads it when shutdown runs, which is
  // after that assignment. A connection still on the door holds the ledger
  // lock: the callback is not called until the door, the alarms, and the
  // accepted ledger writes have finished.
  let door: Server | null = null;
  const closeListener = (http: Server): Promise<void> =>
    new Promise((resolve) => {
      try {
        http.close(() => resolve());
      } catch {
        resolve();
      }
    });
  // The handler wait used to start here, beside the socket close. A keep-alive
  // connection can deliver a request after that wait has seen an empty set and
  // before the socket is gone. The ledger stays open until both listeners'
  // sockets have closed and the handlers those sockets started have finished.
  let doorSockets: Promise<void> | undefined;
  const rawClose = server.close.bind(server);
  server.close = ((callback?: (err?: Error) => void) => {
    if (!doorSockets) {
      doorSockets = door ? closeListener(door) : Promise.resolve();
    }
    const grace = setTimeout(() => {
      server.closeAllConnections();
      door?.closeAllConnections();
    }, CLOSE_GRACE_MS);
    grace.unref();
    return rawClose((err?: Error) => {
      void doorSockets!.then(async () => {
        clearTimeout(grace);
        await requestsSettled(inflight);
        if (door) await operatorDoorHandlersSettled(door);
        // Downstream sessions close after the handlers that use them, not on
        // the server close event: the grace above can end the connections while
        // a handler still waits on a downstream call.
        await closeAll(sessions);
        await stopAlarms();
        await closeLedger();
      }).finally(() => {
        callback?.(err);
      });
    });
  }) as Server["close"];
  const stopStart = async (): Promise<void> => {
    if (door) {
      const doorGrace = setTimeout(() => door?.closeAllConnections(), CLOSE_GRACE_MS);
      doorGrace.unref();
      await closeListener(door);
      clearTimeout(doorGrace);
      await operatorDoorHandlersSettled(door);
    }
    await stopAlarms();
    await closeLedger();
    await closeAll(sessions);
  };
  // A door that was asked for and cannot open stops the start: an operator
  // who expects to approve from away must not find that out with a call held.
  // It opens before the main listener answers anything, so a body whose
  // /healthz answers has its door, and the port is not someone else's.
  if (config.operatorDoor) {
    try {
      door = await openOperatorDoor({ door: config.operatorDoor, stateDir: config.stateDir, services, updateCheck });
    } catch (err) {
      await stopStart();
      throw err;
    }
  }
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(config.bindPort, config.bindHost, () => resolve());
    });
  } catch (err) {
    await stopStart();
    throw err;
  }
  const bound = server.address();
  if (!bound || typeof bound === "string") {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    throw new Error("listen-port");
  }
  boundPort = bound.port;
  try {
    services.ledger.recordListenPort(bound.port);
    const stopHeartbeat = startHeartbeat(services.ledger);
    server.once("close", stopHeartbeat);
  } catch (err) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    throw err;
  }
  if (door) doors.set(server, door);
  return server;
}

const doors = new WeakMap<Server, Server>();

/** The operator door opened with this body, or null when it is shut. */
export function operatorDoorOf(server: Server): Server | null {
  return doors.get(server) ?? null;
}

export { TOOL_NAMES };
