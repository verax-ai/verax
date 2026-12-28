/**
 * The operator door: a second listener that serves only what an operator
 * needs away from the machine. Sign in with a passkey, see what is waiting,
 * approve one request, stop and resume the body. It never serves `/mcp`, the
 * ledger or the inventory, and it takes no token the main listener takes.
 *
 * It also serves the one page that does those things from a browser. The
 * page is handed to anyone who asks; everything it shows comes from the
 * routes below it, under the same checks as before.
 *
 * A passkey is enrolled through the door only with a pairing code that
 * `verax operator enroll` printed at the machine. Enrolling opens no session
 * and approves nothing.
 *
 * A session is a random value this process remembers and nothing else: there
 * is no key on disk that could sign one, and a restart ends them all. The
 * session lets the operator look. An approval still needs a passkey
 * assertion made for that one request.
 *
 * The operator panel's listener is this door opened a second time, for this
 * machine's own browser at `http://localhost`. It adds the ledger, the
 * inventory, the agents and contest, and it serves the panel's page in place
 * of the door's. Nothing is common
 * to the two but the files and what the body passes in: a session, a sign-in
 * or enrolment challenge, a pairing code or a passkey of one is not taken by
 * the other. What an approval signs comes from the held call's row in the
 * ledger, and what a halt or a resume signs from the last row of the halt
 * history, so it is the same at both; which passkey may sign it is not.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual, type KeyObject } from "node:crypto";
import { lstatSync, rmSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";

import { approvalDispatchArgs, loadApprovalLinesFromDir, terminalText } from "@verax-ai/proxy";

import { heldOnDisk } from "./approval-bound.ts";
import { asAssertion } from "./approval-signature.ts";
import { stillWaits } from "./agents.ts";
import {
  auditFault,
  CONTEST_PATH,
  handleAgents,
  handleContest,
  handleHealth,
  handleInventory,
  handleLedger,
  type AuditRequest,
  type SetupShown,
} from "./audit-handlers.ts";
import { readBearer } from "./auth.ts";
import type { OperatorDoorConfig } from "./config.ts";
import { heldSpend } from "./held-spend.ts";
import { contentLengthOverLimit, readJsonBody, send, trackDoorRequest } from "./http-io.ts";
import { shareIpv6Loopback } from "./loopback.ts";
import {
  loadPanelIdentityKey,
  nonceHolds,
  PANEL_IDENTITY_FILE,
  PanelIdentityError,
  signPanelIdentity,
} from "./panel-identity.ts";
import type { Audience } from "./operator-audience.ts";
import {
  DEFAULT_OPERATOR_SUB,
  enrolledElsewhereOnly,
  everEnrolled,
  findCredential,
  hasRegisteredOperator,
  readCredentials,
  saveCredential,
  updateCounter,
} from "./operator-credentials.ts";
import { DOOR_CSS, DOOR_HTML, DOOR_JS } from "./operator-door-page.ts";
import { handleApprove, handleApproveChallenge, handleControl, type OperatorRequest } from "./operator-handlers.ts";
import { checkPairing, consumePairing, pairingPath, readPairing } from "./operator-pairing.ts";
import type { PanelFiles } from "./panel-files.ts";
import type { ReportRunner } from "./report-runner.ts";
import { reportWindow } from "./report-window.ts";
import { COSE_ALGORITHMS, verifyAssertion, verifyRegistration, type PostedRegistration } from "./webauthn-verify.ts";
import { createUpdateCheck, type UpdateCheck } from "./update-check.ts";
import type { createBodyServices } from "./wiring.ts";

/** MAC algorithm at the sign-in and enrolment challenge call sites. */
export const OPERATOR_DOOR_MAC_HASH = "sha256";
/** Process key length, in bytes, at those call sites. */
export const OPERATOR_DOOR_MAC_KEY_BYTES = 32;

export const DOOR_SESSION_TTL_MS = 10 * 60_000;
export const DOOR_CHALLENGE_TTL_MS = 2 * 60_000;
/** A panel session ends this long after the last thing its operator did, and at the latest `PANEL_SESSION_MS` after sign-in. */
export const PANEL_IDLE_MS = 15 * 60_000;
export const PANEL_SESSION_MS = 8 * 60 * 60_000;
const MAX_SESSIONS = 8;
const SIGNIN_BODY_BYTES = 16 * 1024;
const SIGNIN_BODY_MS = 5_000;
const MAX_SIGNINS_IN_FLIGHT = 32;
const REQUEST_TIMEOUT_MS = 30_000;
const HEADERS_TIMEOUT_MS = 20_000;
const SESSION_SCOPES: ReadonlySet<string> = new Set(["verax:approve", "verax:audit"]);

/** How often a report being made looks whether the session that asked for it is still there. */
const REPORT_SESSION_MS = 1_000;

/** `endsAtMs` is set at sign-in and never moves; `expiresAtMs` never passes it. */
type Session = { sub: string; credentialId: string; expiresAtMs: number; endsAtMs: number };

/**
 * The page loads its own script and stylesheet and talks to its own origin.
 * Nothing else loads, nothing frames it, and the browsers that enforce
 * Trusted Types refuse markup written from a string.
 */
const pageHeaders = (loads: string): Record<string, string> => ({
  "content-security-policy": `default-src 'none'; script-src 'self'; style-src 'self'; ${loads}connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'`,
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
});
const PAGE_HEADERS = pageHeaders("");
/** The panel's page has a picture and fonts of its own beside these. */
const PANEL_PAGE_HEADERS = pageHeaders("img-src 'self'; font-src 'self'; ");

/** The page is three files. They hold no secret and name nothing about this body, so they need no session. */
const PAGE = new Map<string, { type: string; text: string }>([
  ["/", { type: "text/html; charset=utf-8", text: DOOR_HTML }],
  ["/door.js", { type: "text/javascript; charset=utf-8", text: DOOR_JS }],
  ["/door.css", { type: "text/css; charset=utf-8", text: DOOR_CSS }],
]);

/** Method and path, exactly. What both listeners answer. */
const OPERATOR_ROUTES = [
  "POST /api/enroll/options",
  "POST /api/enroll",
  "POST /api/signin/options",
  "POST /api/signin",
  "POST /api/signout",
  "GET /api/waiting",
  "GET /api/approve/challenge",
  "POST /api/approve",
  "GET /api/halt",
  "POST /api/halt",
  "GET /api/halt/challenge",
  "POST /api/resume",
  "GET /api/resume/challenge",
  "GET /api/update",
];
/** Anything else on the door is not found. */
const DOOR_ROUTES: ReadonlySet<string> = new Set([...OPERATOR_ROUTES, "GET /", "GET /door.js", "GET /door.css"]);
/** Anything else on the panel's listener is not found, its page's files and `POST /api/contest/<ref>` aside. */
const PANEL_ROUTES: ReadonlySet<string> = new Set([
  ...OPERATOR_ROUTES,
  "GET /healthz",
  "GET /api/session",
  "GET /api/health",
  "GET /api/ledger",
  "GET /api/inventory",
  "GET /api/agents",
  "GET /api/report",
]);

function first(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

/**
 * The door answers for its own name, and for its own loopback address so the
 * operator's proxy may forward either. A page on another name that resolves
 * to this machine carries that other name here and is refused.
 */
export function doorHostAllowed(hostHeader: string | undefined, door: OperatorDoorConfig, listenPort: number): boolean {
  const raw = (hostHeader ?? "").trim().toLowerCase();
  if (raw === "") return false;
  if (raw === new URL(door.origin).host) return true;
  return raw === `127.0.0.1:${listenPort}` || raw === `localhost:${listenPort}` || raw === `[::1]:${listenPort}`;
}

/** One operator, one name on the device, however many times it enrolls. */
function operatorUserId(sub: string): string {
  return createHash("sha256").update(`verax-operator:${sub}`, "utf8").digest("base64url");
}

function sessionKey(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

function challengeInClientData(clientDataJSON: string): string | null {
  try {
    const parsed: unknown = JSON.parse(Buffer.from(clientDataJSON, "base64url").toString("utf8"));
    if (!parsed || typeof parsed !== "object") return null;
    const challenge = (parsed as { challenge?: unknown }).challenge;
    return typeof challenge === "string" && challenge !== "" ? challenge : null;
  } catch {
    return null;
  }
}

/** What `GET /api/report` was asked for: its three parameters once each and no other, or the refusal. */
function reportAsked(query: URLSearchParams): { from: string; to: string; format: "html" | "json" } | string {
  if ([...query.keys()].sort().join(" ") !== "format from to") return "bad-query";
  const [from, to, format] = [query.get("from")!, query.get("to")!, query.get("format")!];
  if (format !== "html" && format !== "json") return "bad-format";
  return reportWindow(from, to).ok ? { from, to, format } : "bad-window";
}

/** Oldest out first: a Map keeps insertion order. */
function capped<K, V>(map: Map<K, V>, max: number): void {
  while (map.size > max) {
    const oldest = map.keys().next();
    if (oldest.done) return;
    map.delete(oldest.value);
  }
}

export async function openOperatorDoor(opts: {
  door: OperatorDoorConfig;
  stateDir: string;
  services: ReturnType<typeof createBodyServices>;
  now?: () => number;
  /** How long an unauthenticated sign-in body may take to arrive. */
  signinBodyMs?: number;
  /** Test hook. Stands in for the pairing check, to make its write fail. */
  checkPairing?: typeof checkPairing;
  updateCheck?: UpdateCheck;
  /** Opens the panel's listener in place of the door. */
  panel?: {
    inventoryFile: string | null | undefined;
    files: PanelFiles;
    downstream: readonly unknown[];
    /** Asked at every request: the main listener opens after this one. */
    setup: () => SetupShown;
    reports: ReportRunner;
  };
  /** Test hook. What a session may do; every session of this version may do all of it. */
  scopes?: ReadonlySet<string>;
  /** Codes no listener of this body takes any more. See `codeHolds`. */
  uncountable?: Set<string>;
  /** Test hook. Stands in for the `[::1]` socket, to make its bind fail. */
  ipv6Listener?: Parameters<typeof shareIpv6Loopback>[1];
}): Promise<Server> {
  const { door, stateDir, services, panel } = opts;
  const audience: Audience | undefined = panel ? "panel" : undefined;
  // The identity key is read once, and only the panel's listener answers for it.
  let identityKey: KeyObject | null = null;
  if (panel) {
    const identityPath = join(stateDir, PANEL_IDENTITY_FILE);
    try {
      lstatSync(identityPath);
      identityKey = loadPanelIdentityKey(identityPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw new PanelIdentityError(identityPath);
    }
  }
  const routes = panel
    ? new Set([...PANEL_ROUTES, ...(identityKey ? ["POST /api/identity"] : [])])
    : DOOR_ROUTES;
  const updateCheck = opts.updateCheck ?? createUpdateCheck({ env: process.env });
  const now = opts.now ?? (() => Date.now());
  const scopes = opts.scopes ?? SESSION_SCOPES;
  const pairingCheck = opts.checkPairing ?? checkPairing;
  const sessions = new Map<string, Session>();
  const signinBodyMs = opts.signinBodyMs ?? SIGNIN_BODY_MS;
  let signinsInFlight = 0;
  // A challenge is its own expiry and a random part under a MAC this process
  // keys. Nothing is stored when one is handed out, so a caller who asks for
  // a thousand takes nothing from the operator who asked for one. Sign-in and
  // enrolment have a key each: a challenge made for one is not one for the other.
  const signinKey = randomBytes(OPERATOR_DOOR_MAC_KEY_BYTES);
  const enrollKey = randomBytes(OPERATOR_DOOR_MAC_KEY_BYTES);
  const spent = new Map<string, number>();
  const mintChallenge = (key: Buffer): string => {
    const head = Buffer.alloc(24);
    head.writeBigUInt64BE(BigInt(now() + DOOR_CHALLENGE_TTL_MS), 0);
    randomBytes(16).copy(head, 8);
    return Buffer.concat([head, createHmac(OPERATOR_DOOR_MAC_HASH, key).update(head).digest()]).toString("base64url");
  };
  /** When a challenge this door made runs out, or null for one it did not make, one that ran out, or one already used. */
  const challengeExpiry = (key: Buffer, challenge: string): number | null => {
    const bytes = Buffer.from(challenge, "base64url");
    if (bytes.length !== 56 || bytes.toString("base64url") !== challenge) return null;
    const head = bytes.subarray(0, 24);
    const mac = createHmac(OPERATOR_DOOR_MAC_HASH, key).update(head).digest();
    if (!timingSafeEqual(mac, bytes.subarray(24))) return null;
    const expiresAtMs = Number(head.readBigUInt64BE(0));
    if (now() >= expiresAtMs || spent.has(challenge)) return null;
    return expiresAtMs;
  };
  /** Good once. Only a verified answer gets a challenge onto this list, so a stranger cannot fill it. */
  const spend = (challenge: string, expiresAtMs: number): void => {
    for (const [known, until] of spent) if (now() >= until) spent.delete(known);
    spent.set(challenge, expiresAtMs);
  };
  /**
   * A body from a caller who has proved nothing yet: small, few are read at
   * once, and one that dawdles is dropped. Null when the answer has gone out.
   */
  const readUnvouched = async (req: IncomingMessage, res: ServerResponse): Promise<{ value: unknown } | null> => {
    const declared = Number(first(req.headers["content-length"]) ?? "0");
    if (Number.isFinite(declared) && declared > SIGNIN_BODY_BYTES) {
      send(res, 413, { error: "payload-too-large" });
      return null;
    }
    if (signinsInFlight >= MAX_SIGNINS_IN_FLIGHT) {
      send(res, 503, { error: "busy" }, { "retry-after": "5" });
      return null;
    }
    signinsInFlight += 1;
    const dawdling = setTimeout(() => req.destroy(), signinBodyMs);
    let parsed: Awaited<ReturnType<typeof readJsonBody>>;
    try {
      parsed = await readJsonBody(req, SIGNIN_BODY_BYTES);
    } finally {
      clearTimeout(dawdling);
      signinsInFlight -= 1;
    }
    if (!parsed.ok) {
      if ("tooLarge" in parsed) {
        send(res, 413, { error: "payload-too-large" });
        return null;
      }
      send(res, 400, { error: "bad-body" });
      return null;
    }
    return { value: parsed.value };
  };
  // Wrong codes are counted in the pairing file, and that count is the only
  // one. A wrong try that cannot be counted, as on a full disk, ends the code
  // instead: the file is removed, which needs no room, and this body refuses
  // the code for as long as it runs in case the file could not be removed either.
  // It refuses it on both listeners: the body hands them one set.
  const uncountable = opts.uncountable ?? new Set<string>();
  const codeHolds = (code: string): boolean => {
    const open = readPairing(stateDir);
    if (open && uncountable.has(open.hash)) return false;
    try {
      return pairingCheck(stateDir, code, now(), audience).ok;
    } catch (err) {
      process.stderr.write(`verax-door: pairing check: ${terminalText(err instanceof Error ? err.message : "fault")}\n`);
      if (open) uncountable.add(open.hash);
      try {
        rmSync(pairingPath(stateDir), { force: true });
      } catch {
        // The refusal above still stands while this body runs.
      }
      return false;
    }
  };
  // The handlers read the relying party from an environment. The door's is
  // its own origin, whatever the process environment says.
  const rpEnv: NodeJS.ProcessEnv = { VERAX_RP_ID: door.rpID, VERAX_RP_ORIGINS: door.origin };

  const liveSession = (token: string | null): Session | null => {
    if (!token) return null;
    const key = sessionKey(token);
    const row = sessions.get(key);
    if (!row) return null;
    // A credential taken off the machine ends the sessions it opened.
    if (now() >= row.expiresAtMs || !findCredential(stateDir, row.credentialId, audience)) {
      sessions.delete(key);
      return null;
    }
    return row;
  };
  /** Looking a session up never lengthens it. This does, and only while it is still live. */
  const keepAlive = (token: string | null): void => {
    const row = liveSession(token);
    if (row) row.expiresAtMs = Math.min(now() + PANEL_IDLE_MS, row.endsAtMs);
  };

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    trackDoorRequest(server, (async () => {
    try {
      // What the door says names payees and amounts; no cache keeps a copy.
      res.setHeader("cache-control", "no-store");
      // One request to a connection. Many of the door's answers go out before
      // a body is read, or without one being wanted, and a caller who goes on
      // sending after such an answer must not hold the line: Node closes the
      // socket once an answer marked like this has gone out.
      res.setHeader("connection", "close");
      const listenPort = (server.address() as AddressInfo).port;
      if (!doorHostAllowed(first(req.headers.host), door, listenPort)) {
        send(res, 400, { error: "host-not-allowed" });
        return;
      }
      const origin = first(req.headers.origin);
      if (origin !== undefined && origin !== door.origin) {
        send(res, 403, { error: "origin-not-allowed" });
        return;
      }
      // Before the operator check, as the door's page is below. The path is
      // taken as it was sent: one that comes to a file's only once it has
      // been resolved is not found.
      const file = req.method === "GET" ? panel?.files.get((req.url ?? "").split("?", 1)[0]!) : undefined;
      if (file) {
        // A passkey made for localhost works at that name only, and the page's
        // own requests name its origin: opened at the address, it is sent on.
        if (first(req.headers.host)!.trim().toLowerCase() !== new URL(door.origin).host) {
          send(res, 302, { error: "open-at-localhost" }, { location: `${door.origin}${req.url}` });
          return;
        }
        send(res, 200, file.body, { "content-type": file.type, ...PANEL_PAGE_HEADERS });
        return;
      }
      const url = new URL(req.url ?? "/", door.origin);
      const contest = panel !== undefined && req.method === "POST" && url.pathname.startsWith(CONTEST_PATH);
      if (!contest && !routes.has(`${req.method} ${url.pathname}`)) {
        send(res, 404, { error: "not-found" });
        return;
      }
      // A browser names the origin on every POST. One that does not is not the door's page.
      if (req.method === "POST" && origin === undefined) {
        send(res, 403, { error: "origin-required" });
        return;
      }
      if (req.method === "POST" && contentLengthOverLimit(req)) {
        send(res, 413, { error: "payload-too-large" });
        return;
      }
      // Panel only, and all it says to a caller who has not signed in.
      if (url.pathname === "/healthz") {
        send(res, 200, { ok: true });
        return;
      }
      if (url.pathname === "/api/identity" && identityKey) {
        const read = await readUnvouched(req, res);
        if (!read) return;
        const posted = read.value && typeof read.value === "object" && !Array.isArray(read.value) ? (read.value as Record<string, unknown>) : null;
        if (!posted || Object.keys(posted).length !== 1 || !nonceHolds(posted.nonce)) {
          send(res, 400, { error: "bad-nonce" });
          return;
        }
        send(res, 200, { signature: signPanelIdentity(identityKey, posted.nonce, door.origin) });
        return;
      }
      // Before the operator check: the screen that takes a pairing code is this page.
      const asset = PAGE.get(url.pathname);
      if (asset) {
        send(res, 200, asset.text, { "content-type": asset.type, ...PAGE_HEADERS });
        return;
      }
      if (url.pathname === "/api/enroll/options" || url.pathname === "/api/enroll") {
        const read = await readUnvouched(req, res);
        if (!read) return;
        const posted =
          read.value && typeof read.value === "object" ? (read.value as { code?: unknown; response?: unknown }) : {};
        // Nothing is awaited from here to the answer. The count of wrong codes
        // is read and written in one turn, so callers who arrive together
        // still have five tries between them.
        // One answer for no code asked for, a wrong one, one that ran out and
        // one used up: a caller without the code is not told which.
        if (!codeHolds(typeof posted.code === "string" ? posted.code : "")) {
          send(res, 403, { error: "pairing-refused" });
          return;
        }
        if (url.pathname === "/api/enroll/options") {
          send(res, 200, {
            challenge: mintChallenge(enrollKey),
            rp: { id: door.rpID, name: "Verax" },
            user: {
              id: operatorUserId(DEFAULT_OPERATOR_SUB),
              name: DEFAULT_OPERATOR_SUB,
              displayName: DEFAULT_OPERATOR_SUB,
            },
            pubKeyCredParams: COSE_ALGORITHMS.map((alg) => ({ type: "public-key" as const, alg })),
            authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
            attestation: "none",
            excludeCredentials: readCredentials(stateDir, audience).map((row) => ({ id: row.id, type: "public-key" as const })),
            timeout: DOOR_CHALLENGE_TTL_MS,
          });
          return;
        }
        // The caller holds the code, so the reason is theirs to read.
        const refuse = (reason: string): void => send(res, 403, { error: "enroll-refused", reason });
        const registration =
          posted.response && typeof posted.response === "object" ? (posted.response as PostedRegistration) : null;
        const clientData = registration?.response?.clientDataJSON;
        const made = typeof clientData === "string" ? challengeInClientData(clientData) : null;
        const madeUntilMs = made ? challengeExpiry(enrollKey, made) : null;
        if (!registration || !made || madeUntilMs === null) {
          refuse("challenge");
          return;
        }
        const enrolled = verifyRegistration({
          response: registration,
          expectedChallenge: made,
          expectedOrigins: [door.origin],
          rpId: door.rpID,
        });
        if (!enrolled.ok) {
          refuse(enrolled.reason);
          return;
        }
        // A removed passkey is refused here too: enrolling it again would put
        // another key under an id that approvals in the ledger were signed by.
        if (everEnrolled(stateDir, enrolled.credentialId)) {
          refuse("already-enrolled");
          return;
        }
        spend(made, madeUntilMs);
        // The code goes first: if the write after it fails, the operator asks
        // for another code, and no code outlives an enrolment it paid for.
        consumePairing(stateDir);
        saveCredential(stateDir, {
          id: enrolled.credentialId,
          publicKey: enrolled.publicKeyCose,
          counter: enrolled.counter,
          sub: DEFAULT_OPERATOR_SUB,
          ...(audience ? { for: audience } : {}),
        });
        send(res, 200, { enrolled: true, sub: DEFAULT_OPERATOR_SUB });
        return;
      }

      // With no operator enrolled an approval over HTTP needs no signature.
      // That path must not be reachable from here, so past enrolment the door stays shut.
      if (!hasRegisteredOperator(stateDir)) {
        send(res, 403, { error: "no-operator" });
        return;
      }

      if (url.pathname === "/api/signin/options") {
        // Someone enrolled at the other listener has no passkey to offer here.
        if (enrolledElsewhereOnly(stateDir, audience)) {
          send(res, 403, { error: "no-operator" });
          return;
        }
        send(res, 200, {
          challenge: mintChallenge(signinKey),
          rpId: door.rpID,
          allowCredentials: readCredentials(stateDir, audience).map((row) => ({ id: row.id, type: "public-key" as const })),
          userVerification: "required",
          timeout: DOOR_CHALLENGE_TTL_MS,
        });
        return;
      }

      if (url.pathname === "/api/signin") {
        const read = await readUnvouched(req, res);
        if (!read) return;
        const assertion = asAssertion((read.value as { assertion?: unknown } | undefined)?.assertion);
        const challenge = assertion ? challengeInClientData(assertion.response.clientDataJSON) : null;
        const expiresAtMs = challenge ? challengeExpiry(signinKey, challenge) : null;
        const stored = assertion ? findCredential(stateDir, assertion.id, audience) : null;
        if (!assertion || !challenge || expiresAtMs === null || !stored) {
          send(res, 403, { error: "signin-refused" });
          return;
        }
        const verified = verifyAssertion({
          response: assertion,
          expectedChallenge: challenge,
          expectedOrigins: [door.origin],
          rpId: door.rpID,
          publicKeyCose: stored.publicKey,
        });
        if (!verified.ok) {
          send(res, 403, { error: "signin-refused" });
          return;
        }
        spend(challenge, expiresAtMs);
        if (!updateCounter(stateDir, stored.id, verified.counter)) {
          send(res, 403, { error: "cloned-authenticator" });
          return;
        }
        const token = randomBytes(32).toString("base64url");
        const at = now();
        const session: Session = {
          sub: stored.sub,
          credentialId: stored.id,
          expiresAtMs: at + (panel ? PANEL_IDLE_MS : DOOR_SESSION_TTL_MS),
          endsAtMs: at + (panel ? PANEL_SESSION_MS : DOOR_SESSION_TTL_MS),
        };
        sessions.set(sessionKey(token), session);
        capped(sessions, MAX_SESSIONS);
        send(res, 200, {
          token,
          sub: session.sub,
          expiresAtMs: session.expiresAtMs,
          ...(panel ? { endsAtMs: session.endsAtMs } : {}),
        });
        return;
      }

      const token = readBearer(req.headers.authorization);
      const session = liveSession(token);
      if (!session) {
        send(res, 401, { error: "unauthorized" });
        return;
      }

      const operatorRequest: OperatorRequest = {
        req,
        res,
        url,
        stateDir,
        services,
        subject: session.sub,
        scopes,
        refuseStale: async () => {
          if (liveSession(token)) return false;
          send(res, 401, { error: "unauthorized" });
          return true;
        },
        env: rpEnv,
        audience,
        signed: true,
      };

      if (panel) {
        // Being asked how long is left, or asked again by a page nobody is
        // at, is not use. The page says which those are; what does not rest
        // on its word is `endsAtMs`. Nor is an answer that did not go out
        // whole, as when the caller hung up before it: that never finishes.
        if (url.pathname !== "/api/session" && first(req.headers["x-verax-poll"]) !== "1") {
          res.once("finish", () => {
            if (res.statusCode < 400 && !operatorRequest.signatureRefused) keepAlive(token);
          });
        }
        if (url.pathname === "/api/session") {
          send(res, 200, {
            sub: session.sub,
            expiresAtMs: session.expiresAtMs,
            endsAtMs: session.endsAtMs,
            scopes: [...scopes],
          });
          return;
        }
        const auditRequest: AuditRequest = { res, url, stateDir, inventoryFile: panel.inventoryFile, services };
        if (url.pathname === "/api/health") {
          await handleHealth(auditRequest, panel.downstream, panel.setup());
          return;
        }
        if (url.pathname === "/api/inventory") {
          handleInventory(auditRequest);
          return;
        }
        if (url.pathname === "/api/ledger") {
          await handleLedger(auditRequest);
          return;
        }
        if (url.pathname === "/api/agents") {
          await handleAgents(auditRequest);
          return;
        }
        if (contest) {
          await handleContest(auditRequest);
          return;
        }
        if (url.pathname === "/api/report") {
          if (!scopes.has("verax:audit")) {
            send(res, 403, { error: "scope-missing" });
            return;
          }
          const asked = reportAsked(url.searchParams);
          if (typeof asked === "string") {
            send(res, 400, { error: asked });
            return;
          }
          // It may take minutes, so asking for it is use, and not only having it.
          if (first(req.headers["x-verax-poll"]) !== "1") keepAlive(token);
          const over = new AbortController();
          res.once("close", () => over.abort());
          const watch = setInterval(() => {
            if (!liveSession(token)) over.abort();
          }, REPORT_SESSION_MS);
          const made = await panel.reports.run({ stateDir, ...asked }, over.signal).finally(() => clearInterval(watch));
          if (res.destroyed || (await operatorRequest.refuseStale())) return;
          if (!made.ok) {
            if (made.why === "busy" || made.why === "closing") send(res, 503, { error: made.why }, { "retry-after": "5" });
            else if (made.why === "too-slow") send(res, 503, { error: "report-too-slow" });
            else send(res, 500, { error: "report-failed" });
            return;
          }
          const { from, to, format } = asked;
          if (format === "json") send(res, 200, made.body);
          else {
            send(res, 200, made.body, {
              "content-type": "text/html; charset=utf-8",
              "content-disposition": `attachment; filename="verax-report-${from}-to-${to}.html"`,
            });
          }
          return;
        }
      }

      if (url.pathname === "/api/signout") {
        sessions.delete(sessionKey(token!));
        send(res, 200, { ok: true });
        return;
      }

      if (url.pathname === "/api/update") {
        send(res, 200, await updateCheck.ask());
        return;
      }

      if (url.pathname === "/api/waiting") {
        const at = now();
        // A row edited on disk is not listed: what the phone shows is what
        // the signed defer names, and that is what an approval sends.
        const heldBy = await heldOnDisk(stateDir);
        const read = loadApprovalLinesFromDir(stateDir, services.ledger);
        const waiting = read.rows
          .filter((row) => stillWaits(row, at))
          .flatMap((row) => {
            const held = heldBy(row);
            if (held === null) return [];
            const spend = heldSpend(row);
            return [{
              ref: row.ref,
              requestHash: row.requestHash,
              tool: row.subject,
              args: approvalDispatchArgs(row),
              agent: row.brain,
              rule: held.ruleText,
              ...(row.createdAtMs !== undefined ? { createdAtMs: row.createdAtMs } : {}),
              expiresAtMs: row.expiresAtMs,
              // The payee and the amount as `verax approve` prints them at the machine.
              ...(spend ? { spend } : {}),
            }];
          });
        send(res, 200, { waiting, ...(read.unread > 0 ? { unreadLines: read.unread } : {}) });
        return;
      }

      if (url.pathname === "/api/approve/challenge") {
        await handleApproveChallenge(operatorRequest);
        return;
      }
      if (url.pathname === "/api/approve") {
        await handleApprove(operatorRequest);
        return;
      }
      await handleControl(operatorRequest, {
        resuming: url.pathname.startsWith("/api/resume"),
        challenge: url.pathname.endsWith("/challenge"),
      });
    } catch (err) {
      if (res.headersSent) return;
      if (err instanceof TypeError) {
        send(res, 400, { error: "bad-request" });
        return;
      }
      const named = auditFault(err);
      if (named) {
        send(res, named.status, { error: named.error });
        return;
      }
      process.stderr.write(`verax-door: ${terminalText((err instanceof Error ? err.message : "") || "fault")}\n`);
      send(res, 500, { error: "fault" });
    }
    })());
  });
  // An Expect the server does not know never reaches the handler above: Node
  // answers 417 itself and keeps the line. The door gives that answer instead,
  // closed like every other.
  server.on("checkExpectation", (_req: IncomingMessage, res: ServerResponse) => {
    res.setHeader("cache-control", "no-store");
    send(res, 417, { error: "expectation-failed" }, { connection: "close" });
  });
  server.requestTimeout = REQUEST_TIMEOUT_MS;
  server.headersTimeout = HEADERS_TIMEOUT_MS;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(door.bindPort, door.bindHost, () => resolve());
  });
  if (door.bothLoopbacks) {
    try {
      if (!(await shareIpv6Loopback(server, opts.ipv6Listener))) {
        process.stderr.write("verax-door: this host has no IPv6 loopback; the door holds 127.0.0.1 only\n");
      }
    } catch (err) {
      // Someone else holds [::1] on this port. A door on 127.0.0.1 alone would
      // leave a browser that prefers [::1] on their page.
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
      throw err;
    }
  }
  return server;
}
