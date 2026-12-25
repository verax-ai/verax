/** One of the operator's listeners as a browser at it sees it, and signing in there. Shared by the panel's tests. */
import { strict as assert } from "node:assert";
import { request } from "node:http";

import { isoBase64URL } from "@simplewebauthn/server/helpers";

import type { SetupShown } from "../packages/body/src/audit-handlers.ts";
import { readOperatorPanel, type OperatorDoorConfig } from "../packages/body/src/config.ts";
import { saveCredential } from "../packages/body/src/operator-credentials.ts";
import { V4 } from "./loopback-ports.ts";
import { assertWithSoftwarePasskey, type SoftwarePasskey } from "./software-passkey.ts";

export const panelAt = (port: number): OperatorDoorConfig => {
  const read = readOperatorPanel({ VERAX_OPERATOR_PANEL_PORT: String(port) }, { mainPort: 0, door: null });
  assert.ok(read.ok && read.value);
  return read.value;
};

/** What a body that no setup command made says of its setup. */
export const NO_SETUP: SetupShown = { mode: null, connect: { mcpUrl: null, tokenFile: null } };

/** One listener as a browser sees it: where it is, and the name its passkeys answer to. The main listener has no such name, and no page. */
export type Seat = { port: number; origin: string; rpID: string };
export type Answer = { status: number; body: Record<string, unknown>; location?: string };
export type Sent = { token?: string; body?: unknown; origin?: string | null; host?: string; headers?: Record<string, string> };

export function call(seat: Seat, method: string, path: string, opts: Sent = {}): Promise<Answer> {
  const text = opts.body === undefined ? "" : JSON.stringify(opts.body);
  const origin = opts.origin === undefined ? (method === "GET" || seat.rpID === "" ? null : seat.origin) : opts.origin;
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: V4,
        port: seat.port,
        method,
        path,
        headers: {
          host: opts.host ?? new URL(seat.origin).host,
          ...(origin === null ? {} : { origin }),
          ...(opts.token ? { authorization: `Bearer ${opts.token}` } : {}),
          ...(text === "" ? {} : { "content-type": "application/json", "content-length": Buffer.byteLength(text) }),
          ...opts.headers,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          const { location } = res.headers;
          resolve({
            status: res.statusCode ?? 0,
            body: raw.startsWith("{") ? (JSON.parse(raw) as Record<string, unknown>) : { raw },
            ...(location === undefined ? {} : { location }),
          });
        });
      },
    );
    req.once("error", reject);
    req.end(text);
  });
}

export const refusal = (answer: Answer): [number, unknown] => [answer.status, answer.body.error];

/** An answer from `passkey` that is right for this listener in everything but whose passkey it is. */
export const answerFor = (seat: Seat, passkey: SoftwarePasskey, challenge: unknown) =>
  assertWithSoftwarePasskey(passkey, { challenge: challenge as string, rpID: seat.rpID, origin: seat.origin });

export async function signIn(seat: Seat, passkey: SoftwarePasskey): Promise<Answer> {
  const options = await call(seat, "POST", "/api/signin/options");
  if (options.status !== 200) return options;
  return call(seat, "POST", "/api/signin", { body: { assertion: answerFor(seat, passkey, options.body.challenge) } });
}

export async function session(seat: Seat, passkey: SoftwarePasskey): Promise<string> {
  const signed = await signIn(seat, passkey);
  assert.equal(signed.status, 200, JSON.stringify(signed.body));
  return signed.body.token as string;
}

export function save(stateDir: string, passkey: SoftwarePasskey, audience?: "panel"): void {
  assert.ok(
    saveCredential(stateDir, {
      id: passkey.id,
      publicKey: isoBase64URL.fromBuffer(passkey.publicKeyCose.slice()),
      counter: 0,
      sub: "operator-1",
      ...(audience ? { for: audience } : {}),
    }),
  );
}
