/**
 * The agent's token of a setup in a person's own account ends one day, and
 * nobody is there to issue another. So the body's own start does it: with the
 * same key, for the same agent, for as long as the last one was good. A token
 * that was taken back is not given again this way.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { decodeJwt, importJWK, importPKCS8, jwtVerify, type JWK } from "jose";

import { writeFileAtomic } from "./atomic-write.ts";
import { INIT_LOCAL_JOSE_ALG, LOCAL_AGENT, signLocalAgentToken } from "./init-local.ts";
import { restrictToOwnerWin32 } from "./install.ts";
import type { LocalSetup } from "./local-state.ts";
import { revocationRefusal } from "./revoke.ts";

const WEEK_S = 7 * 24 * 60 * 60;

export type TokenCare =
  | { did: "kept" }
  | { did: "renewed"; untilMs: number }
  /** Not a token this setup's key made for its agent. It is left as it is. */
  | { did: "unknown" }
  | { did: "revoked" | "revocation-unreadable" };

export async function careForToken(setup: LocalSetup, nowMs: number = Date.now()): Promise<TokenCare> {
  const issuer = dirname(setup.tokenFile);
  const audience = `http://127.0.0.1:${setup.port}`;
  let kid: string;
  let jti: string;
  let iat: number;
  let exp: number;
  try {
    const token = readFileSync(setup.tokenFile, "utf8").trim();
    const { keys } = JSON.parse(readFileSync(join(issuer, "jwks.json"), "utf8")) as { keys: JWK[] };
    const key = await importJWK(keys[0]!, INIT_LOCAL_JOSE_ALG);
    // Whether it has ended is asked below. Here it is read at the time it was made.
    const made = new Date((decodeJwt(token).iat ?? 0) * 1000);
    const { payload, protectedHeader } = await jwtVerify(token, key, {
      algorithms: [INIT_LOCAL_JOSE_ALG],
      issuer: LOCAL_AGENT.issuer,
      subject: LOCAL_AGENT.subject,
      audience,
      requiredClaims: ["iat", "exp", "jti"],
      currentDate: made,
    });
    if (protectedHeader.kid === undefined || protectedHeader.kid !== keys[0]!.kid || payload.scope !== LOCAL_AGENT.scope) {
      return { did: "unknown" };
    }
    ({ kid, jti, iat, exp } = { kid: protectedHeader.kid, jti: payload.jti!, iat: payload.iat!, exp: payload.exp! });
  } catch {
    return { did: "unknown" };
  }
  const refusal = revocationRefusal(setup.dir, jti);
  if (refusal !== null) return { did: refusal };
  const now = Math.floor(nowMs / 1000);
  const lasts = exp - iat;
  if (exp - now >= Math.min(WEEK_S, lasts / 2)) return { did: "kept" };
  const own = await importPKCS8(readFileSync(join(issuer, "key.pem"), "utf8"), INIT_LOCAL_JOSE_ALG);
  const next = await signLocalAgentToken(own, kid, audience, now, lasts);
  writeFileAtomic(setup.tokenFile, next, (tmp) => {
    if (process.platform === "win32") restrictToOwnerWin32(tmp);
  });
  return { did: "renewed", untilMs: (now + lasts) * 1000 };
}
