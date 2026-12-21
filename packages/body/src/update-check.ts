/**
 * Opt-in notice of the newest stable @verax-ai/body on the npm registry.
 * One instance lives for one body process and is shared by the main listener
 * and the operator door. Nothing is asked at start or on a timer: a request
 * leaves only when /api/update is asked and the in-memory cache is empty or
 * stale. The request carries no token, cookie or install id.
 */
import { bodyVersion } from "./body-version.ts";
import { NPM_REGISTRY } from "./npm-registry.ts";

export const VERSION_PATTERN = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;

export const UPDATE_CHECK_URL = `${NPM_REGISTRY}-/package/@verax-ai%2fbody/dist-tags`;

const MAX_BODY_BYTES = 16 * 1024;
const OK_TTL_MS = 24 * 60 * 60 * 1000;
const FAIL_TTL_MS = 60 * 60 * 1000;
const DEFAULT_DEADLINE_MS = 5_000;

export type UpdateFetch = (url: string, init?: RequestInit) => Promise<Response>;

export type UpdateAnswerOff = { enabled: false; installed: string };

export type UpdateAnswerOn = {
  enabled: true;
  installed: string;
  result: "ok" | "unreachable" | "unreadable";
  checkedAt: string;
  latest?: string;
  updateAvailable?: boolean | null;
};

export type UpdateAnswer = UpdateAnswerOff | UpdateAnswerOn;

export type UpdateCheck = {
  ask: () => Promise<UpdateAnswer>;
};

export function updateCheckEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return (env.VERAX_UPDATE_CHECK ?? "").trim() === "1";
}

export function versionParts(value: string): [number, number, number] | null {
  if (!VERSION_PATTERN.test(value)) return null;
  const [major, minor, patch] = value.split(".");
  return [Number(major), Number(minor), Number(patch)];
}

function newerThan(latest: [number, number, number], installed: [number, number, number]): boolean {
  if (latest[0] !== installed[0]) return latest[0] > installed[0];
  if (latest[1] !== installed[1]) return latest[1] > installed[1];
  return latest[2] > installed[2];
}

function ttlMs(result: UpdateAnswerOn["result"]): number {
  return result === "ok" ? OK_TTL_MS : FAIL_TTL_MS;
}

async function cancelResponse(res: Response, reader: ReadableStreamDefaultReader<Uint8Array> | null): Promise<void> {
  try {
    if (reader) await reader.cancel();
    else await res.body?.cancel();
  } catch {
    // The result is already decided; a cancel error does not change it.
  }
}

async function readCapped(res: Response, signal: AbortSignal): Promise<{ ok: true; text: string } | { ok: false; why: "unreadable" | "unreachable" }> {
  const body = res.body;
  if (!body) return { ok: false, why: "unreadable" };
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let seen = 0;
  try {
    for (;;) {
      if (signal.aborted) {
        await cancelResponse(res, reader);
        return { ok: false, why: "unreachable" };
      }
      const step = await reader.read();
      if (step.done) break;
      const chunk = step.value;
      if (!chunk) continue;
      seen += chunk.byteLength;
      if (seen > MAX_BODY_BYTES) {
        await cancelResponse(res, reader);
        return { ok: false, why: "unreadable" };
      }
      chunks.push(chunk);
    }
  } catch {
    await cancelResponse(res, reader);
    return { ok: false, why: signal.aborted ? "unreachable" : "unreachable" };
  }
  const joined = new Uint8Array(seen);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder("utf-8", { fatal: false }).decode(joined) };
}

export function createUpdateCheck(opts: {
  env?: NodeJS.ProcessEnv;
  fetch?: UpdateFetch;
  now?: () => number;
  installed?: () => string;
  deadlineMs?: number;
} = {}): UpdateCheck {
  const env = opts.env ?? process.env;
  const fetchFn = opts.fetch ?? ((url, init) => fetch(url, init));
  const now = opts.now ?? (() => Date.now());
  const installedOf = opts.installed ?? (() => bodyVersion());
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;

  let cache: { at: number; answer: UpdateAnswerOn } | null = null;
  let inflight: Promise<UpdateAnswerOn> | null = null;

  const installed = (): string => {
    try {
      return installedOf();
    } catch {
      return "unknown";
    }
  };

  const finish = (result: UpdateAnswerOn["result"], extra?: { latest: string; updateAvailable: boolean | null }): UpdateAnswerOn => {
    const answer: UpdateAnswerOn = {
      enabled: true,
      installed: installed(),
      result,
      checkedAt: new Date(now()).toISOString(),
    };
    if (result === "ok" && extra) {
      answer.latest = extra.latest;
      answer.updateAvailable = extra.updateAvailable;
    }
    cache = { at: now(), answer };
    return answer;
  };

  const run = async (): Promise<UpdateAnswerOn> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), deadlineMs);
    let arrived: Response | null = null;
    try {
      if (!UPDATE_CHECK_URL.startsWith("https://")) return finish("unreachable");
      let res: Response;
      try {
        res = await fetchFn(UPDATE_CHECK_URL, {
          method: "GET",
          redirect: "error",
          headers: { accept: "application/json" },
          signal: controller.signal,
        });
      } catch {
        return finish("unreachable");
      }
      arrived = res;
      if (res.status !== 200) {
        await cancelResponse(res, null);
        arrived = null;
        return finish("unreachable");
      }
      const read = await readCapped(res, controller.signal);
      arrived = null;
      if (!read.ok) return finish(read.why);
      let parsed: unknown;
      try {
        parsed = JSON.parse(read.text);
      } catch {
        return finish("unreadable");
      }
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return finish("unreadable");
      const latest = (parsed as { latest?: unknown }).latest;
      if (typeof latest !== "string" || versionParts(latest) === null) return finish("unreadable");
      const installedVersion = installed();
      const installedParts = versionParts(installedVersion);
      const latestParts = versionParts(latest)!;
      const updateAvailable = installedParts === null ? null : newerThan(latestParts, installedParts);
      return finish("ok", { latest, updateAvailable });
    } catch {
      if (arrived) await cancelResponse(arrived, null);
      return finish("unreachable");
    } finally {
      clearTimeout(timer);
    }
  };

  return {
    async ask(): Promise<UpdateAnswer> {
      try {
        const version = installed();
        if (!updateCheckEnabled(env)) return { enabled: false, installed: version };
        if (cache && now() - cache.at < ttlMs(cache.answer.result)) {
          return { ...cache.answer, installed: version };
        }
        if (inflight) return inflight;
        inflight = run().finally(() => {
          inflight = null;
        });
        return inflight;
      } catch {
        return {
          enabled: true,
          installed: installed(),
          result: "unreachable",
          checkedAt: new Date(now()).toISOString(),
        };
      }
    },
  };
}
