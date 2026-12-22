import { mkdirSync, openSync, writeSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { threadId } from "node:worker_threads";

import { applyProxyDecisionInsertions } from "./signing-observe-insert.mjs";

const state = {
  enableProxyLoad: false,
  placesPath: "",
  startedDir: "",
  startedRun: "",
  port: null,
};

const observeFds = new Map();

function observeDirs() {
  const dir = process.env.VERAX_SIGNING_OBSERVE_DIR || state.startedDir;
  if (!dir) return [];
  const dirs = [dir];
  const run = process.env.VERAX_SIGNING_OBSERVE_RUN_DIR || state.startedRun;
  if (run && run !== dir) dirs.push(run);
  return dirs;
}

function recordMetaRow(row) {
  const line = `${JSON.stringify(row)}\n`;
  for (const dir of observeDirs()) {
    const file = join(dir, `${process.pid}.${threadId}.meta.ndjson`);
    let fd = observeFds.get(file);
    if (fd === undefined) {
      mkdirSync(dir, { recursive: true });
      fd = openSync(file, "a");
      observeFds.set(file, fd);
    }
    writeSync(fd, line);
  }
}

export function initialize(data) {
  if (!data || typeof data !== "object") return;
  state.enableProxyLoad = data.enableProxyLoad === true;
  state.placesPath = typeof data.placesPath === "string" ? data.placesPath : "";
  state.startedDir = typeof data.startedDir === "string" ? data.startedDir : "";
  state.startedRun = typeof data.startedRun === "string" ? data.startedRun : "";
  state.port = data.port ?? null;
  if (state.port && typeof state.port.unref === "function") state.port.unref();
}

export async function resolve(specifier, context, nextResolve) {
  const parent = String(context.parentURL ?? "");
  if (specifier === "jose" && !parent.includes("signing-observe-jose")) {
    return { url: new URL("./signing-observe-jose.mjs", import.meta.url).href, shortCircuit: true };
  }
  return nextResolve(specifier, context);
}

export async function load(url, context, nextLoad) {
  const res = await nextLoad(url, context);
  if (!state.enableProxyLoad || res.source == null || !url.startsWith("file:")) return res;
  const filePath = fileURLToPath(url);
  const text = typeof res.source === "string" ? res.source : Buffer.from(res.source).toString("utf8");
  const applied = applyProxyDecisionInsertions(filePath, text, state.placesPath);
  if (!applied.matched) return res;
  const row = {
    kind: "module-load",
    pid: process.pid,
    threadId,
    file: applied.file,
    canonicalRel: applied.canonicalRel,
    prepared: applied.prepared,
    expectedPlaces: applied.expectedPlaces,
    actualPlaces: applied.actualPlaces,
    reason: applied.reason,
    node: process.version,
  };
  recordMetaRow(row);
  if (state.port) state.port.postMessage(row);
  if (!applied.prepared) return res;
  return { ...res, source: applied.source };
}
