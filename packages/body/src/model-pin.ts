import { createHash, randomUUID } from "node:crypto";
import { createReadStream, chmodSync, mkdirSync, readFileSync, statSync, writeFileSync, appendFileSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { canonical } from "@cedulon/core";
import { parseInventory, type Inventory, type InventoryModel } from "@verax-ai/inventory";
import { sha256Canonical } from "@verax-ai/proxy";
import { escapeOperatorLine } from "./downstream-pin.ts";

/**
 * `verax model pin` hashes one brain's weights file, shows the digest, the
 * size and the path with the same escapes as `verax downstream pin`, and
 * writes a content-addressed manifest beside the roster only after the
 * operator types yes. The roster is not edited.
 *
 * A pinned local file is hashed when Verax starts and again when its size
 * or modification time changes. A decision does not hash the file while
 * both are unchanged. A mismatch is the finding `model-weights-changed:<brain>`
 * and an incident, and that brain's decisions are refused until the operator
 * pins again. That is the same fail-closed shape as `downstream-definition-changed`:
 * a named error, and the changed thing is not treated as the pinned thing.
 * The refusal is that brain's signed deny. A mismatch already present at
 * start throws, so listen does not open, the way a changed downstream tool
 * stops attach.
 *
 * A hosted model has no weights file. The pin records the identifier only.
 * Verax cannot measure a hosted model.
 */

const PIN_RE = /^sha256:([0-9a-f]{64})$/;
const SHA_RE = /^[0-9a-f]{64}$/;
const POINTER = "model-inventory.path";

export type ModelPinIO = {
  out: (s: string) => void;
  ask: () => Promise<string>;
};

export type ModelView = {
  id: string;
  digest: string | null;
  source: "measured" | "declared";
  refusal: string | null;
};

type WeightsPin = { path: string; size: number; sha256: string };

type ModelManifest = {
  v: 1;
  brain: string;
  model: string;
  weights: WeightsPin | null;
  measured: boolean;
};

type FileCache = { size: number; mtimeMs: number; digest: string };

function say(out: (s: string) => void, text: string): void {
  out(text.endsWith("\n") ? text : `${text}\n`);
}

function errorText(err: unknown): string {
  return err instanceof Error && err.message !== "" ? err.message : "model-pin-failed";
}

/** SHA-256 of the file's bytes, streamed so a multi-gigabyte file is not held in memory. */
export async function hashWeightsFile(file: string): Promise<string> {
  const hash = createHash("sha256");
  await new Promise<void>((resolve, reject) => {
    const stream = createReadStream(file);
    stream.on("error", reject);
    stream.on("data", (chunk) => {
      hash.update(chunk);
    });
    stream.on("end", () => resolve());
  });
  return hash.digest("hex");
}

function resolvedWeights(inventoryFile: string, declared: string): string {
  return isAbsolute(declared) ? declared : join(dirname(inventoryFile), declared);
}

function readRoster(inventoryFile: string): Inventory | null {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(inventoryFile, "utf8")) as unknown;
  } catch {
    return null;
  }
  const parsed = parseInventory(raw);
  return parsed.ok ? parsed.value : null;
}

function manifestPath(inventoryFile: string, digest: string): string {
  return join(dirname(inventoryFile), "models", `${digest}.json`);
}

function readManifest(inventoryFile: string, pin: string): { ok: true; manifest: ModelManifest; digest: string } | { ok: false } {
  const digest = PIN_RE.exec(pin)?.[1];
  if (digest === undefined) return { ok: false };
  let bytes: Buffer;
  try {
    bytes = readFileSync(manifestPath(inventoryFile, digest));
  } catch {
    return { ok: false };
  }
  if (createHash("sha256").update(bytes).digest("hex") !== digest) return { ok: false };
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString("utf8")) as unknown;
  } catch {
    return { ok: false };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return { ok: false };
  const rec = parsed as Record<string, unknown>;
  if (rec.v !== 1 || typeof rec.brain !== "string" || typeof rec.model !== "string" || typeof rec.measured !== "boolean") {
    return { ok: false };
  }
  if (rec.weights === null) {
    return {
      ok: true,
      digest,
      manifest: { v: 1, brain: rec.brain, model: rec.model, weights: null, measured: rec.measured },
    };
  }
  if (typeof rec.weights !== "object" || rec.weights === null || Array.isArray(rec.weights)) return { ok: false };
  const weights = rec.weights as Record<string, unknown>;
  if (typeof weights.path !== "string" || weights.path === "") return { ok: false };
  if (typeof weights.size !== "number" || !Number.isFinite(weights.size) || weights.size < 0) return { ok: false };
  if (typeof weights.sha256 !== "string" || !SHA_RE.test(weights.sha256)) return { ok: false };
  return {
    ok: true,
    digest,
    manifest: {
      v: 1,
      brain: rec.brain,
      model: rec.model,
      measured: rec.measured,
      weights: { path: weights.path, size: weights.size, sha256: weights.sha256 },
    },
  };
}

function writeManifest(inventoryFile: string, manifest: ModelManifest): { ok: true; digest: string } | { ok: false; reason: string } {
  const bytes = canonical(manifest);
  const digest = sha256Canonical(manifest);
  const folder = join(dirname(inventoryFile), "models");
  const dest = join(folder, `${digest}.json`);
  mkdirSync(folder, { recursive: true, mode: 0o755 });
  chmodSync(folder, 0o755);
  try {
    writeFileSync(dest, bytes, { encoding: "utf8", flag: "wx", mode: 0o644 });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") return { ok: false, reason: errorText(err) };
    let existing: Buffer;
    try {
      existing = readFileSync(dest);
    } catch (readErr) {
      return { ok: false, reason: errorText(readErr) };
    }
    if (!existing.equals(Buffer.from(bytes, "utf8"))) {
      return { ok: false, reason: `model-manifest-conflict:${digest}` };
    }
  }
  chmodSync(dest, 0o644);
  return { ok: true, digest };
}

export async function runModelPin(
  input: { file: string; brain: string },
  io: ModelPinIO,
): Promise<number> {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(input.file, "utf8")) as unknown;
  } catch (err) {
    say(io.out, escapeOperatorLine(errorText(err)));
    return 1;
  }
  const parsed = parseInventory(raw);
  if (!parsed.ok) {
    say(io.out, escapeOperatorLine(parsed.reason));
    return 1;
  }
  const agent = parsed.value.agents.find((item) => item.id === input.brain);
  if (agent === undefined) {
    say(io.out, escapeOperatorLine(`no brain with id ${input.brain}`));
    return 1;
  }
  if (agent.model === undefined) {
    say(io.out, escapeOperatorLine(`brain ${input.brain} has no model declaration`));
    return 1;
  }
  say(io.out, escapeOperatorLine(`model ${agent.model.id}`));
  const local = agent.model.weights;
  let weights: WeightsPin | null = null;
  if (local === undefined) {
    say(io.out, "Verax cannot measure a hosted model.");
  } else {
    const path = resolvedWeights(input.file, local);
    say(io.out, escapeOperatorLine(`path ${local}`));
    let digest: string;
    let size: number;
    try {
      const before = statSync(path);
      if (!before.isFile()) {
        say(io.out, escapeOperatorLine(`weights file is not a file: ${local}`));
        return 1;
      }
      digest = await hashWeightsFile(path);
      size = statSync(path).size;
    } catch (err) {
      say(io.out, escapeOperatorLine(errorText(err)));
      return 1;
    }
    weights = { path: local, size, sha256: digest };
    say(io.out, `size ${size}`);
    say(io.out, `sha256 ${digest}`);
    if (agent.model.pin !== undefined) {
      const named = readManifest(input.file, agent.model.pin);
      if (!named.ok || named.manifest.weights === null) {
        say(io.out, escapeOperatorLine("named pin could not be read"));
      } else if (named.manifest.weights.sha256 === digest) {
        say(io.out, escapeOperatorLine(`listed weights match sha256:${digest}`));
      } else {
        say(io.out, escapeOperatorLine(`listed weights differ from sha256:${named.manifest.weights.sha256}`));
      }
    }
  }
  let answer: string;
  try {
    answer = await io.ask();
  } catch (err) {
    say(io.out, escapeOperatorLine(errorText(err)));
    return 1;
  }
  if (answer !== "yes") return 1;
  const manifest: ModelManifest = {
    v: 1,
    brain: agent.id,
    model: agent.model.id,
    weights,
    measured: weights !== null,
  };
  let written: { ok: true; digest: string } | { ok: false; reason: string };
  try {
    written = writeManifest(input.file, manifest);
  } catch (err) {
    say(io.out, escapeOperatorLine(errorText(err)));
    return 1;
  }
  if (!written.ok) {
    say(io.out, escapeOperatorLine(written.reason));
    return 1;
  }
  say(io.out, `"pin": "sha256:${written.digest}"`);
  return 0;
}

export type ModelGate = {
  /** Hash pinned local files. A mismatch throws the named finding after the incident is written. */
  assertStart(): Promise<void>;
  identity(brain: string): Promise<ModelView | null>;
};

export function createModelGate(opts: {
  inventoryFile: string;
  stateDir: string;
  now?: () => number;
  hashFile?: (file: string) => Promise<string>;
}): ModelGate {
  const now = opts.now ?? (() => Date.now());
  const hashFile = opts.hashFile ?? hashWeightsFile;
  const cache = new Map<string, FileCache>();
  const noted = new Set<string>();
  let force = false;
  let roster: Inventory | null | undefined;

  function loadRoster(): Inventory | null {
    const doc = readRoster(opts.inventoryFile);
    if (doc) roster = doc;
    else if (roster === undefined) roster = null;
    return roster ?? null;
  }

  function writePointer(): void {
    if (opts.inventoryFile.includes("\n") || opts.inventoryFile.includes("\r")) return;
    mkdirSync(opts.stateDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(opts.stateDir, POINTER), `${opts.inventoryFile}\n`, { encoding: "utf8", mode: 0o600 });
  }

  function note(brain: string, code: string, pinned: string, got: string): void {
    const key = `${brain}\0${code}\0${pinned}\0${got}`;
    if (noted.has(key)) return;
    noted.add(key);
    const atMs = now();
    mkdirSync(opts.stateDir, { recursive: true, mode: 0o700 });
    appendFileSync(join(opts.stateDir, "model-findings.jsonl"), `${JSON.stringify({ code, brain, atMs })}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    const eventId = randomUUID();
    const incident = {
      v: 1,
      purpose: "verax.incident.v1",
      eventId,
      observedAt: atMs,
      triggerCode: code.startsWith("model-pin-invalid:") ? "model-pin-invalid" : "model-weights-changed",
      brain,
      scopeKind: "brain",
      enforcementState: "refused",
      finding: code,
    };
    const dir = join(opts.stateDir, "model-incidents");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(join(dir, `${eventId}.json`), `${JSON.stringify(incident)}\n`, { encoding: "utf8", mode: 0o600 });
  }

  async function currentDigest(resolved: string): Promise<string> {
    const before = statSync(resolved);
    if (!before.isFile()) throw new Error("not-file");
    const hit = cache.get(resolved);
    if (!force && hit && hit.size === before.size && hit.mtimeMs === before.mtimeMs) return hit.digest;
    const digest = await hashFile(resolved);
    const after = statSync(resolved);
    if (after.size !== before.size || after.mtimeMs !== before.mtimeMs || !after.isFile()) {
      const again = await hashFile(resolved);
      const final = statSync(resolved);
      cache.set(resolved, { size: final.size, mtimeMs: final.mtimeMs, digest: again });
      return again;
    }
    cache.set(resolved, { size: before.size, mtimeMs: before.mtimeMs, digest });
    return digest;
  }

  function declaredView(model: InventoryModel): ModelView {
    return { id: model.id, digest: null, source: "declared", refusal: null };
  }

  async function identity(brain: string): Promise<ModelView | null> {
    const doc = loadRoster();
    if (!doc) return null;
    const agent = doc.agents.find((item) => item.id === brain);
    if (agent?.model === undefined) return null;
    const model = agent.model;
    if (model.pin === undefined) return declaredView(model);
    const loaded = readManifest(opts.inventoryFile, model.pin);
    const invalid = `model-pin-invalid:${brain}`;
    if (!loaded.ok || loaded.manifest.brain !== brain || loaded.manifest.model !== model.id) {
      note(brain, invalid, "pin", "invalid");
      return { id: model.id, digest: null, source: "declared", refusal: invalid };
    }
    if (model.weights === undefined) {
      if (loaded.manifest.measured !== false || loaded.manifest.weights !== null) {
        note(brain, invalid, "pin", "shape");
        return { id: model.id, digest: null, source: "declared", refusal: invalid };
      }
      return declaredView(model);
    }
    const pinned = loaded.manifest.weights;
    if (loaded.manifest.measured !== true || pinned === null || pinned.path !== model.weights) {
      note(brain, invalid, "pin", "shape");
      return { id: model.id, digest: null, source: "declared", refusal: invalid };
    }
    const changed = `model-weights-changed:${brain}`;
    let measured: string;
    try {
      measured = await currentDigest(resolvedWeights(opts.inventoryFile, model.weights));
    } catch {
      note(brain, changed, pinned.sha256, "unreadable");
      return { id: model.id, digest: pinned.sha256, source: "measured", refusal: changed };
    }
    if (measured !== pinned.sha256) {
      note(brain, changed, pinned.sha256, measured);
      return { id: model.id, digest: pinned.sha256, source: "measured", refusal: changed };
    }
    return { id: model.id, digest: measured, source: "measured", refusal: null };
  }

  return {
    async assertStart(): Promise<void> {
      writePointer();
      force = true;
      try {
        const doc = loadRoster();
        if (!doc) return;
        const findings: string[] = [];
        for (const agent of doc.agents) {
          if (agent.model?.pin === undefined) continue;
          const view = await identity(agent.id);
          if (view?.refusal) findings.push(view.refusal);
        }
        if (findings.length > 0) throw new Error(findings[0]);
      } finally {
        force = false;
      }
    },
    identity,
  };
}

/** A process that has the state directory and not the body's gate. No file means no declared model. */
export function modelIdentityFromState(
  stateDir: string,
  env: NodeJS.ProcessEnv = process.env,
): ModelGate["identity"] | undefined {
  const fromEnv = env.VERAX_INVENTORY_FILE?.trim() ?? "";
  let inventoryFile = fromEnv;
  if (inventoryFile === "") {
    try {
      inventoryFile = readFileSync(join(stateDir, POINTER), "utf8").replace(/\r?\n$/, "");
    } catch {
      return undefined;
    }
  }
  if (inventoryFile === "" || inventoryFile.includes("\n") || inventoryFile.includes("\r")) return undefined;
  const gate = createModelGate({ inventoryFile, stateDir });
  return (brain) => gate.identity(brain);
}
