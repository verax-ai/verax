import { createHash, randomUUID } from "node:crypto";
import { createReadStream, chmodSync, mkdirSync, readFileSync, readdirSync, renameSync, statSync, writeFileSync, appendFileSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { canonical } from "@cedulon/core";
import { parseInventory, type Inventory, type InventoryModel } from "@verax-ai/inventory";
import { sha256Canonical } from "@verax-ai/proxy";
import { escapeOperatorLine } from "./downstream-pin.ts";
import { raiseModelIncident } from "./model-incident.ts";

/**
 * `verax model pin` hashes one brain's weights file, shows the digest, the
 * size and the path with the same escapes as `verax downstream pin`, and
 * writes a content-addressed manifest beside the roster only after the
 * operator types yes. The roster is not edited.
 *
 * A pinned local file is hashed when Verax starts and again when its file
 * identity, size or timestamps change. A mismatch is the finding `model-weights-changed:<brain>`
 * and a signed `verax.model-incident.v1` envelope. That purpose is not
 * `verax.incident.v1`: the body does not halt, and other brains keep running.
 * The envelope uses the record key. When an alarm webhook is configured, the
 * same envelope is posted through the alarm outbox before a bad start returns.
 * The refusal is that brain's signed deny. A mismatch already present at
 * start throws, so listen does not open, the way a changed downstream tool
 * stops attach.
 *
 * A missing roster file is no declaration. A roster file that exists and
 * cannot be read, is not JSON, or does not parse — including another brain's
 * `state` — stops start with `model-roster-invalid` only when model pinning
 * is in use: a content-addressed manifest is present in the `models/`
 * directory beside the roster, or this process's last good read had a brain
 * that declared a model. Otherwise the break is absence, with its reason,
 * and the inventory door still serves null plus that reason. While running,
 * the same break refuses only the brains that declared a model in the last
 * good read or have a persisted refusal. A fresh approval process can also
 * identify a brain by its last verified pin. A missing roster has no new
 * declaration and does not clear a persisted refusal.
 *
 * A hosted model has no weights file. The pin records the identifier only.
 * Verax cannot measure a hosted model.
 */

const PIN_RE = /^sha256:([0-9a-f]{64})$/;
const SHA_RE = /^[0-9a-f]{64}$/;
const MANIFEST_FILE = /^[0-9a-f]{64}\.json$/;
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
  expectedDigest?: string;
};

type WeightsPin = { path: string; size: number; sha256: string };

type ModelManifest = {
  v: 1;
  brain: string;
  model: string;
  weights: WeightsPin | null;
  measured: boolean;
  approval?: { id: string; atMs: number };
};

type WeightsStat = Pick<ReturnType<typeof statSync>, "size" | "mtimeMs" | "ctimeMs" | "dev" | "ino">;
type FileCache = { stat: WeightsStat; digest: string };
type RefusedModel = ModelView & { refusal: string };
type PinState = {
  trustedPin?: string;
  refusal?: { pin: string; atMs: number; view: RefusedModel };
};

// The CLI and the gate use the same wall-clock scale, with sub-millisecond
// precision so an immediate approval can still follow a refusal.
function pinTimeMs(): number {
  return performance.timeOrigin + performance.now();
}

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

function weightsStat(file: string): WeightsStat {
  const stat = statSync(file);
  if (!stat.isFile()) throw new Error("weights file is not a file");
  return stat;
}

function sameWeightsStat(before: WeightsStat, after: WeightsStat): boolean {
  return before.size === after.size && before.mtimeMs === after.mtimeMs && before.ctimeMs === after.ctimeMs &&
    before.dev === after.dev && before.ino === after.ino;
}

async function stableWeights(file: string, hash: (file: string) => Promise<string>): Promise<FileCache> {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const before = weightsStat(file);
    const digest = await hash(file);
    const after = weightsStat(file);
    if (sameWeightsStat(before, after)) return { stat: after, digest };
  }
  throw new Error("weights file changed during hashing");
}

function resolvedWeights(inventoryFile: string, declared: string): string {
  return isAbsolute(declared) ? declared : join(dirname(inventoryFile), declared);
}

type RosterRead =
  | { status: "missing" }
  | { status: "invalid"; reason: string }
  | { status: "ok"; value: Inventory };

/** A missing file is no declaration. Anything else that cannot be parsed is invalid. */
function readRoster(inventoryFile: string): RosterRead {
  let text: string;
  try {
    text = readFileSync(inventoryFile, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { status: "missing" };
    return { status: "invalid", reason: "unreadable" };
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text) as unknown;
  } catch {
    return { status: "invalid", reason: "json" };
  }
  const parsed = parseInventory(raw);
  if (!parsed.ok) return { status: "invalid", reason: parsed.reason };
  return { status: "ok", value: parsed.value };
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
  const manifest: ModelManifest = { v: 1, brain: rec.brain, model: rec.model, weights: null, measured: rec.measured };
  if (rec.approval !== undefined) {
    if (typeof rec.approval !== "object" || rec.approval === null) return { ok: false };
    const { id, atMs } = rec.approval as { id?: unknown; atMs?: unknown };
    if (typeof id !== "string" || id === "" || typeof atMs !== "number" || !Number.isFinite(atMs)) return { ok: false };
    manifest.approval = { id, atMs };
  }
  if (rec.weights === null) return { ok: true, digest, manifest };
  if (typeof rec.weights !== "object" || rec.weights === null || Array.isArray(rec.weights)) return { ok: false };
  const weights = rec.weights as Record<string, unknown>;
  if (typeof weights.path !== "string" || weights.path === "") return { ok: false };
  if (typeof weights.size !== "number" || !Number.isFinite(weights.size) || weights.size < 0) return { ok: false };
  if (typeof weights.sha256 !== "string" || !SHA_RE.test(weights.sha256)) return { ok: false };
  manifest.weights = { path: weights.path, size: weights.size, sha256: weights.sha256 };
  return { ok: true, digest, manifest };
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
      const measured = await stableWeights(path, hashWeightsFile);
      digest = measured.digest;
      size = measured.stat.size;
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
    approval: { id: randomUUID(), atMs: pinTimeMs() },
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
  publicKeyPem?: string;
  privateKeyPem?: string;
  alarmWebhookUrl?: string;
}): ModelGate {
  const now = opts.now ?? (() => Date.now());
  const hashFile = opts.hashFile ?? hashWeightsFile;
  const cache = new Map<string, FileCache>();
  const noted = new Set<string>();
  let declaredModels = new Set<string>();
  // Empty `declaredModels` is both "no good read yet" and "a good read with
  // no model". The flag is the first of those. A start that found no roster
  // is not a fresh gate: while running it refuses nobody new.
  let noGoodReadYet = true;
  let force = false;

  function loadRoster(): RosterRead {
    return readRoster(opts.inventoryFile);
  }

  /** Brain ids that carried a `model` on the last document that parsed. */
  function remember(value: Inventory): void {
    const next = new Set<string>();
    for (const agent of value.agents) {
      if (agent.model !== undefined) next.add(agent.id);
    }
    declaredModels = next;
    noGoodReadYet = false;
  }

  /** `verax model pin` writes `models/<sha256>.json` beside the roster. */
  function manifestOnDisk(): boolean {
    let entries: { isFile(): boolean; name: string }[];
    try {
      entries = readdirSync(join(dirname(opts.inventoryFile), "models"), { withFileTypes: true });
    } catch {
      return false;
    }
    return entries.some((entry) => entry.isFile() && MANIFEST_FILE.test(entry.name));
  }

  /** Brains named by a manifest in `models/`. A fresh gate has no last good read. */
  function manifestBrains(): Set<string> {
    const brains = new Set<string>();
    let entries: { isFile(): boolean; name: string }[];
    try {
      entries = readdirSync(join(dirname(opts.inventoryFile), "models"), { withFileTypes: true });
    } catch {
      return brains;
    }
    const folder = join(dirname(opts.inventoryFile), "models");
    for (const entry of entries) {
      if (!entry.isFile() || !MANIFEST_FILE.test(entry.name)) continue;
      try {
        const parsed = JSON.parse(readFileSync(join(folder, entry.name), "utf8")) as { brain?: unknown };
        if (typeof parsed.brain === "string" && parsed.brain !== "") brains.add(parsed.brain);
      } catch {
        // An unreadable manifest names nobody.
      }
    }
    return brains;
  }

  function writePointer(): void {
    if (opts.inventoryFile.includes("\n") || opts.inventoryFile.includes("\r")) return;
    mkdirSync(opts.stateDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(opts.stateDir, POINTER), `${opts.inventoryFile}\n`, { encoding: "utf8", mode: 0o600 });
  }

  function pinStatePath(brain: string): string {
    const key = createHash("sha256").update(brain).digest("hex");
    return join(opts.stateDir, "model-pin-state", `${key}.json`);
  }

  function readPinState(brain: string): PinState {
    try {
      return JSON.parse(readFileSync(pinStatePath(brain), "utf8")) as PinState;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return {};
      throw err;
    }
  }

  function writePinState(brain: string, state: PinState): void {
    const path = pinStatePath(brain);
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const tmp = `${path}.${randomUUID()}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(state)}\n`, { flag: "wx", mode: 0o600 });
    renameSync(tmp, path);
  }

  async function note(brain: string, code: string, pinned: string, measured: string | null): Promise<void> {
    const key = `${brain}\0${code}\0${pinned}\0${measured ?? ""}`;
    if (noted.has(key)) return;
    noted.add(key);
    const atMs = now();
    try {
      mkdirSync(opts.stateDir, { recursive: true, mode: 0o700 });
      appendFileSync(join(opts.stateDir, "model-findings.jsonl"), `${JSON.stringify({ code, brain, atMs })}\n`, {
        encoding: "utf8",
        mode: 0o600,
      });
    } catch (err) {
      const text = err instanceof Error && err.message !== "" ? err.message : "model-finding-failed";
      process.stderr.write(`verax: model-incident: ${text.replace(/[\r\n]+/g, " ").slice(0, 300)}\n`);
    }
    try {
      await raiseModelIncident({
        stateDir: opts.stateDir,
        brain,
        code,
        pinned,
        measured,
        now: atMs,
        ...(opts.publicKeyPem ? { publicKeyPem: opts.publicKeyPem } : {}),
        ...(opts.privateKeyPem ? { privateKeyPem: opts.privateKeyPem } : {}),
        ...(opts.alarmWebhookUrl ? { alarmWebhookUrl: opts.alarmWebhookUrl } : {}),
      });
    } catch (err) {
      const text = err instanceof Error && err.message !== "" ? err.message : "model-incident-failed";
      process.stderr.write(`verax: model-incident: ${text.replace(/[\r\n]+/g, " ").slice(0, 300)}\n`);
    }
  }

  async function currentDigest(resolved: string): Promise<string> {
    const before = weightsStat(resolved);
    const hit = cache.get(resolved);
    if (!force && hit && sameWeightsStat(hit.stat, before)) return hit.digest;
    cache.delete(resolved);
    const measured = await stableWeights(resolved, hashFile);
    cache.set(resolved, measured);
    return measured.digest;
  }

  function declaredView(model: InventoryModel): ModelView {
    return { id: model.id, digest: null, source: "declared", refusal: null };
  }

  function rosterRefusal(reason: string): string {
    return `model-roster-invalid:${reason}`;
  }

  async function refusePin(brain: string, pin: string, view: RefusedModel): Promise<ModelView> {
    const state = readPinState(brain);
    if (state.refusal?.pin !== pin) {
      writePinState(brain, { ...state, refusal: { pin, atMs: pinTimeMs(), view } });
    }
    await note(brain, view.refusal, view.expectedDigest ?? "pin", view.digest);
    return view;
  }

  function verifiedPin(brain: string, pin: string, manifest: ModelManifest, view: ModelView): ModelView {
    const state = readPinState(brain);
    if (state.refusal && (state.refusal.pin === pin || (manifest.approval?.atMs ?? 0) <= state.refusal.atMs)) {
      const expectedDigest = manifest.weights?.sha256;
      return { ...view, refusal: state.refusal.view.refusal, ...(expectedDigest ? { expectedDigest } : {}) };
    }
    if (state.trustedPin !== pin || state.refusal) writePinState(brain, { trustedPin: pin });
    return view;
  }

  async function identity(brain: string): Promise<ModelView | null> {
    const doc = loadRoster();
    const state = readPinState(brain);
    if (doc.status === "missing") return state.refusal?.view ?? null;
    if (doc.status === "invalid") {
      const pinnedHere = state.refusal || declaredModels.has(brain) ||
        (noGoodReadYet && (state.trustedPin !== undefined || manifestBrains().has(brain)));
      if (!pinnedHere) return null;
      return { id: brain, digest: null, source: "declared", refusal: rosterRefusal(doc.reason) };
    }
    remember(doc.value);
    const agent = doc.value.agents.find((item) => item.id === brain);
    if (agent?.model === undefined) return state.refusal?.view ?? null;
    const model = agent.model;
    if (model.pin === undefined) return state.refusal?.view ?? declaredView(model);
    const loaded = readManifest(opts.inventoryFile, model.pin);
    const invalid = `model-pin-invalid:${brain}`;
    const invalidView = { ...declaredView(model), refusal: invalid };
    if (!loaded.ok || loaded.manifest.brain !== brain || loaded.manifest.model !== model.id) {
      return refusePin(brain, model.pin, invalidView);
    }
    if (model.weights === undefined) {
      if (loaded.manifest.measured !== false || loaded.manifest.weights !== null) {
        return refusePin(brain, model.pin, invalidView);
      }
      return verifiedPin(brain, model.pin, loaded.manifest, declaredView(model));
    }
    const pinned = loaded.manifest.weights;
    if (loaded.manifest.measured !== true || pinned === null || pinned.path !== model.weights) {
      return refusePin(brain, model.pin, invalidView);
    }
    const changed = `model-weights-changed:${brain}`;
    let measured: string;
    try {
      measured = await currentDigest(resolvedWeights(opts.inventoryFile, model.weights));
    } catch {
      return refusePin(brain, model.pin, { ...declaredView(model), expectedDigest: pinned.sha256, refusal: changed });
    }
    if (measured !== pinned.sha256) {
      return refusePin(brain, model.pin, { id: model.id, digest: measured, source: "measured", expectedDigest: pinned.sha256, refusal: changed });
    }
    return verifiedPin(brain, model.pin, loaded.manifest, { id: model.id, digest: measured, source: "measured", refusal: null });
  }

  return {
    async assertStart(): Promise<void> {
      writePointer();
      force = true;
      try {
        const doc = loadRoster();
        if (doc.status === "missing") {
          noGoodReadYet = false;
          return;
        }
        if (doc.status === "invalid") {
          if (declaredModels.size > 0 || manifestOnDisk()) throw new Error(rosterRefusal(doc.reason));
          noGoodReadYet = false;
          return;
        }
        remember(doc.value);
        const findings: string[] = [];
        for (const agent of doc.value.agents) {
          if (agent.model?.pin === undefined && !readPinState(agent.id).refusal) continue;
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
  const alarmWebhookUrl = env.VERAX_ALARM_WEBHOOK_URL?.trim() ?? "";
  const gate = createModelGate({
    inventoryFile,
    stateDir,
    ...(alarmWebhookUrl !== "" ? { alarmWebhookUrl } : {}),
  });
  return (brain) => gate.identity(brain);
}
