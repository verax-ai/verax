import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { classifySignedBytes } from "./signing-observe-classify.ts";
import type { DecisionWriterAnswer, Observation } from "./signing-observe-capture.ts";
import { ensureObserveMaps } from "./signing-observe-maps.ts";
import {
  isSealDecisionSite,
  normalizePreparedKey,
  ownerKindOf,
  repoRootFrom,
  resolveOwner,
  siteKey,
  type ObservedSite,
  type OwnerKind,
  type PreparedModuleMap,
} from "./signing-observe-site.ts";

const ROOT = repoRootFrom(import.meta.url);

export type ModuleLoadRow = {
  kind: "module-load";
  pid: number;
  threadId?: number;
  file: string;
  canonicalRel: string;
  prepared: boolean;
  expectedPlaces: number;
  actualPlaces: number;
  reason: string | null;
  node?: string;
};

export type BuildOutsideSealRow = {
  kind: "decision-build-outside-seal";
  writer: string;
  declared: boolean;
  pid: number;
  threadId?: number;
  node?: string;
};

export type ObserveRunMeta = {
  moduleLoads: ModuleLoadRow[];
  buildOutsideSeal: BuildOutsideSealRow[];
};

const META_BY_OBSERVATIONS = new WeakMap<readonly Observation[], ObserveRunMeta>();

export function observeMetaOf(observations: readonly Observation[]): ObserveRunMeta | null {
  return META_BY_OBSERVATIONS.get(observations) ?? null;
}

type RawObservation = Partial<Observation> & {
  stack?: string;
  asyncStack?: string;
  bytesBase64?: string;
  decisionWriter?: DecisionWriterAnswer | null;
  pid?: number;
};

/** Each thread loads modules and writes files of its own: `<pid>.<thread>.`. */
function writerFromFilename(name: string): { pid?: number; threadId?: number } {
  const match = /^(\d+)\.(\d+)\./.exec(name);
  return match ? { pid: Number(match[1]), threadId: Number(match[2]) } : {};
}

export function observedThread(row: { pid?: number; threadId?: number }): string {
  return `${row.pid ?? 0}.${row.threadId ?? 0}`;
}

function ownerFromRaw(
  raw: RawObservation,
  preparedFiles?: PreparedModuleMap,
): {
  owner: ObservedSite | null;
  ownerKind: OwnerKind;
  frames: ObservedSite[];
  distUnmapped: Observation["distUnmapped"];
} {
  const subtle = raw.primitive?.startsWith("subtle.") === true;
  const asyncResolved = subtle && raw.asyncStack ? resolveOwner(ROOT, raw.asyncStack, preparedFiles) : null;
  const syncResolved = resolveOwner(ROOT, raw.stack, preparedFiles);
  // The async record names the repository call into the dependency. It wins
  // over the synchronous continuation stack even when that stack has an owner.
  const chosen = asyncResolved ?? syncResolved;
  const frames = chosen.frames;
  return {
    owner: chosen.owner,
    ownerKind: chosen.kind,
    frames,
    distUnmapped: chosen.distUnmapped ?? syncResolved.distUnmapped,
  };
}

function enrich(raw: RawObservation, preparedFiles?: PreparedModuleMap): Observation {
  const resolved =
    raw.owner !== undefined && raw.ownerKind && raw.frames
      ? {
          owner: raw.owner,
          ownerKind: raw.ownerKind,
          frames: raw.frames,
          distUnmapped: raw.distUnmapped ?? null,
        }
      : ownerFromRaw(raw, preparedFiles);
  const site = resolved.owner;
  const callers = resolved.frames.filter((frame) => !site || siteKey(frame) !== siteKey(site));
  const bytes = raw.bytesBase64 ? Buffer.from(raw.bytesBase64, "base64") : Buffer.alloc(0);
  const classified =
    raw.recordType !== undefined && raw.classifyHow
      ? { recordType: raw.recordType, how: raw.classifyHow, reason: raw.classifyReason ?? null }
      : classifySignedBytes(bytes, { site, callers });
  const kind = raw.kind ?? "sign";
  const baseOwnerKind = resolved.ownerKind ?? (site ? ownerKindOf(site.path) : "unknown");
  let ownerKind: OwnerKind = baseOwnerKind;
  let product = baseOwnerKind === "product";
  let decisionWriter: DecisionWriterAnswer | null = raw.decisionWriter ?? null;

  if (kind === "sign" && isSealDecisionSite(resolved.owner)) {
    if (raw.decisionWriter?.kind === "product") {
      decisionWriter = raw.decisionWriter;
      ownerKind = "product";
      product = true;
    } else if (raw.decisionWriter?.kind === "fixture") {
      decisionWriter = raw.decisionWriter;
      ownerKind = "fixture";
      product = false;
    } else {
      decisionWriter = { kind: "unknown", reason: "decision-writer-unknown" };
      ownerKind = "product";
      product = false;
    }
  }

  return {
    kind,
    primitive: raw.primitive ?? "crypto.sign",
    algorithm: raw.algorithm ?? "unknown",
    messageDigest: raw.messageDigest ?? "",
    signatureDigest: raw.signatureDigest ?? null,
    ok: raw.ok ?? null,
    site,
    owner: resolved.owner,
    ownerKind,
    callers,
    frames: resolved.frames,
    product,
    recordType: classified.recordType,
    bytesRecordType: classified.recordType,
    classifyHow: classified.how,
    classifyReason: classified.reason,
    distUnmapped: resolved.distUnmapped ?? null,
    decisionWriter,
    pid: raw.pid,
    threadId: raw.threadId,
    node: raw.node ?? process.version,
  };
}

export function readObserveRun(dir: string): {
  observations: Observation[];
  moduleLoads: ModuleLoadRow[];
  buildOutsideSeal: BuildOutsideSealRow[];
} {
  try {
    ensureObserveMaps(ROOT);
  } catch {
    // Mapping failures surface as dist-position-unmapped when a dist frame is seen.
  }
  let entries: string[] = [];
  try {
    entries = readdirSync(dir);
  } catch {
    const empty: Observation[] = [];
    const meta: ObserveRunMeta = { moduleLoads: [], buildOutsideSeal: [] };
    META_BY_OBSERVATIONS.set(empty, meta);
    return { observations: empty, moduleLoads: [], buildOutsideSeal: [] };
  }

  const moduleLoads: ModuleLoadRow[] = [];
  const buildOutsideSeal: BuildOutsideSealRow[] = [];
  const rawObs: RawObservation[] = [];

  const metaNames = entries.filter((name) => name.endsWith(".meta.ndjson")).sort();
  for (const name of metaNames) {
    const file = writerFromFilename(name);
    const text = readFileSync(join(dir, name), "utf8");
    for (const line of text.split(/\r?\n/)) {
      if (line.trim() === "") continue;
      const parsed = JSON.parse(line) as { kind?: string; pid?: number };
      if (parsed.kind === "module-load") {
        const row = parsed as ModuleLoadRow;
        moduleLoads.push({ ...file, ...row });
      } else if (parsed.kind === "decision-build-outside-seal") {
        const row = parsed as BuildOutsideSealRow;
        buildOutsideSeal.push({ ...file, ...row });
      }
    }
  }

  const jsonlNames = entries.filter((name) => name.endsWith(".jsonl")).sort();
  for (const name of jsonlNames) {
    const file = writerFromFilename(name);
    const text = readFileSync(join(dir, name), "utf8");
    for (const line of text.split(/\r?\n/)) {
      if (line.trim() === "") continue;
      const parsed = JSON.parse(line) as Record<string, unknown> & { kind?: string; pid?: number };
      if (parsed.kind === "module-load") {
        const row = parsed as unknown as ModuleLoadRow;
        moduleLoads.push({ ...file, ...row });
      } else if (parsed.kind === "decision-build-outside-seal") {
        const row = parsed as unknown as BuildOutsideSealRow;
        buildOutsideSeal.push({ ...file, ...row });
      } else {
        rawObs.push({ ...file, ...(parsed as RawObservation) });
      }
    }
  }

  const preparedByThread = new Map<string, Map<string, string>>();
  const preparedAll = new Map<string, string>();
  for (const load of moduleLoads) {
    if (!load.prepared) continue;
    const key = normalizePreparedKey(load.file);
    preparedAll.set(key, load.canonicalRel);
    const thread = observedThread(load);
    const own = preparedByThread.get(thread) ?? new Map<string, string>();
    own.set(key, load.canonicalRel);
    preparedByThread.set(thread, own);
  }

  const observations: Observation[] = [];
  for (const raw of rawObs) {
    const prepared = preparedByThread.get(observedThread(raw)) ?? preparedAll;
    observations.push(enrich(raw, prepared.size > 0 ? prepared : undefined));
  }

  META_BY_OBSERVATIONS.set(observations, { moduleLoads, buildOutsideSeal });
  return { observations, moduleLoads, buildOutsideSeal };
}

export function readObservations(dir: string): Observation[] {
  return readObserveRun(dir).observations;
}

export function observationsRoot(): string {
  return join(dirname(fileURLToPath(import.meta.url)), "..");
}
