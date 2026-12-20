import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { classifySignedBytes } from "./signing-observe-classify.ts";
import type { Observation } from "./signing-observe-capture.ts";
import { ensureObserveMaps } from "./signing-observe-maps.ts";
import {
  ownerKindOf,
  repoRootFrom,
  resolveOwner,
  siteKey,
  type ObservedSite,
  type OwnerKind,
} from "./signing-observe-site.ts";

const ROOT = repoRootFrom(import.meta.url);

type RawObservation = Partial<Observation> & {
  stack?: string;
  asyncStack?: string;
  bytesBase64?: string;
};

function ownerFromRaw(raw: RawObservation): {
  owner: ObservedSite | null;
  ownerKind: OwnerKind;
  frames: ObservedSite[];
  distUnmapped: Observation["distUnmapped"];
} {
  const subtle = raw.primitive?.startsWith("subtle.") === true;
  const asyncResolved = subtle && raw.asyncStack ? resolveOwner(ROOT, raw.asyncStack) : null;
  const syncResolved = resolveOwner(ROOT, raw.stack);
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

function enrich(raw: RawObservation): Observation {
  const resolved =
    raw.owner !== undefined && raw.ownerKind && raw.frames
      ? {
          owner: raw.owner,
          ownerKind: raw.ownerKind,
          frames: raw.frames,
          distUnmapped: raw.distUnmapped ?? null,
        }
      : ownerFromRaw(raw);
  const site = resolved.owner;
  const callers = resolved.frames.filter((frame) => !site || siteKey(frame) !== siteKey(site));
  const bytes = raw.bytesBase64 ? Buffer.from(raw.bytesBase64, "base64") : Buffer.alloc(0);
  const classified =
    raw.recordType !== undefined && raw.classifyHow
      ? { recordType: raw.recordType, how: raw.classifyHow, reason: raw.classifyReason ?? null }
      : classifySignedBytes(bytes, { site, callers });
  return {
    kind: raw.kind ?? "sign",
    primitive: raw.primitive ?? "crypto.sign",
    algorithm: raw.algorithm ?? "unknown",
    messageDigest: raw.messageDigest ?? "",
    signatureDigest: raw.signatureDigest ?? null,
    ok: raw.ok ?? null,
    site,
    owner: resolved.owner,
    ownerKind: resolved.ownerKind ?? (site ? ownerKindOf(site.path) : "unknown"),
    callers,
    frames: resolved.frames,
    product: resolved.ownerKind === "product",
    recordType: classified.recordType,
    bytesRecordType: classified.recordType,
    classifyHow: classified.how,
    classifyReason: classified.reason,
    distUnmapped: resolved.distUnmapped ?? null,
    node: raw.node ?? process.version,
  };
}

export function readObservations(dir: string): Observation[] {
  try {
    ensureObserveMaps(ROOT);
  } catch {
    // Mapping failures surface as dist-position-unmapped when a dist frame is seen.
  }
  let names: string[] = [];
  try {
    names = readdirSync(dir).filter((name) => name.endsWith(".jsonl"));
  } catch {
    return [];
  }
  const out: Observation[] = [];
  for (const name of names.sort()) {
    const text = readFileSync(join(dir, name), "utf8");
    for (const line of text.split(/\r?\n/)) {
      if (line.trim() === "") continue;
      out.push(enrich(JSON.parse(line) as RawObservation));
    }
  }
  return out;
}

export function observationsRoot(): string {
  return join(dirname(fileURLToPath(import.meta.url)), "..");
}
