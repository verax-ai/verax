/**
 * Pure-JS source insertion for proxy decision writers and sealDecision.
 * Never imports typescript; reads the precomputed places JSON beside the maps.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export const DECISION_RUNTIME_EXPR = 'globalThis[Symbol.for("verax.signing.observe.decision")]';

export const EXPECTED_PLACES = Object.freeze({
  approvals: 3,
  "control-sync": 1,
  "operator-removal-sync": 1,
  proxy: 2,
  "revoke-sync": 1,
  "session-taint": 1,
  "take-up": 1,
  "signing-profile": 2,
});

// A file system that ignores case loads `Proxy.js` as `proxy.js`. Elsewhere such
// a file is another one, and the hash refuses it.
const PROXY_MODULE_RE =
  /(?:^|\/)proxy\/(?:(src)\/(approvals|control-sync|operator-removal-sync|proxy|revoke-sync|session-taint|take-up|signing-profile)\.ts|(dist)\/(approvals|control-sync|operator-removal-sync|proxy|revoke-sync|session-taint|take-up|signing-profile)\.js)$/i;

function slash(p) {
  return String(p).replace(/\\/g, "/");
}

function sha256Text(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function matchProxyDecisionModule(filePath) {
  const normalized = slash(filePath);
  const match = PROXY_MODULE_RE.exec(normalized);
  if (!match) return null;
  const layer = match[1] ? "src" : "dist";
  const name = (match[1] ? match[2] : match[4]).toLowerCase();
  const ext = layer === "src" ? "ts" : "js";
  return {
    file: normalized,
    canonicalRel: `packages/proxy/${layer}/${name}.${ext}`,
    name,
    layer,
    expectedPlaces: EXPECTED_PLACES[name],
  };
}

export function loadPlacesTable(placesPath) {
  try {
    return JSON.parse(readFileSync(placesPath, "utf8"));
  } catch {
    return null;
  }
}

/** Whether the places cannot be all of the module's own: one named twice hides another. */
function repeatsPlace(places) {
  const seen = new Set();
  for (const place of places) {
    const keys =
      place.kind === "writer" ? [`site ${place.writerSite}`, `start ${place.buildStart}`, `end ${place.buildEnd}`] : [place.kind];
    for (const key of keys) {
      if (seen.has(key)) return true;
      seen.add(key);
    }
  }
  return false;
}

export function applyProxyDecisionInsertions(filePath, sourceText, placesPath) {
  const matched = matchProxyDecisionModule(filePath);
  if (!matched) return { matched: false };

  const table = loadPlacesTable(placesPath);
  const entry = table?.version === 1 ? table.files?.[matched.canonicalRel] : null;
  if (!entry) {
    return {
      matched: true,
      prepared: false,
      file: matched.file,
      canonicalRel: matched.canonicalRel,
      expectedPlaces: matched.expectedPlaces,
      actualPlaces: 0,
      reason: table ? "entry-missing" : "places-missing",
      source: sourceText,
    };
  }

  const actualSha256 = sha256Text(sourceText);
  if (entry.sha256 !== actualSha256) {
    return {
      matched: true,
      prepared: false,
      file: matched.file,
      canonicalRel: matched.canonicalRel,
      expectedPlaces: matched.expectedPlaces,
      actualPlaces: 0,
      reason: "sha256-mismatch",
      source: sourceText,
    };
  }

  const places = Array.isArray(entry.places) ? entry.places : [];
  if (places.length !== matched.expectedPlaces) {
    return {
      matched: true,
      prepared: false,
      file: matched.file,
      canonicalRel: matched.canonicalRel,
      expectedPlaces: matched.expectedPlaces,
      actualPlaces: places.length,
      reason: "place-count-mismatch",
      source: sourceText,
    };
  }

  const ownSite = `packages/proxy/src/${matched.name}.ts:`;
  const edits = [];
  for (const place of places) {
    if (place.kind === "writer") {
      if (
        typeof place.buildStart !== "number" ||
        typeof place.buildEnd !== "number" ||
        place.buildStart < 0 ||
        place.buildEnd < place.buildStart ||
        place.buildEnd > sourceText.length ||
        typeof place.writerSite !== "string" ||
        !place.writerSite.startsWith(ownSite)
      ) {
        return {
          matched: true,
          prepared: false,
          file: matched.file,
          canonicalRel: matched.canonicalRel,
          expectedPlaces: matched.expectedPlaces,
          actualPlaces: 0,
          reason: "invalid-place",
          source: sourceText,
        };
      }
      edits.push([place.buildStart, `${DECISION_RUNTIME_EXPR}.wrap(`]);
      edits.push([place.buildEnd, `,${JSON.stringify(place.writerSite)})`]);
    } else if (place.kind === "seal-body") {
      if (
        typeof place.bodyOpen !== "number" ||
        typeof place.bodyClose !== "number" ||
        place.bodyOpen < 0 ||
        place.bodyClose < place.bodyOpen ||
        place.bodyClose > sourceText.length ||
        typeof place.entryParam !== "string"
      ) {
        return {
          matched: true,
          prepared: false,
          file: matched.file,
          canonicalRel: matched.canonicalRel,
          expectedPlaces: matched.expectedPlaces,
          actualPlaces: 0,
          reason: "invalid-place",
          source: sourceText,
        };
      }
      edits.push([place.bodyOpen, ` ${DECISION_RUNTIME_EXPR}.enter(${place.entryParam}); try {`]);
      edits.push([place.bodyClose, `} finally { ${DECISION_RUNTIME_EXPR}.leave(); } `]);
    } else if (place.kind === "seal-build-call") {
      if (
        typeof place.callStart !== "number" ||
        typeof place.callEnd !== "number" ||
        place.callStart < 0 ||
        place.callEnd < place.callStart ||
        place.callEnd > sourceText.length
      ) {
        return {
          matched: true,
          prepared: false,
          file: matched.file,
          canonicalRel: matched.canonicalRel,
          expectedPlaces: matched.expectedPlaces,
          actualPlaces: 0,
          reason: "invalid-place",
          source: sourceText,
        };
      }
      edits.push([place.callStart, `${DECISION_RUNTIME_EXPR}.built(`]);
      edits.push([place.callEnd, `)`]);
    } else {
      return {
        matched: true,
        prepared: false,
        file: matched.file,
        canonicalRel: matched.canonicalRel,
        expectedPlaces: matched.expectedPlaces,
        actualPlaces: 0,
        reason: "unknown-place-kind",
        source: sourceText,
      };
    }
  }

  if (repeatsPlace(places)) {
    return {
      matched: true,
      prepared: false,
      file: matched.file,
      canonicalRel: matched.canonicalRel,
      expectedPlaces: matched.expectedPlaces,
      actualPlaces: places.length,
      reason: "place-repeated",
      source: sourceText,
    };
  }

  edits.sort((a, b) => b[0] - a[0]);
  let transformed = sourceText;
  for (const [pos, add] of edits) {
    if (add.includes("\n") || add.includes("\r")) {
      return {
        matched: true,
        prepared: false,
        file: matched.file,
        canonicalRel: matched.canonicalRel,
        expectedPlaces: matched.expectedPlaces,
        actualPlaces: 0,
        reason: "multiline-insertion",
        source: sourceText,
      };
    }
    transformed = transformed.slice(0, pos) + add + transformed.slice(pos);
  }

  return {
    matched: true,
    prepared: true,
    file: matched.file,
    canonicalRel: matched.canonicalRel,
    expectedPlaces: matched.expectedPlaces,
    actualPlaces: places.length,
    reason: null,
    source: transformed,
  };
}
