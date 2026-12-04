/**
 * CycloneDX 1.6 view of one inventory. Every row is a metadata property.
 * A row with a named algorithm is also a cryptographic-asset component.
 * Algorithm properties and the OID come from the one algorithm table.
 * A stored header whose COSE id does not fix the curve omits the classical
 * level that the named algorithm would otherwise carry. A version row and a
 * row without an algorithm stay metadata only.
 */
import { algorithmFact, type AlgorithmFact } from "./crypto-algorithms.ts";
import { cryptoOutputAcceptable, cryptoReportSafe, type CryptoInventoryReport, type CryptoInventoryRow } from "./crypto-inventory.ts";

const SCHEMA = "https://cyclonedx.org/schema/bom-1.6.schema.json";

function assetRow(row: CryptoInventoryRow): boolean {
  if (row.operation === "version") return false;
  if (row.algorithm === null) return false;
  return row.status === "measured" || row.status === "configured" || row.status === "supported";
}

function propertiesFrom(fact: AlgorithmFact): Record<string, unknown> {
  const properties: Record<string, unknown> = { primitive: fact.primitive };
  if (fact.parameterSetIdentifier !== undefined) properties.parameterSetIdentifier = fact.parameterSetIdentifier;
  if (fact.curve !== undefined) properties.curve = fact.curve;
  properties.cryptoFunctions = [...fact.cryptoFunctions];
  if (fact.classicalSecurityLevel !== undefined) properties.classicalSecurityLevel = fact.classicalSecurityLevel;
  if (fact.nistQuantumSecurityLevel !== undefined) properties.nistQuantumSecurityLevel = fact.nistQuantumSecurityLevel;
  return properties;
}

/**
 * COSE -7, -35, and -8 name a scheme. RFC 9864 section 4.2.2 does not fix one
 * curve for -7 or -35, and -8 does not fix Ed25519 or Ed448. A stored header
 * has not been checked against the curve the live verifier would require.
 */
function headerOmitsClassical(row: CryptoInventoryRow): boolean {
  if (row.scope !== "stored-header") return false;
  const id = row.identifier;
  if (!id || id.namespace !== "COSE" || typeof id.value !== "number") return false;
  return id.value === -7 || id.value === -35 || id.value === -8;
}

function factFor(row: CryptoInventoryRow): AlgorithmFact | undefined {
  if (row.algorithm === null) return undefined;
  const fact = algorithmFact(row.algorithm);
  if (!fact || !headerOmitsClassical(row) || fact.classicalSecurityLevel === undefined) return fact;
  const { classicalSecurityLevel: _omitted, ...rest } = fact;
  return rest;
}

function componentFor(row: CryptoInventoryRow): Record<string, unknown> {
  const fact = factFor(row);
  const cryptoProperties: Record<string, unknown> = { assetType: "algorithm" };
  if (fact) {
    cryptoProperties.algorithmProperties = propertiesFrom(fact);
    if (fact.oid !== undefined) cryptoProperties.oid = fact.oid;
  }
  return {
    type: "cryptographic-asset",
    name: row.algorithm,
    "bom-ref": `verax:crypto:${row.id}`,
    cryptoProperties,
    properties: [
      { name: "verax:crypto:row-id", value: row.id },
      { name: "verax:crypto:scope", value: row.scope },
    ],
  };
}

/** CycloneDX JSON 1.6, or null when the report cannot be shown safely. */
export function renderCryptoCbom(report: CryptoInventoryReport): string | null {
  if (!cryptoReportSafe(report)) return null;
  const document = {
    $schema: SCHEMA,
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    metadata: {
      timestamp: report.observedAt,
      properties: [
        { name: "verax:crypto:schemaVersion", value: String(report.schemaVersion) },
        { name: "verax:crypto:observer", value: JSON.stringify(report.observer) },
        ...report.rows.map((row) => ({ name: `verax:crypto:row:${row.id}`, value: JSON.stringify(row) })),
      ],
    },
    components: report.rows.filter(assetRow).map(componentFor),
  };
  const text = `${JSON.stringify(document)}\n`;
  if (!cryptoOutputAcceptable(text)) return null;
  return text;
}
