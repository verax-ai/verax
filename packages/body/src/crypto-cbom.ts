/**
 * CycloneDX 1.6 view of one inventory. Every row is a metadata property.
 * A row with a named algorithm is also a cryptographic-asset component.
 * Algorithm properties and the OID come from the one algorithm table.
 * A version row and a row without an algorithm stay metadata only.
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
  properties.cryptoFunctions = [...fact.cryptoFunctions];
  if (fact.classicalSecurityLevel !== undefined) properties.classicalSecurityLevel = fact.classicalSecurityLevel;
  if (fact.nistQuantumSecurityLevel !== undefined) properties.nistQuantumSecurityLevel = fact.nistQuantumSecurityLevel;
  return properties;
}

function componentFor(row: CryptoInventoryRow): Record<string, unknown> {
  const fact = row.algorithm === null ? undefined : algorithmFact(row.algorithm);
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
