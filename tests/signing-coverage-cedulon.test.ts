import { strict as assert } from "node:assert";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { checkCedulonInventory, listCedulonSignAndIssueExports, notASignerReason } from "./signing-coverage-cedulon.ts";
import { findSigningCalls } from "./signing-coverage-scan.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function writeFixture(files: Record<string, string>): string {
  const dir = mkdtempSync(join(root, "tests", ".signing-cov-"));
  for (const [rel, text] of Object.entries(files)) {
    const path = join(dir, rel);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  return dir;
}

describe("cedulon signer inventory", () => {
  it("fails when a fixture package adds a sign export that the reviewed inventory does not list", () => {
    const dir = writeFixture({
      "node_modules/@cedulon/fixture-sign/package.json": `${JSON.stringify({ name: "@cedulon/fixture-sign", version: "0.0.0", type: "module", types: "./dist/index.d.ts" }, null, 2)}\n`,
      "node_modules/@cedulon/fixture-sign/dist/index.d.ts": `export declare function signFixtureRecord(): Uint8Array;\n`,
    });
    try {
      const result = checkCedulonInventory(dir);
      assert.equal(result.ok, false);
      assert.ok(result.failures.some((item) => item.includes("signFixtureRecord") || item.includes("fixture-sign")));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("matches the reviewed Cedulon inventory pinned to the installed versions", () => {
    const result = checkCedulonInventory(root);
    assert.equal(result.ok, true, result.failures.join("\n"));
  });

  it("recognises every installed @cedulon sign/issue export or names it as not a signer", () => {
    const exports = listCedulonSignAndIssueExports(root);
    assert.ok(exports.length > 0, "no @cedulon sign/issue exports found");
    const missed: string[] = [];
    for (const entry of exports) {
      const reason = notASignerReason(entry);
      if (reason) {
        assert.match(reason, /^[a-z0-9]+(?:-[a-z0-9]+)*$/);
        continue;
      }
      const dir = writeFixture({
        "packages/proxy/src/cedulon-export.ts": `import { ${entry.exportName} } from "${entry.packageName}";\nexport function probe(): unknown {\n  return ${entry.exportName}();\n}\n`,
      });
      try {
        const sites = findSigningCalls(dir);
        if (!sites.some((site) => site.callee === entry.exportName || site.function === "probe")) {
          missed.push(`${entry.packageName}:${entry.exportName}`);
        }
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
    assert.deepEqual(missed, []);
  });
});
