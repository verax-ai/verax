/**
 * The operator panel's page travels in the body's package and the panel's
 * listener serves it. What these tests hold still: the list the build writes
 * is the files it wrote, a request gets a file of that list or nothing, a page
 * that is not the one that was built stops the start, and a browser runs every
 * tab of it under the headers it is sent with.
 */
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { panelDist, PanelFilesError, readPanelFiles } from "../packages/body/src/panel-files.ts";
import { listen, operatorDoorOf, operatorPanelOf } from "../packages/body/src/server.ts";
import { readOperatorPanel, type BodyConfig } from "../packages/body/src/config.ts";
import { addPanelToSbom, checkSbomRefs } from "../scripts/sbom.ts";
import { killStragglers, launchBrowser } from "../scripts/test-preview.ts";
import { bind, freePort, LOOPBACKS, release, V4 } from "./loopback-ports.ts";
import { approvePolicyFile, AUDIENCE, ISSUER } from "./operator-door-fixture.ts";

after(killStragglers);

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = panelDist();
type List = {
  version: string;
  sha256: string;
  files: Record<string, { file: string; type: string; sha256: string }>;
  bundled: { name: string; version: string; license: string }[];
};
const listIn = (dir: string): List => JSON.parse(readFileSync(join(dir, "panel.json"), "utf8")) as List;
const bodyVersion = (JSON.parse(readFileSync(join(root, "packages", "body", "package.json"), "utf8")) as { version: string }).version;
const sha256 = (bytes: Buffer): string => createHash("sha256").update(bytes).digest("hex");

const temp = (name: string): string => mkdtempSync(join(tmpdir(), `verax-panel-page-${name}-`));
const drop = (dir: string): void => rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });

// `ignore-scripts=true` in the user's npm settings skips prepack, which builds the page.
it("packages are packed with their page built now, whatever npm is set to", () => {
  for (const name of ["offline-bundle", "pack-smoke", "sbom"]) {
    const calls = [...readFileSync(join(root, "scripts", `${name}.ts`), "utf8").matchAll(/\[\s*"pack",[^\]]*\]/g)].map(([call]) => call);
    const packing = calls.filter((call) => !call.includes("--dry-run"));
    assert.equal(packing.length, 1, name);
    assert.ok(packing[0]!.includes('"--ignore-scripts=false"'), name);
  }
});

async function openPanel(over: { stateDir: string; port: number | null; panelDist?: string; door?: boolean }) {
  const read = over.port === null ? null : readOperatorPanel({ VERAX_OPERATOR_PANEL_PORT: String(over.port) }, { mainPort: 0, door: null });
  assert.ok(read === null || read.ok);
  const config: BodyConfig = {
    issuer: ISSUER,
    jwksUrl: `${ISSUER}/jwks.json`,
    audience: AUDIENCE,
    stateDir: over.stateDir,
    bindHost: V4,
    bindPort: 0,
    policyFile: approvePolicyFile(over.stateDir),
    tlsTerminated: false,
    operatorDoor: over.door ? { origin: "https://door.example.test", rpID: "door.example.test", bindHost: V4, bindPort: 0 } : null,
    operatorPanel: read?.ok ? read.value : null,
  };
  const server = await listen(config, over.panelDist ? { panelDist: over.panelDist } : undefined);
  const portOf = (listener: typeof server | null): number => (listener ? (listener.address() as AddressInfo).port : 0);
  return {
    main: portOf(server),
    panel: portOf(operatorPanelOf(server)),
    door: portOf(operatorDoorOf(server)),
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

type Answer = { status: number; headers: Record<string, string | string[] | undefined>; body: Buffer };
/** The path goes out as it is written here: nothing resolves it first. */
function ask(port: number, path: string, opts: { method?: string; host?: string; origin?: string } = {}): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: V4,
        port,
        path,
        method: opts.method ?? "GET",
        headers: { host: opts.host ?? `localhost:${port}`, ...(opts.origin ? { origin: opts.origin } : {}) },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) }));
      },
    );
    req.once("error", reject);
    req.end();
  });
}

describe("the panel's page", () => {
  it("G1 the list is the files that were built, for this version, with what the page is made of", () => {
    const list = listIn(dist);
    const built = readdirSync(join(dist, "panel"), { recursive: true, withFileTypes: true })
      .filter((entry) => !entry.isDirectory())
      .map((entry) => relative(join(dist, "panel"), join(entry.parentPath, entry.name)).split(sep).join("/"));
    assert.deepEqual(Object.values(list.files).map((row) => row.file).sort(), built.sort());
    for (const [path, row] of Object.entries(list.files)) {
      assert.equal(path, row.file === "index.html" ? "/" : `/${row.file}`);
      assert.equal(row.sha256, sha256(readFileSync(join(dist, "panel", row.file))), row.file);
    }
    assert.equal(list.version, bodyVersion);
    const script = Object.values(list.files).find((row) => row.file.endsWith(".js"))!;
    assert.ok(readFileSync(join(dist, "panel", script.file), "utf8").includes(bodyVersion), "the page says which version it is");
    assert.deepEqual(list.bundled.map((row) => row.name).sort(), ["@simplewebauthn/browser", "react", "react-dom", "scheduler"]);
    const licenses = readFileSync(join(dist, "panel", "THIRD-PARTY-LICENSES.md"), "utf8");
    for (const row of list.bundled) {
      const installed = JSON.parse(readFileSync(join(root, "node_modules", ...row.name.split("/"), "package.json"), "utf8")) as { version: string; license: string };
      assert.deepEqual([row.version, row.license], [installed.version, installed.license], row.name);
      assert.ok(licenses.includes(`## ${row.name} ${row.version} (${row.license})\n`), row.name);
    }
    assert.match(licenses, /Permission is hereby granted/);
    assert.ok(Object.keys(list.files).some((path) => path.endsWith("/OFL-DM-Sans.txt")));
    assert.ok(Object.keys(list.files).some((path) => path.endsWith("/OFL-Manrope.txt")));
  });

  it("G2 the build takes nothing from the environment it runs in", () => {
    const out = temp("build");
    try {
      const built = spawnSync(process.execPath, [join(root, "scripts", "build-panel.mjs"), out], {
        cwd: out,
        encoding: "utf8",
        env: { ...process.env, NODE_ENV: "development", VITE_VERAX_ISSUER: "https://someone.example.test", VITE_VERAX_BUILD: "mine" },
      });
      assert.equal(built.status, 0, built.stderr);
      assert.deepEqual(listIn(out), listIn(dist));
    } finally {
      drop(out);
    }
  });

  it("G2b the build refuses a public directory with a link in it, or a file nobody named", () => {
    const copy = temp("public");
    const page = join(copy, "apps", "panel", "public");
    const build = (): string => {
      const ran = spawnSync(process.execPath, [join(copy, "scripts", "build-panel.mjs")], { encoding: "utf8" });
      assert.notEqual(ran.status, 0);
      return ran.stderr;
    };
    try {
      for (const path of ["scripts/build-panel.mjs", "packages/body/package.json", "apps/panel/package.json"]) cpSync(join(root, path), join(copy, path));
      cpSync(join(root, "apps", "panel", "public"), page, { recursive: true });
      // As it is, the copy gets as far as looking for Vite, which it does not have.
      assert.match(build(), /Cannot find module 'vite'/);

      writeFileSync(join(page, "black-box", "notes.txt"), "mine");
      assert.match(build(), /apps\/panel\/public\/black-box\/notes\.txt is not a file the page is known to need/);
      rmSync(join(page, "black-box", "notes.txt"));

      renameSync(join(page, "black-box", "verax-mark-glow.webp"), join(copy, "mark.webp"));
      assert.match(build(), /apps\/panel\/public has no black-box\/verax-mark-glow\.webp/);
      // The name alone does not do: a link under it is refused too.
      mkdirSync(join(copy, "elsewhere"));
      symlinkSync(join(copy, "elsewhere"), join(page, "black-box", "verax-mark-glow.webp"), "junction");
      assert.match(build(), /apps\/panel\/public\/black-box\/verax-mark-glow\.webp is not a file the page is known to need/);
      rmSync(join(page, "black-box", "verax-mark-glow.webp"));
      renameSync(join(copy, "mark.webp"), join(page, "black-box", "verax-mark-glow.webp"));

      // A junction needs no privilege on Windows; elsewhere the kind is not read.
      const outside = join(copy, "outside");
      mkdirSync(outside);
      renameSync(join(page, "black-box", "fonts"), join(outside, "fonts"));
      symlinkSync(join(outside, "fonts"), join(page, "black-box", "fonts"), "junction");
      assert.match(build(), /apps\/panel\/public\/black-box\/fonts is not a file the page is known to need/);
      renameSync(page, join(outside, "public"));
      symlinkSync(join(outside, "public"), page, "junction");
      assert.match(build(), /apps\/panel\/public is not a directory/);
    } finally {
      drop(copy);
    }
  });

  it("G9 the page has the panel's own sign-in in it and nothing of the development page's", () => {
    const list = listIn(dist);
    const text = Object.values(list.files).filter((row) => /\.(js|html|css)$/.test(row.file)).map((row) => readFileSync(join(dist, "panel", row.file), "utf8")).join("\n");
    for (const own of ["/api/signin/options", "/api/enroll", "/api/health", "x-verax-poll"]) assert.ok(text.includes(own), own);
    for (const dev of ["/authorize", "/token", "oauth-protected-resource", "code_challenge", "verax-panel", "8790", "reconcile-report", "/healthz"]) {
      assert.equal(text.includes(dev), false, dev);
    }
  });

  it("G3 the panel is built with this checkout's inventory, which keeps the model an agent runs", async () => {
    const from = createRequire(join(root, "apps", "panel", "package.json"));
    const file = realpathSync(from.resolve("@verax-ai/inventory"));
    assert.equal(dirname(dirname(file)), realpathSync(join(root, "packages", "inventory")));
    const list = listIn(dist);
    const script = Object.values(list.files).find((row) => row.file.endsWith(".js"))!;
    assert.match(readFileSync(join(dist, "panel", script.file), "utf8"), /\^sha256:\[0-9a-f\]\{64\}\$/, "the pin a model is named by");
    const { parseInventory } = (await import(pathToFileURL(file).href)) as typeof import("../packages/inventory/src/index.ts");
    const model = { id: "local-1", weights: "weights.bin", pin: `sha256:${"a".repeat(64)}` };
    const agent = { id: "a", label: "A", groupId: null, kind: "cron", lastRunMs: null, state: "live", model };
    const read = parseInventory({ takenAtMs: 1, source: "x", groups: [], agents: [agent], orphans: [] });
    assert.deepEqual(read.ok ? read.value.agents[0]!.model : read, model);
  });

  it("G4 a page that is not whole is not read, and what the list does not name is not in it", () => {
    const copy = temp("copy");
    const page = join(copy, "panel");
    const whole = () => cpSync(dist, copy, { recursive: true, filter: (from) => !/dist.[^/\\]+\.(js|d\.ts)$/.test(from) });
    const broken = (what: RegExp) =>
      assert.throws(
        () => readPanelFiles(copy),
        (err: Error) => err instanceof PanelFilesError && err.message.startsWith("the operator panel's page cannot be read, so the body was not started") && what.test(err.message),
      );
    const rewrite = (change: (list: List) => void) => {
      const list = listIn(dist);
      change(list);
      writeFileSync(join(copy, "panel.json"), JSON.stringify(list));
    };
    try {
      broken(/panel\.json/);
      whole();
      assert.deepEqual([...readPanelFiles(copy).keys()].sort(), Object.keys(listIn(dist).files).sort());
      writeFileSync(join(page, "left-over.js"), "old");
      assert.equal(readPanelFiles(copy).has("/left-over.js"), false);

      const { file } = Object.values(listIn(dist).files).find((row) => row.file.endsWith(".js"))!;
      appendFileSync(join(page, file), " ");
      broken(/ is not the file that was built/);
      rmSync(join(page, file));
      broken(/ENOENT/);
      whole();
      const style = Object.keys(listIn(dist).files).find((path) => path.endsWith(".css"))!;
      rewrite((list) => delete list.files[style]);
      broken(/panel\.json is not the list that was built/);
      rewrite((list) => (list.files[style]!.type = "text/html"));
      broken(/panel\.json is not the list that was built/);
      rewrite((list) => {
        delete list.files["/"];
        list.sha256 = sha256(Buffer.from(JSON.stringify(list.files)));
      });
      broken(/lists no page/);
      for (const text of ["", "{", "{}", "null", '{"files":{"/":null}}']) {
        writeFileSync(join(copy, "panel.json"), text);
        broken(/./);
      }
    } finally {
      drop(copy);
    }
  });

  it("G5 a body whose panel has no page does not start, and leaves everything as it was", async () => {
    const [stateDir, empty] = [temp("state"), temp("empty")];
    const port = await freePort();
    try {
      await assert.rejects(openPanel({ stateDir, port, panelDist: empty, door: true }), PanelFilesError);
      assert.equal(existsSync(join(stateDir, "ledger.lock")), false);
      for (const host of LOOPBACKS) await release(await bind(port, host));
      // The same state directory, once the page is there; and where no panel was asked for, nobody looks.
      await (await openPanel({ stateDir, port })).close();
      await (await openPanel({ stateDir, port: null, panelDist: empty })).close();
    } finally {
      drop(stateDir);
      drop(empty);
    }
  });

  it("G6 the panel's listener answers with the files as they were built, and with nothing else", async () => {
    const stateDir = temp("serve");
    const rig = await openPanel({ stateDir, port: await freePort(), door: true });
    try {
      const { files } = listIn(dist);
      for (const [path, row] of Object.entries(files)) {
        const got = await ask(rig.panel, path);
        assert.deepEqual([got.status, got.headers["content-type"], sha256(got.body)], [200, row.type, row.sha256], path);
        assert.equal(got.headers["content-length"], String(got.body.length));
        assert.equal(
          got.headers["content-security-policy"],
          "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
        );
        for (const [name, value] of [
          ["cache-control", "no-store"],
          ["x-content-type-options", "nosniff"],
          ["x-frame-options", "DENY"],
          ["referrer-policy", "no-referrer"],
          ["cross-origin-opener-policy", "same-origin"],
          ["cross-origin-resource-policy", "same-origin"],
        ]) {
          assert.equal(got.headers[name!], value, `${path} ${name}`);
        }
      }
      assert.equal(sha256((await ask(rig.panel, "/?demo=1&tab=box")).body), files["/"]!.sha256);

      const script = Object.keys(files).find((path) => path.endsWith(".js"))!;
      const notFound = [
        "/index.html", "/panel.json", "/panel/", "/panel/index.html", "/assets", "/assets/", "/door.js", "/door.css", "/package.json",
        "/./", "/panel/../", "/panel/%2e%2e/", "/%2e%2e/", "/assets/..", `/x/..${script}`, `/${script}`, `${script}/`, script.toUpperCase(),
        script.replace("/assets", "/%61ssets"), "/assets/..%2f..%2fpanel.json", "/..%5cpanel.json", `http://localhost:${rig.panel}/`,
      ];
      for (const path of notFound) {
        const got = await ask(rig.panel, path);
        assert.deepEqual([got.status, got.body.toString()], [404, '{"error":"not-found"}'], path);
      }
      assert.equal((await ask(rig.panel, "//")).status, 400);
      for (const method of ["HEAD", "PUT", "DELETE", "OPTIONS"]) assert.equal((await ask(rig.panel, "/", { method })).status, 404, method);
      assert.equal((await ask(rig.panel, "/", { method: "POST", origin: `http://localhost:${rig.panel}` })).status, 404);
      assert.equal((await ask(rig.panel, "/", { host: `elsewhere.example:${rig.panel}` })).status, 400);
      assert.equal((await ask(rig.panel, script, { origin: "https://elsewhere.example" })).status, 403);

      // The door has the page it had, under the policy it had, and none of the panel's; the main listener has neither.
      const door = await ask(rig.door, "/", { host: "door.example.test" });
      assert.match(door.body.toString(), /<title>Verax operator door<\/title>/);
      assert.equal(
        door.headers["content-security-policy"],
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
      );
      assert.equal((await ask(rig.door, script, { host: "door.example.test" })).status, 404);
      for (const path of ["/", script]) assert.equal((await ask(rig.main, path, { host: `${V4}:${rig.main}` })).status, 404, path);
    } finally {
      await rig.close();
      drop(stateDir);
    }
  });

  it("G7 a browser runs every tab under the headers the page is sent with, and asks nobody else for anything", async () => {
    const stateDir = temp("browser");
    const rig = await openPanel({ stateDir, port: await freePort() });
    let opened: Awaited<ReturnType<typeof launchBrowser>> | undefined;
    try {
      opened = await launchBrowser();
      const context = await opened.browser.newContext({ acceptDownloads: true });
      const page = await context.newPage();
      await page.addInitScript(() => {
        const refused: string[] = [];
        Object.assign(window, { refused });
        document.addEventListener("securitypolicyviolation", (event) => refused.push(`${event.effectiveDirective} ${event.blockedURI}`));
      });
      const refused = () => page.evaluate(() => (window as unknown as { refused: string[] }).refused);
      const origin = `http://localhost:${rig.panel}`;
      const faults: string[] = [];
      const missing = new Set<string>();
      const origins = new Set<string>();
      page.on("pageerror", (err) => faults.push(`pageerror: ${err.message}`));
      page.on("console", (msg) => {
        if (msg.type() === "error" && !msg.text().startsWith("Failed to load resource")) faults.push(`console: ${msg.text()}`);
      });
      page.on("request", (req) => origins.add(new URL(req.url()).origin));
      page.on("response", (res) => {
        if (res.status() >= 400) missing.add(`${res.status()} ${new URL(res.url()).pathname}`);
      });

      // Nobody is enrolled here, so the page opens on the set-up screen.
      await page.goto(`${origin}/`);
      await page.getByRole("heading", { name: "Set up your passkey" }).waitFor();
      await page.evaluate(() => document.fonts.ready.then(() => undefined));
      assert.deepEqual([...missing].sort(), ["403 /api/signin/options"]);
      assert.deepEqual(await refused(), []);
      missing.clear();

      for (const tab of ["records", "box", "status"]) {
        await page.goto(`${origin}/?demo=1&tab=${tab}`, { waitUntil: "networkidle" });
        await page.getByText("SAMPLE SCENARIO").first().waitFor();
        assert.equal(await page.locator('[role="tab"][aria-selected="true"]').getAttribute("id"), `tab-${tab}`);
        assert.deepEqual([tab, faults, [...missing], await refused()], [tab, [], [], []]);
        if (tab !== "box") continue;
        const drawn = await page.getByTestId("black-box").evaluate((host) => {
          const cx = host.shadowRoot!.querySelector(".cx")!;
          return [getComputedStyle(cx).backgroundColor, getComputedStyle(cx.querySelector(".rec")!).display];
        });
        assert.deepEqual(drawn, ["rgb(0, 0, 0)", "grid"], "the black box has its own style");
        const [download] = await Promise.all([page.waitForEvent("download"), page.getByTestId("box-audit").click()]);
        const saved = join(stateDir, "audit-pack.json");
        await download.saveAs(saved);
        const pack = JSON.parse(readFileSync(saved, "utf8")) as { buildStamp: string; sample: string };
        assert.deepEqual([pack.buildStamp, pack.sample], [bodyVersion, "sample data"]);
      }
      assert.deepEqual([...origins].filter((from) => from !== "null"), [origin]);
      assert.deepEqual(faults, []);
      await context.close();
    } finally {
      await opened?.browser.close();
      opened?.stopBrowser();
      await rig.close();
      drop(stateDir);
    }
  });

  it("G8 the SBOM names what is inside the page, as part of the body", () => {
    const ref = `@verax-ai/body@${bodyVersion}`;
    const bom = () => ({
      bomFormat: "CycloneDX",
      components: [
        { "bom-ref": ref, type: "library", name: "@verax-ai/body", version: bodyVersion, purl: `pkg:npm/%40verax-ai/body@${bodyVersion}` },
        { "bom-ref": "jose@6.2.19", type: "library", name: "jose", version: "6.2.19", purl: "pkg:npm/jose@6.2.19" },
      ],
      dependencies: [{ ref, dependsOn: ["jose@6.2.19"] }, { ref: "jose@6.2.19", dependsOn: [] }],
    });
    const list = listIn(dist);
    const done = addPanelToSbom<Parameters<typeof addPanelToSbom>[0]>(bom(), list);
    const inside = done.components[0]!.components!;
    const libraries = inside.filter((row) => row.type === "library");
    assert.deepEqual(
      libraries.map((row) => row.purl).sort(),
      list.bundled.map((row) => `pkg:npm/${row.name.replace("@", "%40")}@${row.version}`).sort(),
    );
    assert.deepEqual(libraries.map((row) => row.licenses), list.bundled.map((row) => [{ license: { id: row.license } }]));
    const fonts = Object.values(list.files).filter((row) => row.type === "font/woff2");
    assert.equal(fonts.length, 4);
    assert.deepEqual(
      inside.filter((row) => row.type === "file").map((row) => [row.name, row["mime-type"], row.hashes, row.licenses]),
      fonts.map((row) => [`dist/panel/${row.file}`, "font/woff2", [{ alg: "SHA-256", content: row.sha256 }], [{ license: { id: "OFL-1.1" } }]]),
    );
    const edges = done.dependencies.find((row) => row.ref === ref)!.dependsOn!;
    assert.deepEqual(edges, ["jose@6.2.19", ...libraries.map((row) => row["bom-ref"])]);
    checkSbomRefs(done);
    const [body, jose] = done.components;
    assert.throws(() => checkSbomRefs({ ...done, components: [body!] }), /depends on jose@6\.2\.19 and does not list it/);
    assert.throws(() => checkSbomRefs({ ...done, components: [body!, jose!, inside[0]!] }), /twice or not at all/);

    assert.throws(() => addPanelToSbom({ ...bom(), components: [] }, list), /no @verax-ai\/body/);
    assert.throws(() => addPanelToSbom(bom(), { ...list, bundled: [] }), /names no package/);
  });
});
