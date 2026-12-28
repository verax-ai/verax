// Builds the operator panel into packages/body/dist, so the page travels in the
// @verax-ai/body tarball: the files in dist/panel, and dist/panel.json, which
// lists every file the body serves with its type and digest, and the packages
// whose code the page carries. The body's own `build` runs this and `prepack`
// runs that.
//
// Vite is called here and not through the panel's `build` script, which builds
// the packages first and would come back to this one.
//
// Run: node scripts/build-panel.mjs [distDir]

import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, extname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const panel = join(root, "apps", "panel");
const body = join(root, "packages", "body");
const dist = process.argv[2] ? resolve(process.argv[2]) : join(body, "dist");
const outDir = join(dist, "panel");
const version = JSON.parse(readFileSync(join(body, "package.json"), "utf8")).version;

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".woff2": "font/woff2",
  ".webp": "image/webp",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/plain; charset=utf-8",
};

const sha256 = (data) => createHash("sha256").update(data).digest("hex");

// Vite copies public/ into the page as it finds it, and through links. What
// goes out from there is written here: these files, all of them, and no link.
const PUBLIC = [
  "black-box/fonts/OFL-DM-Sans.txt",
  "black-box/fonts/OFL-Manrope.txt",
  "black-box/fonts/dm-sans-latin-ext.woff2",
  "black-box/fonts/dm-sans-latin.woff2",
  "black-box/fonts/manrope-latin-ext.woff2",
  "black-box/fonts/manrope-latin.woff2",
  "black-box/verax-mark-glow.webp",
];
const publicDir = join(panel, "public");
if (!lstatSync(publicDir).isDirectory()) throw new Error("apps/panel/public is not a directory");
const absent = new Set(PUBLIC);
for (const entry of readdirSync(publicDir, { recursive: true, withFileTypes: true })) {
  if (entry.isDirectory()) continue;
  const file = relative(publicDir, join(entry.parentPath, entry.name)).split(sep).join("/");
  if (!entry.isFile() || !absent.delete(file)) throw new Error(`apps/panel/public/${file} is not a file the page is known to need`);
}
if (absent.size > 0) throw new Error(`apps/panel/public has no ${[...absent].join(", ")}`);

// The same sources build the same page anywhere. What a developer has set for
// a panel of their own, in the environment or a .env file, stays out of it.
for (const name of Object.keys(process.env)) {
  if (name.startsWith("VITE_")) delete process.env[name];
}
process.env.NODE_ENV = "production";
process.env.VITE_VERAX_BUILD = version;

// The development page signs in through an issuer. The packaged one signs in at
// the listener that serves it, from a module of its own, and none of the
// other's sign-in is in it.
const DEV_ENTRY = "/src/main.tsx";
const DOOR_ENTRY = "/src/door/main.tsx";
const DEV_ONLY = ["src/main.tsx", "src/App.tsx", "src/session.ts"];
const doorEntry = {
  name: "verax-door-entry",
  transformIndexHtml: {
    order: "pre",
    handler(html) {
      if (html.split(DEV_ENTRY).length !== 2) throw new Error(`apps/panel/index.html does not load ${DEV_ENTRY} once`);
      return html.replace(DEV_ENTRY, DOOR_ENTRY);
    },
  },
  buildEnd() {
    const used = [...this.getModuleIds()].map((id) => relative(panel, id.split("?")[0]).split(sep).join("/"));
    if (!used.includes(DOOR_ENTRY.slice(1))) throw new Error(`the page was built without ${DOOR_ENTRY}`);
    const dev = used.filter((id) => DEV_ONLY.includes(id));
    if (dev.length > 0) throw new Error(`the page was built with the development sign-in: ${dev.join(", ")}`);
  },
};

const from = createRequire(join(panel, "package.json"));
const load = (name) => import(pathToFileURL(from.resolve(name)).href);
const [vite, react] = [await load("vite"), await load("@vitejs/plugin-react")];
await vite.build({
  root: panel,
  configFile: false,
  envDir: false,
  mode: "production",
  logLevel: "warn",
  plugins: [doorEntry, react.default()],
  resolve: { dedupe: ["react", "react-dom"] },
  build: { outDir, emptyOutDir: true, sourcemap: false, license: { fileName: "licenses.json" } },
});

// The page carries other people's code. Their names, versions and licenses go with it.
const licenses = JSON.parse(readFileSync(join(outDir, "licenses.json"), "utf8"));
rmSync(join(outDir, "licenses.json"));
const own = licenses.filter((row) => row.name.startsWith("@verax-ai/"));
if (own.length > 0) {
  throw new Error(`the page was built with a copy of ${own.map((row) => `${row.name} ${row.version}`).join(", ")} and not with this checkout's`);
}
if (licenses.length === 0 || licenses.some((row) => !row.name || !row.version || !row.identifier || !row.text)) {
  throw new Error("a package in the page has no name, version or license");
}
writeFileSync(
  join(outDir, "THIRD-PARTY-LICENSES.md"),
  `# Third-party code in this page\n\n${licenses
    .map((row) => `## ${row.name} ${row.version} (${row.identifier})\n\n${row.text.replace(/\r\n?/g, "\n").trim()}\n`)
    .join("\n")}\nThe fonts are DM Sans and Manrope, under the SIL Open Font License 1.1: see the OFL files beside them.\n`,
);

const files = {};
for (const entry of readdirSync(outDir, { recursive: true, withFileTypes: true })) {
  if (entry.isDirectory()) continue;
  const file = relative(outDir, join(entry.parentPath, entry.name)).split(sep).join("/");
  const type = TYPES[extname(file)];
  if (!entry.isFile() || !type) throw new Error(`the page has no use for ${file}`);
  files[file === "index.html" ? "/" : `/${file}`] = {
    file,
    type,
    sha256: sha256(readFileSync(join(outDir, file))),
  };
}
const sorted = Object.fromEntries(Object.entries(files).sort(([a], [b]) => (a < b ? -1 : 1)));
const bundled = licenses.map((row) => ({ name: row.name, version: row.version, license: row.identifier }));
// The list has a digest too: a row that went missing would be a file the page asks for and nobody serves.
writeFileSync(join(dist, "panel.json"), `${JSON.stringify({ version, sha256: sha256(JSON.stringify(sorted)), files: sorted, bundled }, null, 2)}\n`);
