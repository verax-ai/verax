/**
 * Windows install-e2e: the job is elevated and has no unelevated terminal of
 * the same SID. This measures `runLocal` against the real service, with the
 * opener and a terminal given to it. It is not the full command.
 */
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { PassThrough } from "node:stream";

import { windowsAgentTokenPath, windowsInvokingSid } from "../../packages/body/src/install.ts";
import { runLocal } from "../../packages/body/src/local-run.ts";
import { PANEL_RECORD_FILE, readPanelRecord } from "../../packages/body/src/panel-identity.ts";
import { dirname, join } from "node:path";

assert.equal(process.platform, "win32");
const sid = windowsInvokingSid();
assert.ok(sid, "the invoking SID");
const recordPath = join(dirname(windowsAgentTokenPath(process.env, sid)), PANEL_RECORD_FILE);
const record = readPanelRecord(recordPath);
assert.ok(record, recordPath);
const port = Number(new URL(record.origin).port);

const input = new PassThrough();
const output = new PassThrough();
let text = "";
output.on("data", (chunk: Buffer) => (text += chunk.toString("utf8")));
const opened: number[] = [];
const code = await runLocal("panel", {}, {
  input,
  output,
  // The code, the record and the state are found as the command finds them.
  open: async (at) => (opened.push(at), true),
});
assert.equal(code, 0, text);
assert.ok(text.includes(record.origin) || text.includes(`http://localhost:${port}/`), text);
assert.deepEqual(opened, [port]);
// The line it shows for a new code, typed as it stands.
const line = /^ +(& ".+operator enroll --panel --state .+)$/m.exec(text)?.[1]?.trim();
assert.ok(line, text);
const typed = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", line], { encoding: "utf8", windowsHide: true });
assert.equal(typed.status, 0, `${line}\n${typed.stdout}${typed.stderr}`);
assert.match(typed.stdout, /^[0-9]{8}\r?$/m);
console.log("ok: the normal-window function opened the recorded panel, and its line for a new code gives one");
