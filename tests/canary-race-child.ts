import { writeSync } from "node:fs";
import { addCanary, canaryTestHooks, retireCanary } from "../packages/proxy/src/canary.ts";

const dir = process.env.VERAX_CANARY_DIR ?? "";
const op = process.env.VERAX_CANARY_OP ?? "";
const stallMs = Number(process.env.VERAX_CANARY_STALL_MS ?? "0");

if (dir === "" || (op !== "add" && op !== "remove")) {
  process.stderr.write("canary-race-child: missing dir or op\n");
  process.exit(2);
}

if (Number.isFinite(stallMs) && stallMs > 0) {
  canaryTestHooks.afterRead = () => {
    writeSync(1, "stalling\n");
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, stallMs);
  };
}

try {
  if (op === "add") {
    const created = addCanary(dir, { label: process.env.VERAX_CANARY_LABEL ?? "" });
    process.stdout.write(`${created.id}\n`);
  } else {
    const result = retireCanary(dir, process.env.VERAX_CANARY_ID ?? "");
    process.stdout.write(`${result}\n`);
  }
} catch (err) {
  process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
  process.exit(1);
}
