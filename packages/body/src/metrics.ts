import { randomBytes } from "node:crypto";
import { readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

type Counts = Record<string, number>;

/** What is counted and not in the file yet. `asked` while the write that takes it has not begun. */
type Writer = { waiting: Counts; asked: boolean; last: Promise<void> };

/** By file. A body has its state directory to itself. */
const writers = new Map<string, Writer>();

function add(to: Counts, more: Counts): void {
  for (const [key, n] of Object.entries(more)) to[key] = (Number.isSafeInteger(to[key]) ? to[key]! : 0) + n;
}

async function read(file: string): Promise<Counts> {
  try {
    const held = JSON.parse(await readFile(file, "utf8")) as unknown;
    return held !== null && typeof held === "object" && !Array.isArray(held) ? (held as Counts) : {};
  } catch (err) {
    // Only what is not there or is not JSON holds no counts. What cannot be read now is not written over.
    if (err instanceof SyntaxError || (err as NodeJS.ErrnoException).code === "ENOENT") return {};
    throw err;
  }
}

/** In one step: a full disk leaves the counts there were, and a reader never finds half of them. */
async function replace(file: string, text: string): Promise<void> {
  const tmp = `${file}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    await writeFile(tmp, text, { encoding: "utf8", mode: 0o600, flag: "wx" });
    for (let attempt = 0; ; attempt += 1) {
      try {
        return await rename(tmp, file);
      } catch (err) {
        // On Windows a file that somebody reads cannot be replaced.
        if (attempt >= 10 || !["EPERM", "EACCES", "EBUSY"].includes((err as NodeJS.ErrnoException).code ?? "")) throw err;
        await sleep(20);
      }
    }
  } catch (err) {
    await rm(tmp, { force: true }).catch(() => undefined);
    throw err;
  }
}

async function write(file: string, writer: Writer): Promise<void> {
  const adding = writer.waiting;
  writer.waiting = {};
  writer.asked = false;
  try {
    const counts = await read(file);
    add(counts, adding);
    await replace(file, `${JSON.stringify(counts)}\n`);
  } catch {
    add(writer.waiting, adding);
  }
}

/**
 * Counts one more. Settles when the file has it, or cannot take it now: then it is in it after the next one.
 * Never rejects, for an answer does not depend on a count. Anybody can send a request without a token, so
 * however many come at once share one write, and none of them overwrites what another counted.
 */
export function bumpMetric(stateDir: string, key: string): Promise<void> {
  const file = join(stateDir, "metrics.json");
  const writer = writers.get(file) ?? { waiting: {}, asked: false, last: Promise.resolve() };
  writers.set(file, writer);
  add(writer.waiting, { [key]: 1 });
  if (!writer.asked) {
    writer.asked = true;
    writer.last = writer.last.then(() => write(file, writer));
  }
  return writer.last;
}

export function bumpUnauthenticated(stateDir: string): Promise<void> {
  return bumpMetric(stateDir, "unauthenticated_requests");
}
