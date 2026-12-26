import { mkdirSync, statSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { appendLine, laterWhenLetGo, tenantKey, type Principal, type ToolCall, type ToolResult } from "@verax-ai/proxy";
import { messageQuotaBytes } from "../config.ts";

/** One in-process chain per tenant directory. The body is one process per state dir. */
const messageQuotaChain = new Map<string, Promise<unknown>>();

function withMessageQuotaLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const previous = messageQuotaChain.get(key) ?? Promise.resolve();
  const run = previous.then(fn, fn);
  const settled = run.then(() => undefined, () => undefined);
  messageQuotaChain.set(key, settled);
  void settled.then(() => {
    if (messageQuotaChain.get(key) === settled) messageQuotaChain.delete(key);
  });
  return run;
}

function tenantDir(stateDir: string, principal: Principal): string {
  return join(stateDir, "tenants", tenantKey(principal));
}

export async function messageRead(_call: ToolCall, stateDir: string, principal: Principal): Promise<ToolResult> {
  const path = join(tenantDir(stateDir, principal), "inbox.jsonl");
  const rows: unknown[] = [];
  try {
    const text = await laterWhenLetGo(() => readFile(path, "utf8"));
    for (const [at, line] of text.split("\n").entries()) if (line !== "") rows.push(messageOf(line, at + 1));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  return {
    content: [{ type: "text", text: JSON.stringify(rows) }],
    isError: false,
  };
}

/** A line that is no JSON is named in its place. It keeps none of the other messages from being read. */
function messageOf(line: string, at: number): unknown {
  try {
    return JSON.parse(line);
  } catch {
    return { error: "unreadable-line", line: at };
  }
}

/** No-network stub: appends to the tenant outbox. Mail/WA reuse the same egress list. */
export async function messageSend(
  call: ToolCall,
  stateDir: string,
  ref: string,
  principal: Principal,
): Promise<ToolResult> {
  const row = {
    to: call.arguments.to,
    text: call.arguments.text,
    ref,
  };
  const dir = tenantDir(stateDir, principal);
  const file = join(dir, "outbox.jsonl");
  const line = JSON.stringify(row);
  return withMessageQuotaLock(dir, async () => {
    let used = 0;
    try {
      used = statSync(file).size;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
    if (used + Buffer.byteLength(line) + 1 > messageQuotaBytes()) {
      return {
        content: [{ type: "text", text: JSON.stringify({ error: "message-quota" }) }],
        isError: true,
      };
    }
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    appendLine(file, line);
    return {
      content: [{ type: "text", text: JSON.stringify({ queued: true, ref }) }],
      isError: false,
    };
  });
}
