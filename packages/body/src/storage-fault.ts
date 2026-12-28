import { terminalText } from "@verax-ai/proxy";

/**
 * What an agent is told of a system error: its code. Its text names the file, and with it the account this body runs
 * in, so stderr has that. An error of any other kind comes back as it is.
 */
export function withoutPath(err: unknown): unknown {
  const { code, syscall } = (err ?? {}) as NodeJS.ErrnoException;
  if (!(err instanceof Error) || typeof syscall !== "string") return err;
  process.stderr.write(`verax: a call failed on the disk: ${terminalText(err.message)}\n`);
  return new Error(`storage-fault:${code ?? "unknown"}`);
}
