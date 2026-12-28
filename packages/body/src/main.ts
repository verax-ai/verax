import type { Server } from "node:http";
import { type AddressInfo } from "node:net";
import { setTimeout } from "node:timers";
import { terminalText } from "@verax-ai/proxy";
import { JwksFileError } from "./auth.ts";
import { EX_CONFIG, POLICY_FILE_ERROR_PREFIX, loadConfig, overlayInventoryArg, type BodyConfig } from "./config.ts";
import { watchDesktopParent } from "./desktop-parent.ts";
import { KeyAlgorithmError, KeyPairError, KeysMissingError, KeysPartialError } from "./keys.ts";
import { PanelFilesError } from "./panel-files.ts";
import { PanelIdentityError } from "./panel-identity.ts";
import { listen, operatorDoorOf, operatorPanelOf } from "./server.ts";

// exitCode alone leaves a listening server up (for example `verax witness`).
// On Windows, process.exit while a handle is still closing crashes in libuv;
// letting the loop drain on its own exits cleanly. Set the code immediately so
// an empty loop ends at once, and after 3s an unref'd timer forces the exit.
// unref: the timer does not keep the loop alive, and by 3s a closing handle is
// gone.
export function endProcess(code: number): void {
  process.exitCode = code;
  setTimeout(() => process.exit(code), 3000).unref();
}

export type BodyStart =
  | { ok: true; server: Server; config: BodyConfig }
  /** `drain`: something may still be closing, so the process is let run out before it is ended. */
  | { ok: false; code: number; reason: string; drain: boolean };

/**
 * Starts a body and says how that went. It neither prints nor ends the
 * process, so a command with something of its own to put away can call it.
 * What no start is known to fail with is thrown.
 */
export async function startBody(env: NodeJS.ProcessEnv, argv: readonly string[]): Promise<BodyStart> {
  const refused = (code: number, reason: string, drain = false): BodyStart => ({ ok: false, code, reason, drain });
  const overlaid = overlayInventoryArg(env, argv);
  // ProcessEnv's index makes `error` look optional. The overlay's own
  // failure is always a string; the same sentence is the stand-in.
  if ("error" in overlaid) return refused(EX_CONFIG, overlaid.error ?? "missing --inventory path");
  const loaded = loadConfig(overlaid);
  if (!loaded.ok) return refused(loaded.code, loaded.reason);
  try {
    return { ok: true, server: await listen(loaded.value), config: loaded.value };
  } catch (err) {
    if ([KeysMissingError, KeysPartialError, KeyAlgorithmError, KeyPairError, JwksFileError].some((kind) => err instanceof kind)) {
      return refused(EX_CONFIG, (err as Error).message);
    }
    const known =
      err instanceof PanelFilesError ||
      err instanceof PanelIdentityError ||
      (err instanceof Error && ["downstream-", "model-", POLICY_FILE_ERROR_PREFIX].some((start) => err.message.startsWith(start)));
    if (known) return refused(EX_CONFIG, (err as Error).message, true);
    throw err;
  }
}

export async function main(
  env: NodeJS.ProcessEnv = process.env,
  argv: readonly string[] = process.argv,
): Promise<void> {
  // stderr can be a file: launchd gives the installed body one. When its disk
  // stops taking writes, a line written there fails after the write has
  // returned, as an 'error' on the stream, and with nobody listening Node ends
  // the process on it. The line is lost; the body is not stopped by that.
  process.stderr.on("error", () => {});
  watchDesktopParent({ env });
  // From the first line on: a signal that arrives during the start would end
  // the process where it stands, and a lock file it has made would stay. The
  // start is let finish, and what it made is closed. A second signal does not wait.
  let server: Server | undefined;
  let stopAsked = false;
  const shutdown = () => {
    stopAsked = true;
    server?.close(() => process.exit(0));
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
  const started = await startBody(env, argv).catch((err: NodeJS.ErrnoException & { address?: string; port?: number }): BodyStart => {
    // Code 1, as for any other failure that can pass: a service manager starts the body again.
    const again = (reason: string): BodyStart => ({ ok: false, code: 1, reason, drain: true });
    if (err?.code === "EADDRINUSE") return again(`${err.address}:${err.port} is in use by another program (EADDRINUSE)`);
    if (err?.code === "ENOSPC" || err?.code === "EDQUOT") {
      return again(`${err.message}; free some space, and the body can start (VERAX_STATE_DIR is ${env.VERAX_STATE_DIR?.trim() ?? ""})`);
    }
    throw err;
  });
  if (!started.ok) {
    process.stderr.write(`${terminalText(started.reason)}\n`);
    if (!started.drain) process.exit(started.code);
    endProcess(started.code);
    return;
  }
  const { config } = started;
  server = started.server;
  if (stopAsked) {
    shutdown();
    return;
  }
  const addr = server.address();
  if (addr && typeof addr === "object") {
    process.stderr.write(`listening ${(addr as AddressInfo).address}:${(addr as AddressInfo).port}\n`);
  }
  const doorAddr = operatorDoorOf(server)?.address();
  if (doorAddr && typeof doorAddr === "object" && config.operatorDoor) {
    process.stderr.write(
      `operator door ${doorAddr.address}:${doorAddr.port} for ${config.operatorDoor.origin}\n`,
    );
  }
  const panelAddr = operatorPanelOf(server)?.address();
  if (panelAddr && typeof panelAddr === "object" && config.operatorPanel) {
    process.stderr.write(
      `operator panel ${panelAddr.address}:${panelAddr.port} for ${config.operatorPanel.origin}\n`,
    );
  }
}

const invoked = process.argv[1] && process.argv[1].replace(/\\/g, "/").endsWith("/main.ts");
if (invoked) {
  await main();
}
