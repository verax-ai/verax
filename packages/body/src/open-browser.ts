import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { win32 } from "node:path";
import { windowsSystemRoot } from "./install.ts";

export type Opener = { command: string; args: string[] };

/**
 * The system's own program that opens an address in the default browser, by
 * its whole path and with the address as one argument: no shell reads it.
 * Null where no browser of this person can come up: over SSH, or without a
 * display.
 */
export function browserOpener(
  port: number,
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
): Opener | null {
  if (!Number.isInteger(port) || port <= 0 || port >= 65536) throw new Error("panel-port");
  const url = `http://localhost:${port}/`;
  if (env.SSH_CONNECTION) return null;
  if (platform === "win32") {
    return { command: win32.join(windowsSystemRoot(env), "System32", "rundll32.exe"), args: ["url.dll,FileProtocolHandler", url] };
  }
  if (platform === "darwin") return { command: "/usr/bin/open", args: [url] };
  return env.DISPLAY || env.WAYLAND_DISPLAY ? { command: "/usr/bin/xdg-open", args: [url] } : null;
}

/** False when nothing was started. What the browser then does is not known here, so the address is always shown as well. */
export async function openBrowser(port: number): Promise<boolean> {
  try {
    const opener = browserOpener(port);
    if (opener === null || !existsSync(opener.command)) return false;
    const child = spawn(opener.command, opener.args, { stdio: "ignore", detached: true, shell: false });
    return await new Promise<boolean>((resolve) => {
      child.once("error", () => resolve(false));
      child.once("spawn", () => {
        child.unref();
        resolve(true);
      });
    });
  } catch {
    return false;
  }
}
