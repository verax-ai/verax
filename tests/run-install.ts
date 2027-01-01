/**
 * `runInstall` for the test files that run beside each other. An install that
 * names no panel port looks at the same one, and it looks by listening there
 * for a moment, so two files at once can each find the other. That one port
 * counts as free here. Every other one is asked for as the product does.
 */
import { DEFAULT_PANEL_PORT } from "../packages/body/src/env-upgrade.ts";
import { loopbackPortFree, runInstall as install } from "../packages/body/src/install.ts";
import { ipv6LoopbackPortFree } from "../packages/body/src/loopback.ts";
import { hookedInstall } from "./install-windows.ts";

const portFree: NonNullable<NonNullable<Parameters<typeof install>[1]>["portFree"]> = async (port, { v4, v6 }) =>
  // The panel takes both addresses. The main listener takes one, and is asked for on that port too.
  (port === DEFAULT_PANEL_PORT && v4 && v6) ||
  ((!v4 || (await loopbackPortFree(port))) && (!v6 || (await ipv6LoopbackPortFree(port))));

export const runInstall: typeof install = (argv, hooks) => {
  const merged = { portFree, ...hooks };
  if ((merged.platform ?? process.platform) === "win32" && merged.exec) return hookedInstall(argv, merged);
  return install(argv, merged);
};
