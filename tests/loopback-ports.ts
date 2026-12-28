/** Taking and finding ports on the two loopback addresses, for the tests that open a listener on both. */
import { randomInt } from "node:crypto";
import { createServer, type Server } from "node:net";

import { noIpv6Loopback } from "../packages/body/src/loopback.ts";

export const V4 = "127.0.0.1";
export const V6 = "::1";

export function bind(port: number, host: string): Promise<Server> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen({ port, host, ipv6Only: host === V6 }, () => resolve(server));
  });
}

export const release = (server: Server): Promise<void> => new Promise((resolve) => server.close(() => resolve()));

// Only the two codes for "no such address" skip a test. Any other failure to bind [::1] fails the file.
const hasIpv6 = await bind(0, V6).then(
  async (server) => (await release(server), true),
  (err: unknown) => {
    if (noIpv6Loopback(err)) return false;
    throw err;
  },
);
export const noV6 = hasIpv6 ? false : "this host has no IPv6 loopback";
export const LOOPBACKS: readonly string[] = hasIpv6 ? [V4, V6] : [V4];

// Of files that run side by side, one could take a port between another one's look and its use. The runner of the suite
// gives each of them a part of its own: "<which>/<how many>".
const [part = 0, parts = 1] = (process.env.VERAX_TEST_PORTS ?? "0/1").split("/").map(Number);
const SPAN = Math.floor(12_000 / parts);
const FIRST = 20_000 + part * SPAN;

/**
 * A port that was free a moment ago on both addresses, or on 127.0.0.1 where that is the only one. It is below the
 * ports that a system hands out for port 0 (from 32768 on Linux, 49152 on Windows and macOS): one of those can go to
 * another test between this look and the use.
 */
export async function freePort(...besides: number[]): Promise<number> {
  for (let tries = 0; tries < 50; tries += 1) {
    const port = randomInt(FIRST, FIRST + SPAN);
    if (besides.includes(port)) continue;
    const taken: Server[] = [];
    try {
      for (const host of LOOPBACKS) taken.push(await bind(port, host));
      return port;
    } catch {
      // In use, or held back by the system.
    } finally {
      for (const server of taken) await release(server);
    }
  }
  throw new Error("no port is free on both loopbacks");
}

/** That many of them, all different. */
export async function freePorts(count: number): Promise<number[]> {
  const ports: number[] = [];
  while (ports.length < count) ports.push(await freePort(...ports));
  return ports;
}
