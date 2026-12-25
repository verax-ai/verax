/** Taking and finding ports on the two loopback addresses, for the tests that open a listener on both. */
import { createServer, type AddressInfo, type Server } from "node:net";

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

/** A port that was free a moment ago on both addresses, or on 127.0.0.1 where that is the only one. */
export async function freePort(...besides: number[]): Promise<number> {
  for (let tries = 0; tries < 20; tries += 1) {
    const v4 = await bind(0, V4);
    const { port } = v4.address() as AddressInfo;
    const v6 = hasIpv6 ? await bind(port, V6).catch(() => null) : undefined;
    await release(v4);
    if (v6 === null) continue;
    if (v6) await release(v6);
    if (!besides.includes(port)) return port;
  }
  throw new Error("no port is free on both loopbacks");
}
