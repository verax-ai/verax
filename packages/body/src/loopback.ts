/**
 * A browser asked for `localhost` tries `[::1]` or `127.0.0.1`, whichever it
 * likes. A listener that holds one of them leaves the other to any process on
 * the machine, on the origin a passkey answers to. So a listener that is
 * reached as `http://localhost` holds both.
 */
import type { Server as HttpServer } from "node:http";
import { createServer, type AddressInfo, type Server } from "node:net";

/** True for the two codes a host without an IPv6 loopback gives. Every other code is a failed bind. */
export function noIpv6Loopback(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return code === "EADDRNOTAVAIL" || code === "EAFNOSUPPORT";
}

function listenIpv6(server: Server, port: number): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen({ port, host: "::1", ipv6Only: true }, () => resolve());
  });
}

/** Bind `[::1]:port` and release it. True as well on a host that has no IPv6 loopback to take. */
export async function ipv6LoopbackPortFree(port: number): Promise<boolean> {
  const probe = createServer();
  try {
    await listenIpv6(probe, port);
  } catch (err) {
    return noIpv6Loopback(err);
  }
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return true;
}

/**
 * Hold `[::1]` on the port `http` already listens on, and hand every
 * connection to `http` itself: one server, one set of sessions, two sockets.
 * Closing `http` closes both, and its callback waits for both. False when
 * this host has no IPv6 loopback; any other failure is thrown.
 */
export async function shareIpv6Loopback(
  http: HttpServer,
  create: () => Server = () => createServer({ allowHalfOpen: true, noDelay: true }),
): Promise<boolean> {
  const second = create();
  second.on("connection", (socket) => http.emit("connection", socket));
  try {
    await listenIpv6(second, (http.address() as AddressInfo).port);
  } catch (err) {
    if (noIpv6Loopback(err)) return false;
    throw err;
  }
  const closeHttp = http.close.bind(http);
  http.close = ((callback?: (err?: Error) => void) => {
    const secondClosed = new Promise<void>((resolve) => second.close(() => resolve()));
    return closeHttp((err?: Error) => {
      void secondClosed.then(() => callback?.(err));
    });
  }) as HttpServer["close"];
  return true;
}
