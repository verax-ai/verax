import { strict as assert } from "node:assert";
import { createServer, type Server } from "node:http";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import type { AddressInfo, Socket } from "node:net";

import { requestWitnessCheckpoint, requestWitnessSign } from "../src/witness.ts";

/** Headers plus body. These are the budgets already used for the two witness calls. */
const SIGN_BUDGET_MS = 400;
const CHECKPOINT_BUDGET_MS = 800;

type Hang = {
  port: number;
  close: () => Promise<void>;
};

function hangingWitness(): Promise<Hang> {
  const sockets: Socket[] = [];
  const server: Server = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.write("{");
  });
  server.on("connection", (socket) => {
    sockets.push(socket);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as AddressInfo).port;
      resolve({
        port,
        close: () =>
          new Promise((done) => {
            for (const socket of sockets) socket.destroy();
            server.close(() => done());
          }),
      });
    });
  });
}

function writeListen(dir: string, port: number): void {
  writeFileSync(
    join(dir, "witness.listen.json"),
    `${JSON.stringify({
      pid: process.pid,
      port,
      token: "hang-token",
      publicKeyPem: "not-a-key",
      startedAt: 1,
    })}\n`,
    "utf8",
  );
}

async function finishesWithin<T>(work: Promise<T>, boundMs: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const hung = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error(`witness-body-hung:${boundMs}`)), boundMs);
  });
  try {
    return await Promise.race([work, hung]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

describe("witness response body is inside the existing budget", () => {
  it("requestWitnessSign returns when the witness sends headers and never finishes the body", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-witness-sign-hang-"));
    const hang = await hangingWitness();
    writeListen(dir, hang.port);
    const started = Date.now();
    try {
      const signed = await finishesWithin(
        requestWitnessSign(
          dir,
          { ref: "hang-sign", effectHash: "ab", effectClass: "probe", timestampMs: 1 },
          undefined,
        ),
        SIGN_BUDGET_MS + 3_000,
      );
      assert.equal(signed, null);
      assert.ok(Date.now() - started < SIGN_BUDGET_MS + 3_000);
    } finally {
      await hang.close();
    }
  });

  it("requestWitnessCheckpoint returns when the witness sends headers and never finishes the body", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-witness-checkpoint-hang-"));
    const hang = await hangingWitness();
    writeListen(dir, hang.port);
    const started = Date.now();
    try {
      const signed = await finishesWithin(
        requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: 2 }),
        CHECKPOINT_BUDGET_MS + 3_000,
      );
      assert.equal(signed, null);
      assert.ok(Date.now() - started < CHECKPOINT_BUDGET_MS + 3_000);
    } finally {
      await hang.close();
    }
  });
});
