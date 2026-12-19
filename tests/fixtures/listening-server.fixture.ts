// Outside the suite glob. A passing test that leaves a server listening.
import { createServer } from "node:http";
import { it } from "node:test";

it("passes and leaves a server listening", async () => {
  const server = createServer((_req, res) => {
    res.writeHead(200);
    res.end("ok");
  });
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
});
