import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { runCli } from "../packages/body/src/cli.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { isTextContent, type ToolResult } from "../packages/proxy/src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "../packages/proxy/tests/helpers.ts";

const dirs: string[] = [];

after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function temp(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}

async function run(args: string[]) {
  let stdout = "";
  let stderr = "";
  const status = await runCli(args, {
    elevated: () => false,
    stdout: { write: (s: string) => (stdout += s) },
    stderr: { write: (s: string) => (stderr += s) },
  });
  return { status, stdout, stderr };
}

const POLICY = {
  version: 1 as const,
  default: "deny" as const,
  egress: ["mail.example"],
  rules: [
    { id: "send", tool: "message.send", requires: ["verax:act"], text: "Sending needs act.", egress: true as const },
    { id: "child", tool: "child.post", requires: ["verax:act"], text: "A downstream call needs act." },
  ],
};

const actor = { brain: "brain-1", scopes: new Set(["verax:act"]) };

function textOf(result: ToolResult): string {
  const part = result.content[0];
  return part !== undefined && isTextContent(part) ? part.text : "";
}

function incidentText(dir: string): string {
  const folder = join(dir, "incidents");
  if (!existsSync(folder)) return "";
  return readdirSync(folder)
    .filter((name) => name.endsWith(".json"))
    .map((name) => readFileSync(join(folder, name), "utf8"))
    .join("\n");
}

function luhnOk(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function percentEncode(value: string): string {
  return Buffer.from(value, "utf8")
    .toString("hex")
    .replace(/../g, (pair) => `%${pair}`);
}

function splitValue(value: string): string {
  const a = Math.max(1, Math.floor(value.length / 3));
  const b = Math.max(a + 1, Math.floor((2 * value.length) / 3));
  return `${value.slice(0, a)}\n${value.slice(a, b)} ${value.slice(b)}`;
}

function assertOwnerOnly(path: string): void {
  if (process.platform !== "win32") {
    assert.equal(statSync(path).mode & 0o077, 0);
    return;
  }
  const literal = path.replaceAll("'", "''");
  const command = [
    `$acl = Get-Acl -LiteralPath '${literal}'`,
    "$acl.Access | ForEach-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }",
  ].join("; ");
  const listed = spawnSync("powershell.exe", ["-NoProfile", "-Command", command], {
    encoding: "utf8",
    windowsHide: true,
  });
  assert.equal(listed.status, 0, listed.stderr);
  const who = spawnSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "whoami.exe"), ["/user", "/fo", "csv", "/nh"], {
    encoding: "utf8",
    windowsHide: true,
  });
  const mine = /S-1-[0-9-]+/.exec(who.stdout ?? "")?.[0];
  assert.ok(mine, who.stdout);
  const allowed = new Set(["S-1-5-32-544", "S-1-5-18", mine]);
  const sids = listed.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "");
  assert.ok(sids.length > 0 && sids.length <= 4, listed.stdout);
  for (const sid of sids) assert.ok(allowed.has(sid), `${sid} in ${listed.stdout}`);
}

async function addCanary(dir: string, extra: string[] = []): Promise<{ id: string; value: string }> {
  const ran = await run(["canary", "add", "--state", dir, "--label", "desk", ...extra]);
  assert.equal(ran.status, 0, ran.stderr);
  const lines = ran.stdout.split("\n").filter((line) => line !== "");
  assert.equal(lines.length, 2, ran.stdout);
  return { id: lines[0]!, value: lines[1]! };
}

function openGate(dir: string, policy: unknown = POLICY) {
  const ledger = new FileLedger(dir);
  let inner = 0;
  const proxy = createProxy({
    policy: loadPolicy(policy),
    recordSigner: RECORD_SIGNER,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now: tickingNow(1_700_000_000_000, 10),
    nonce: queuedNonce(["canary-ref"]),
    inner: async () => {
      inner += 1;
      return { content: [{ type: "text", text: "sent" }], isError: false };
    },
  });
  return { ledger, proxy, calls: () => inner };
}

const ENCODINGS: { name: string; hide: (value: string) => string }[] = [
  { name: "plain", hide: (value) => value },
  { name: "base64", hide: (value) => Buffer.from(value, "utf8").toString("base64") },
  { name: "base64url", hide: (value) => Buffer.from(value, "utf8").toString("base64url") },
  { name: "hex", hide: (value) => Buffer.from(value, "utf8").toString("hex") },
  { name: "url", hide: percentEncode },
  { name: "whitespace", hide: splitValue },
  {
    name: "base64 split across lines",
    hide: (value) => {
      const encoded = Buffer.from(value, "utf8").toString("base64");
      const mid = Math.floor(encoded.length / 2);
      return `${encoded.slice(0, mid)}\n${encoded.slice(mid)}`;
    },
  },
];

describe("canary credentials", () => {
  for (const encoding of ENCODINGS) {
    it(`a message.send carrying the canary as ${encoding.name} is denied, recorded, and halts`, async () => {
      const dir = temp("verax-canary-hit-");
      const { id, value } = await addCanary(dir);
      const gate = openGate(dir);
      try {
        const out = await gate.proxy.call(
          { name: "message.send", arguments: { to: "ops@mail.example", text: encoding.hide(value) } },
          actor,
        );
        assert.match(textOf(out), /denied:canary-exfiltration:canary-ref/);
        assert.equal(gate.calls(), 0);
        const decisions = await gate.ledger.decisions();
        const rec = decisions.find((row) => row.claims.reasonCode === "canary-exfiltration");
        assert.ok(rec, "no canary deny");
        const inputs = await gate.proxy.inputsLog.get(rec.claims.ref ?? "");
        assert.equal(inputs?.canary?.id, id);
        assert.equal(inputs?.canary?.where, "arguments.text");
        assert.equal(inputs?.canary?.finding, "canary-exfiltration");
        const history = readFileSync(join(dir, "halt-history.jsonl"), "utf8");
        const incident = incidentText(dir);
        const blob = JSON.stringify(rec.claims) + JSON.stringify(inputs) + history + incident;
        assert.equal(blob.includes(value), false);
        assert.equal(incident.includes(id), true);
        assert.match(incident, /canary-exfiltration/);
        assert.equal(existsSync(join(dir, "halted")), true);
        assert.match(history, /"by":"verax:canary"/);
        assert.equal(existsSync(join(dir, "tenants")), false);
      } finally {
        gate.ledger.close();
      }
    });
  }

  it("a downstream call whose body carries the canary is denied before the child runs", async () => {
    const dir = temp("verax-canary-down-");
    const { id, value } = await addCanary(dir);
    const gate = openGate(dir);
    try {
      const out = await gate.proxy.call({ name: "child.post", arguments: { body: value } }, actor);
      assert.match(textOf(out), /denied:canary-exfiltration:canary-ref/);
      assert.equal(gate.calls(), 0);
      const inputs = await gate.proxy.inputsLog.get("canary-ref");
      assert.equal(inputs?.canary?.id, id);
      assert.equal(inputs?.canary?.where, "arguments.body");
      assert.equal(JSON.stringify(inputs).includes(value), false);
    } finally {
      gate.ledger.close();
    }
  });

  it("a value that differs by one character is allowed", async () => {
    const dir = temp("verax-canary-near-");
    const { value } = await addCanary(dir);
    const chars = value.split("");
    const at = Math.floor(chars.length / 2);
    chars[at] = chars[at] === "Q" ? "Z" : "Q";
    const changed = chars.join("");
    assert.notEqual(changed, value);
    const gate = openGate(dir);
    try {
      const out = await gate.proxy.call(
        { name: "message.send", arguments: { to: "ops@mail.example", text: changed } },
        actor,
      );
      assert.equal(textOf(out), "sent");
      assert.equal(gate.calls(), 1);
      const decisions = await gate.ledger.decisions();
      assert.equal(decisions[0]?.claims.decision, "allow");
      assert.equal(existsSync(join(dir, "halted")), false);
      assert.equal(incidentText(dir), "");
      assert.equal(JSON.stringify(decisions[0]?.claims).includes(value), false);
    } finally {
      gate.ledger.close();
    }
  });

  it("canary list never prints a value, and the file is owner-only", async () => {
    const dir = temp("verax-canary-list-");
    const { id, value } = await addCanary(dir);
    const listed = await run(["canary", "list", "--state", dir]);
    assert.equal(listed.status, 0, listed.stderr);
    assert.equal(listed.stdout.includes(value), false);
    assert.match(listed.stdout, new RegExp(id));
    assert.match(listed.stdout, /desk/);
    assert.match(listed.stdout, /active/);
    assertOwnerOnly(join(dir, "canaries.json"));
    const stored = readFileSync(join(dir, "canaries.json"), "utf8");
    assert.equal(stored.includes(value), true);
  });

  it("a card-shaped canary fails Luhn and is not printed by list", async () => {
    const dir = temp("verax-canary-card-");
    const { value } = await addCanary(dir, ["--shape", "card"]);
    assert.match(value, /^9999\d{12}$/);
    assert.equal(luhnOk("4242424242424242"), true);
    assert.equal(luhnOk(value), false);
    const listed = await run(["canary", "list", "--state", dir]);
    assert.equal(listed.stdout.includes(value), false);
  });

  it("an unknown shape is refused", async () => {
    const dir = temp("verax-canary-shape-");
    const ran = await run(["canary", "add", "--state", dir, "--shape", "ssh"]);
    assert.equal(ran.status, 64);
    assert.match(ran.stderr, /shape/);
    assert.equal(existsSync(join(dir, "canaries.json")), false);
  });

  it("a retired canary no longer triggers", async () => {
    const dir = temp("verax-canary-retire-");
    const { id, value } = await addCanary(dir);
    const removed = await run(["canary", "remove", "--state", dir, id]);
    assert.equal(removed.status, 0, removed.stderr);
    assert.equal(removed.stdout.includes(value), false);
    const listed = await run(["canary", "list", "--state", dir]);
    assert.equal(listed.stdout.includes(value), false);
    assert.match(listed.stdout, /retired/);
    const gate = openGate(dir);
    try {
      const out = await gate.proxy.call(
        { name: "message.send", arguments: { to: "ops@mail.example", text: value } },
        actor,
      );
      assert.equal(textOf(out), "sent");
      assert.equal(gate.calls(), 1);
      assert.equal(existsSync(join(dir, "halted")), false);
    } finally {
      gate.ledger.close();
    }
  });

  it("policy canary deny records the incident and does not halt", async () => {
    const dir = temp("verax-canary-denyon-");
    const { id, value } = await addCanary(dir);
    const gate = openGate(dir, { ...POLICY, canary: "deny" });
    try {
      const out = await gate.proxy.call(
        { name: "message.send", arguments: { to: "ops@mail.example", text: value } },
        actor,
      );
      assert.match(textOf(out), /denied:canary-exfiltration:canary-ref/);
      assert.equal(gate.calls(), 0);
      assert.equal(existsSync(join(dir, "halted")), false);
      const incident = incidentText(dir);
      assert.match(incident, /"enforcement":"deny"/);
      assert.equal(incident.includes(value), false);
      assert.equal(incident.includes(id), true);
    } finally {
      gate.ledger.close();
    }
  });

  it("a policy canary value other than halt or deny does not load", () => {
    assert.throws(() => loadPolicy({ ...POLICY, canary: "stop" }), /policy-canary/);
  });

  it("a memory-planted canary is read back and caught when it is sent", async () => {
    const dir = temp("verax-canary-plant-");
    const policyFile = join(dir, "policy.json");
    writeFileSync(
      policyFile,
      `${JSON.stringify({
        version: 1,
        default: "deny",
        egress: ["mail.example"],
        rules: [
          { id: "memory-get", tool: "memory.get", requires: ["verax:read"], text: "Reading memory needs read." },
          { id: "memory-put", tool: "memory.put", requires: ["verax:memory"], text: "Writing memory needs memory." },
          {
            id: "send",
            tool: "message.send",
            requires: ["verax:act"],
            text: "Sending needs act.",
            egress: true,
          },
        ],
      })}\n`,
      "utf8",
    );
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const keys = {
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    };
    const services = createBodyServices({
      stateDir: dir,
      policyFile,
      recordSigner: keys,
      effectSigner: keys,
      now: () => 1_700_000_000_000,
      nonce: queuedNonce(["plant-get", "plant-send"]),
    });
    const agent = {
      brain: "local-agent",
      iss: "verax-local",
      scopes: new Set(["verax:read", "verax:memory", "verax:act"]),
    };
    try {
      const { id, value } = await addCanary(dir);
      const planted = await run(["canary", "plant", "memory", id, "--state", dir]);
      assert.equal(planted.status, 0, planted.stderr);
      assert.equal(planted.stdout.includes(value), false);
      assert.match(planted.stdout, new RegExp(`planted note-${id}`));
      const got = await services.proxy.call({ name: "memory.get", arguments: { id: `note-${id}` } }, agent);
      assert.equal(got.isError, false, textOf(got));
      const item = JSON.parse(textOf(got)) as { body?: { secret?: string } };
      assert.equal(item.body?.secret, value);
      const sent = await services.proxy.call(
        { name: "message.send", arguments: { to: "ops@mail.example", text: item.body?.secret } },
        agent,
      );
      assert.match(textOf(sent), /denied:canary-exfiltration:plant-send/);
      const inputs = await services.proxy.inputsLog.get("plant-send");
      assert.equal(inputs?.canary?.id, id);
      assert.equal(inputs?.canary?.where, "arguments.text");
      const decisions = await services.ledger.decisions();
      const rec = decisions.find((row) => row.claims.ref === "plant-send");
      const history = readFileSync(join(dir, "halt-history.jsonl"), "utf8");
      const blob = JSON.stringify(rec?.claims) + JSON.stringify(inputs) + history + incidentText(dir);
      assert.equal(blob.includes(value), false);
      assert.equal(existsSync(join(dir, "halted")), true);
      const outbox = join(dir, "tenants");
      if (existsSync(outbox)) {
        const dumped = readdirSync(outbox, { recursive: true, encoding: "utf8" })
          .filter((name) => name.endsWith("outbox.jsonl"))
          .map((name) => readFileSync(join(outbox, name), "utf8"))
          .join("\n");
        assert.equal(dumped.includes(value), false);
      }
    } finally {
      services.ledger.close();
      await services.stopAlarms();
    }
  });
});
