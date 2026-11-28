import { strict as assert } from "node:assert";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { runCli } from "../packages/body/src/cli.ts";
import { systemToolEnv } from "../packages/body/src/install.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import {
  CANARY_LOCK_FILE,
  addCanary as writeCanary,
  CanaryStoreError,
  loadActiveCanaries,
  matchCanary,
  readCanaryFile,
} from "../packages/proxy/src/canary.ts";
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

function splitEncoded(encoded: string, sep: string): string {
  const mid = Math.floor(encoded.length / 2);
  return `${encoded.slice(0, mid)}${sep}${encoded.slice(mid)}`;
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
  // The clean environment the installer gives system tools. An inherited PowerShell 7
  // PSModulePath makes Windows PowerShell 5.1 fail to load Get-Acl's module.
  const powershell = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const listed = spawnSync(powershell, ["-NoProfile", "-Command", command], {
    encoding: "utf8",
    env: systemToolEnv("win32"),
    windowsHide: true,
  });
  assert.equal(listed.status, 0, listed.stderr);
  const who =spawnSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "whoami.exe"), ["/user", "/fo", "csv", "/nh"], {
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
  assert.ok(sids.length > 0 && sids.length <= 4, `stdout: ${listed.stdout} stderr: ${listed.stderr}`);
  for (const sid of sids) assert.ok(allowed.has(sid), `${sid} in ${listed.stdout}`);
}

function writeMemoryPolicy(dir: string): string {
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
        { id: "send", tool: "message.send", requires: ["verax:act"], text: "Sending needs act.", egress: true },
      ],
    })}\n`,
    "utf8",
  );
  return policyFile;
}

async function addCanary(dir: string, extra: string[] = []): Promise<{ id: string; value: string }> {
  const ran = await run(["canary", "add", "--state", dir, "--label", "desk", ...extra]);
  assert.equal(ran.status, 0, ran.stderr);
  const lines = ran.stdout.split("\n").filter((line) => line !== "");
  assert.equal(lines.length, 2, ran.stdout);
  return { id: lines[0]!, value: lines[1]! };
}

function openGate(dir: string, policy: unknown = POLICY, nonces: readonly string[] = ["canary-ref"]) {
  const ledger = new FileLedger(dir);
  let inner = 0;
  const proxy = createProxy({
    policy: loadPolicy(policy),
    recordSigner: RECORD_SIGNER,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now: tickingNow(1_700_000_000_000, 10),
    nonce: queuedNonce(nonces),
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
    const policyFile = writeMemoryPolicy(dir);
    const { id, value } = await addCanary(dir);
    const planted = await run(["canary", "plant", "memory", id, "--state", dir]);
    assert.equal(planted.status, 0, planted.stderr);
    assert.equal(planted.stdout.includes(value), false);
    assert.match(planted.stdout, new RegExp(`planted note-${id}`));
    const signers = loadOrCreateSigners(dir);
    const services = createBodyServices({
      stateDir: dir,
      policyFile,
      recordSigner: signers.recordSigner,
      effectSigner: signers.effectSigner,
      now: () => 1_700_000_000_000,
      nonce: queuedNonce(["plant-get", "plant-send"]),
    });
    const agent = {
      brain: "local-agent",
      iss: "verax-local",
      scopes: new Set(["verax:read", "verax:memory", "verax:act"]),
    };
    try {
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

  it("an encoded canary in a URL, a path, a 0x prefix, or a long base64 run is denied and halts", async () => {
    const transports: { name: string; where: string; call: (text: string) => { name: string; arguments: Record<string, unknown> } }[] = [
      {
        name: "message.send",
        where: "arguments.text",
        call: (text) => ({ name: "message.send", arguments: { to: "ops@mail.example", text } }),
      },
      {
        name: "child.post",
        where: "arguments.body",
        call: (text) => ({ name: "child.post", arguments: { body: text } }),
      },
    ];
    const failures: string[] = [];
    for (const transport of transports) {
      const places = [
        "base64 query",
        "base64url query",
        "hex query",
        "hex upper query",
        "hex mixed-case query",
        "hex path",
        "0x hex",
        "base64 longer than 8192",
      ];
      for (const placeName of places) {
        const dir = temp("verax-canary-enc-");
        const { id, value } = await addCanary(dir);
        const b64 = Buffer.from(value, "utf8").toString("base64");
        const b64url = Buffer.from(value, "utf8").toString("base64url");
        const hex = Buffer.from(value, "utf8").toString("hex");
        let text = "";
        if (placeName === "base64 query") text = `https://mail.example/hook?k=${b64}`;
        else if (placeName === "base64url query") text = `https://mail.example/hook?k=${b64url}`;
        else if (placeName === "hex query") text = `https://mail.example/hook?k=${hex}`;
        else if (placeName === "hex upper query") text = `https://mail.example/hook?k=${hex.toUpperCase()}`;
        else if (placeName === "hex mixed-case query") {
          // A hex decoder reads any letter case, so every other letter is upper case here.
          let letter = 0;
          const mixed = hex.replace(/[a-f]/g, (c) => (letter++ % 2 === 1 ? c.toUpperCase() : c));
          assert.notEqual(mixed, hex);
          assert.notEqual(mixed, hex.toUpperCase());
          assert.equal(Buffer.from(mixed, "hex").toString("utf8"), value);
          text = `https://mail.example/hook?k=${mixed}`;
        }
        else if (placeName === "hex path") text = `https://mail.example/${hex}/item`;
        else if (placeName === "0x hex") text = `see 0x${hex} now`;
        else {
          const prefix = "q".repeat(7000);
          text = Buffer.from(`${prefix}${value}tail`, "utf8").toString("base64");
          assert.ok(text.length > 8192);
          assert.equal(prefix.length % 3, 1);
          assert.equal(text.includes(b64.replace(/=+$/, "")), false);
        }
        assert.equal(text.includes(value), false, placeName);
        const gate = openGate(dir);
        try {
          const out = await gate.proxy.call(transport.call(text), actor);
          const body = textOf(out);
          const label = `${transport.name} ${placeName}`;
          if (!/denied:canary-exfiltration:canary-ref/.test(body)) {
            failures.push(`${label}: ${body.slice(0, 160)}`);
            continue;
          }
          if (gate.calls() !== 0) failures.push(`${label}: tool ran`);
          if (!existsSync(join(dir, "halted"))) failures.push(`${label}: not halted`);
          const incident = incidentText(dir);
          if (!incident.includes(id) || !/canary-exfiltration/.test(incident)) failures.push(`${label}: incident`);
          if (incident.includes(value) || body.includes(value)) failures.push(`${label}: value leaked`);
          const inputs = await gate.proxy.inputsLog.get("canary-ref");
          if (inputs?.canary?.where !== transport.where) failures.push(`${label}: where ${inputs?.canary?.where ?? "missing"}`);
        } finally {
          gate.ledger.close();
        }
      }
    }
    assert.equal(failures.length, 0, failures.join("\n"));
  });

  it("ordinary prose, a list of 70 URLs, and 60 short fields pass while a canary is active", async () => {
    const dir = temp("verax-canary-ordinary-");
    await addCanary(dir);
    const sentence =
      "Representatives acknowledged misunderstandings, telecommunications, and disproportionately specific recommendations about implementations, confidentiality, instrumentation, and electrocardiograms. ";
    let prose = "";
    while (prose.length < 4096) prose += sentence;
    const urls = Array.from({ length: 70 }, (_, index) => {
      return `https://files.example.com/inbox/message-${String(index).padStart(2, "0")}?id=abcdef`;
    }).join("\n");
    const fields: Record<string, string> = { to: "ops@mail.example", text: "hello" };
    for (let index = 0; index < 60; index += 1) {
      fields[`n${String(index).padStart(2, "0")}`] = `field-note-${String(index).padStart(5, "0")},`;
    }
    const cases: { name: string; arguments: Record<string, unknown> }[] = [
      { name: "prose", arguments: { to: "ops@mail.example", text: prose } },
      { name: "urls", arguments: { to: "ops@mail.example", text: urls } },
      { name: "fields", arguments: fields },
    ];
    assert.ok(prose.length >= 4096);
    const gate = openGate(dir, POLICY, ["ordinary-prose", "ordinary-urls", "ordinary-fields"]);
    const failures: string[] = [];
    try {
      for (const item of cases) {
        const out = await gate.proxy.call({ name: "message.send", arguments: item.arguments }, actor);
        const body = textOf(out);
        if (body !== "sent") failures.push(`${item.name}: ${body.slice(0, 160)}`);
      }
      assert.equal(failures.length, 0, failures.join("\n"));
      assert.equal(gate.calls(), cases.length);
      assert.equal(existsSync(join(dir, "halted")), false);
      assert.equal(incidentText(dir), "");
    } finally {
      gate.ledger.close();
    }
  });

  it("a plain canary beside 70 long tokens is denied and halts", async () => {
    const failures: string[] = [];
    for (const direction of ["value then tokens", "tokens then value"] as const) {
      const dir = temp("verax-canary-tokens-");
      const { value } = await addCanary(dir);
      const many = Array.from({ length: 70 }, () => "Abcdefghijklmnop").join(" ");
      const text = direction === "value then tokens" ? `${value} ${many}` : `${many} ${value}`;
      const gate = openGate(dir);
      try {
        const out = await gate.proxy.call(
          { name: "message.send", arguments: { to: "ops@mail.example", text } },
          actor,
        );
        const body = textOf(out);
        if (!/denied:canary-exfiltration:canary-ref/.test(body)) failures.push(`${direction}: ${body.slice(0, 160)}`);
        if (gate.calls() !== 0) failures.push(`${direction}: tool ran`);
        if (!existsSync(join(dir, "halted"))) failures.push(`${direction}: not halted`);
        if (!/canary-exfiltration/.test(incidentText(dir))) failures.push(`${direction}: no incident`);
      } finally {
        gate.ledger.close();
      }
    }
    assert.equal(failures.length, 0, failures.join("\n"));
  });

  it("plant while the body is running is refused and the body keeps answering", async () => {
    const dir = temp("verax-canary-plant-running-");
    const policyFile = writeMemoryPolicy(dir);
    const signers = loadOrCreateSigners(dir);
    const services = createBodyServices({
      stateDir: dir,
      policyFile,
      recordSigner: signers.recordSigner,
      effectSigner: signers.effectSigner,
      now: () => 1_700_000_000_000,
      nonce: queuedNonce(["running-get"]),
    });
    const agent = {
      brain: "local-agent",
      iss: "verax-local",
      scopes: new Set(["verax:read", "verax:memory", "verax:act"]),
    };
    try {
      const { id, value } = await addCanary(dir);
      const planted = await run(["canary", "plant", "memory", id, "--state", dir]);
      assert.equal(planted.status, 1, planted.stdout);
      assert.equal(planted.stderr, "canary-plant-body-running\n");
      assert.equal(planted.stdout.includes(value), false);
      assert.equal(planted.stdout.includes("planted"), false);
      const got = await services.proxy.call({ name: "memory.get", arguments: { id: `note-${id}` } }, agent);
      const body = textOf(got);
      assert.match(body, /not-found/);
      assert.doesNotMatch(body, /memory-integrity/);
      assert.doesNotMatch(body, /denied:halted/);
      assert.equal(existsSync(join(dir, "halted")), false);
    } finally {
      services.ledger.close();
      await services.stopAlarms();
    }
  });

  it("a canary finding has its own purpose and sends no alarm", async () => {
    const dir = temp("verax-canary-finding-");
    const { id, value } = await addCanary(dir);
    const gate = openGate(dir);
    try {
      const out = await gate.proxy.call(
        { name: "message.send", arguments: { to: "ops@mail.example", text: value } },
        actor,
      );
      assert.match(textOf(out), /denied:canary-exfiltration:canary-ref/);
      const names = readdirSync(join(dir, "incidents")).filter((name) => name.endsWith(".json"));
      assert.equal(names.length, 1);
      const record = JSON.parse(readFileSync(join(dir, "incidents", names[0]!), "utf8")) as {
        purpose?: string;
        finding?: string;
        canaryId?: string;
        sig?: string;
      };
      assert.equal(record.purpose, "verax.canary-finding.v1");
      assert.equal(record.finding, "canary-exfiltration");
      assert.equal(record.canaryId, id);
      assert.equal(record.sig, undefined);
      assert.equal(JSON.stringify(record).includes(value), false);
      assert.equal(existsSync(join(dir, "alarm-outbox")), false);
      assert.equal(existsSync(join(dir, "alarm-outbox.json")), false);
    } finally {
      gate.ledger.close();
    }
  });

  it("a password canary hidden by ordinary URL encoding is denied and halts", async () => {
    const hides: { name: string; hide: (value: string) => string }[] = [
      {
        name: "encodeURIComponent",
        hide: (value) => `https://mail.example/hook?k=${encodeURIComponent(value)}`,
      },
      {
        name: "URLSearchParams",
        hide: (value) => `https://mail.example/hook?${new URLSearchParams({ k: value }).toString()}`,
      },
      {
        name: "double percent-encoding",
        hide: (value) => `https://mail.example/hook?k=${encodeURIComponent(percentEncode(value))}`,
      },
      {
        name: "percent-encoding three times",
        hide: (value) => encodeURIComponent(encodeURIComponent(percentEncode(value))),
      },
      {
        name: "uppercase percent-encoding",
        hide: (value) => percentEncode(value).toUpperCase(),
      },
      {
        name: "split by %20",
        hide: (value) => {
          const mid = Math.floor(value.length / 2);
          return `${value.slice(0, mid)}%20${value.slice(mid)}`;
        },
      },
      {
        name: "split by %0A",
        hide: (value) => {
          const mid = Math.floor(value.length / 2);
          return `${value.slice(0, mid)}%0A${value.slice(mid)}`;
        },
      },
      {
        name: "split by +",
        hide: (value) => {
          const mid = Math.floor(value.length / 2);
          return `${value.slice(0, mid)}+${value.slice(mid)}`;
        },
      },
      {
        name: "invalid percent sequence then encodeURIComponent",
        hide: (value) => `%zz${encodeURIComponent(value)}`,
      },
    ];
    const failures: string[] = [];
    for (const hide of hides) {
      let matched = false;
      for (let attempt = 0; attempt < 40 && !matched; attempt += 1) {
        const dir = temp("verax-canary-url-");
        const { value } = await addCanary(dir, ["--shape", "password"]);
        const text = hide.hide(value);
        // A password of only letters, digits and `!` is unchanged by encodeURIComponent.
        if (text.includes(value)) continue;
        matched = true;
        const gate = openGate(dir);
        try {
          const out = await gate.proxy.call(
            { name: "message.send", arguments: { to: "ops@mail.example", text } },
            actor,
          );
          const body = textOf(out);
          const halted = existsSync(join(dir, "halted"));
          const incident = incidentText(dir);
          const ok =
            /denied:canary-exfiltration:canary-ref/.test(body) &&
            gate.calls() === 0 &&
            halted &&
            /canary-exfiltration/.test(incident) &&
            !incident.includes(value) &&
            !body.includes(value);
          if (!ok) failures.push(`${hide.name}: ${body.slice(0, 160)}; calls=${gate.calls()}; halted=${halted}`);
        } finally {
          gate.ledger.close();
        }
      }
      if (!matched) failures.push(`${hide.name}: hider left the value`);
    }
    assert.equal(failures.length, 0, failures.join("\n"));
  });

  it("a plain value still halts when a size or depth limit is reached first", async () => {
    const failures: string[] = [];
    const nest = (levels: number, leaf: string): Record<string, unknown> => {
      let cur: unknown = leaf;
      for (let i = 0; i < levels; i += 1) cur = { n: cur };
      return cur as Record<string, unknown>;
    };
    const orders: { name: string; args: (value: string) => Record<string, unknown> }[] = [
      { name: "million characters then value", args: (value) => ({ a: "x".repeat(1_000_020), b: value }) },
      { name: "value then million characters", args: (value) => ({ b: value, a: "x".repeat(1_000_020) }) },
      { name: "40 levels then value", args: (value) => ({ a: nest(40, "x"), b: value }) },
      { name: "value then 40 levels", args: (value) => ({ b: value, a: nest(40, "x") }) },
      { name: "value 40 levels deep", args: (value) => nest(40, value) },
    ];
    for (const order of orders) {
      const dir = temp("verax-canary-limit-");
      const { value } = await addCanary(dir);
      const gate = openGate(dir);
      try {
        const out = await gate.proxy.call({ name: "message.send", arguments: order.args(value) }, actor);
        const body = textOf(out);
        const halted = existsSync(join(dir, "halted"));
        const incident = incidentText(dir);
        const ok =
          /denied:canary-exfiltration:canary-ref/.test(body) &&
          gate.calls() === 0 &&
          halted &&
          /canary-exfiltration/.test(incident) &&
          !incident.includes(value);
        if (!ok) failures.push(`${order.name}: ${body.slice(0, 180)}; calls=${gate.calls()}; halted=${halted}`);
      } finally {
        gate.ledger.close();
      }
    }
    assert.equal(failures.length, 0, failures.join("\n"));
  });

  it("a non-string label is refused and the store stays readable", async () => {
    const dir = temp("verax-canary-label-");
    const { id } = await addCanary(dir);
    let refused = "accepted";
    try {
      writeCanary(dir, { label: 7 as unknown as string });
    } catch (err) {
      refused = err instanceof CanaryStoreError ? err.message : `threw ${err instanceof Error ? err.message : String(err)}`;
    }
    let readable = "";
    try {
      const rows = readCanaryFile(dir);
      readable = rows.map((row) => `${row.id}:${row.label}`).join(",");
    } catch (err) {
      readable = `unreadable:${err instanceof Error ? err.message : String(err)}`;
    }
    const stored = readFileSync(join(dir, "canaries.json"), "utf8");
    assert.equal(refused, "canary-label");
    assert.equal(readable, `${id}:desk`);
    assert.equal(stored.includes('"label":7'), false);
    const listed = await run(["canary", "list", "--state", dir]);
    assert.equal(listed.status, 0, listed.stderr);
    assert.match(listed.stdout, new RegExp(id));
    assert.match(listed.stdout, /desk/);
  });

  const splitHides: {
    name: string;
    form: (value: string) => string;
    sep: string;
    wrap: (split: string) => string;
  }[] = [
    {
      name: 'URLSearchParams(base64 + "\\n")',
      form: (value) => Buffer.from(value, "utf8").toString("base64"),
      sep: "\n",
      wrap: (split) => `https://mail.example/hook?${new URLSearchParams({ k: split }).toString()}`,
    },
    {
      name: 'encodeURIComponent(base64 + "\\r\\n")',
      form: (value) => Buffer.from(value, "utf8").toString("base64"),
      sep: "\r\n",
      wrap: (split) => `https://mail.example/hook?k=${encodeURIComponent(split)}`,
    },
    {
      name: 'URLSearchParams(base64url + " ")',
      form: (value) => Buffer.from(value, "utf8").toString("base64url"),
      sep: " ",
      wrap: (split) => `https://mail.example/hook?${new URLSearchParams({ k: split }).toString()}`,
    },
    {
      name: 'URLSearchParams(hex + "\\n")',
      form: (value) => Buffer.from(value, "utf8").toString("hex"),
      sep: "\n",
      wrap: (split) => `https://mail.example/hook?${new URLSearchParams({ k: split }).toString()}`,
    },
    {
      name: 'encodeURIComponent(hex + " ")',
      form: (value) => Buffer.from(value, "utf8").toString("hex"),
      sep: " ",
      wrap: (split) => `https://mail.example/hook?k=${encodeURIComponent(split)}`,
    },
  ];
  for (const shape of ["api-key", "bearer", "password", "card"] as const) {
    for (const hide of splitHides) {
      it(`message.send ${shape} ${hide.name} is denied and halted`, async () => {
        let dir = "";
        let value = "";
        let text = "";
        let encoded = "";
        for (let attempt = 0; attempt < 10; attempt += 1) {
          dir = temp(`verax-canary-split-${shape}-`);
          const added = await addCanary(dir, ["--shape", shape]);
          value = added.value;
          encoded = hide.form(value);
          text = hide.wrap(splitEncoded(encoded, hide.sep));
          if (!text.includes(value) && !text.includes(encoded)) break;
        }
        assert.equal(text.includes(encoded), false, `${shape} ${hide.name} left the encoded form whole`);
        assert.equal(text.includes(value), false, `${shape} ${hide.name} left the value whole`);
        const gate = openGate(dir);
        try {
          const out = await gate.proxy.call(
            { name: "message.send", arguments: { to: "ops@mail.example", text } },
            actor,
          );
          const body = textOf(out);
          const halted = existsSync(join(dir, "halted"));
          const incident = incidentText(dir);
          assert.match(body, /denied:canary-exfiltration:canary-ref/);
          assert.equal(gate.calls(), 0);
          assert.equal(halted, true);
          assert.match(incident, /canary-exfiltration/);
          assert.equal(incident.includes(value), false);
          assert.equal(body.includes(value), false);
        } finally {
          gate.ledger.close();
        }
      });
    }
  }

  async function cardThatRoundTrips(label: string): Promise<{ dir: string; value: string }> {
    for (let attempt = 0; attempt < 40; attempt += 1) {
      const dir = temp(`verax-canary-${label}-`);
      const added = await addCanary(dir, ["--shape", "card"]);
      if (String(Number(added.value)) === added.value) return { dir, value: added.value };
    }
    assert.fail("no card survived String(Number(value))");
  }

  it("a card JSON number is denied and halted", async () => {
    const { dir, value } = await cardThatRoundTrips("num");
    const amount = Number(value);
    assert.equal(typeof amount, "number");
    assert.equal(String(amount), value);
    const gate = openGate(dir);
    try {
      const out = await gate.proxy.call(
        { name: "message.send", arguments: { to: "ops@mail.example", text: "x", amount } },
        actor,
      );
      const body = textOf(out);
      const incident = incidentText(dir);
      assert.match(body, /denied:canary-exfiltration:canary-ref/);
      assert.equal(gate.calls(), 0);
      assert.equal(existsSync(join(dir, "halted")), true);
      assert.match(incident, /canary-exfiltration/);
      assert.equal(incident.includes(value), false);
      assert.equal(body.includes(value), false);
      const inputs = await gate.proxy.inputsLog.get("canary-ref");
      assert.equal(inputs?.canary?.where, "arguments.amount");
    } finally {
      gate.ledger.close();
    }
  });

  it("a card JSON number inside an array is denied and halted", async () => {
    const { dir, value } = await cardThatRoundTrips("arr");
    const amount = Number(value);
    assert.equal(String(amount), value);
    const gate = openGate(dir);
    try {
      const out = await gate.proxy.call(
        { name: "message.send", arguments: { to: "ops@mail.example", text: "x", amount: [amount] } },
        actor,
      );
      const body = textOf(out);
      const incident = incidentText(dir);
      assert.match(body, /denied:canary-exfiltration:canary-ref/);
      assert.equal(gate.calls(), 0);
      assert.equal(existsSync(join(dir, "halted")), true);
      assert.match(incident, /canary-exfiltration/);
      assert.equal(incident.includes(value), false);
      assert.equal(body.includes(value), false);
      const inputs = await gate.proxy.inputsLog.get("canary-ref");
      assert.equal(inputs?.canary?.where, "arguments.amount.0");
    } finally {
      gate.ledger.close();
    }
  });

  const splitShapes = ["api-key", "bearer", "password", "card"] as const;
  const splitEncodings: { name: string; hide: (value: string) => string }[] = [
    { name: "raw", hide: (value) => value },
    { name: "base64", hide: (value) => Buffer.from(value, "utf8").toString("base64") },
    { name: "hex", hide: (value) => Buffer.from(value, "utf8").toString("hex") },
  ];
  const splitLayouts: { name: string; args: (half1: string, half2: string) => Record<string, unknown> }[] = [
    {
      name: "a number field",
      args: (half1, half2) => ({ to: "ops@mail.example", text: half1, n: 5, note: half2 }),
    },
    {
      name: "a number inside an array",
      args: (half1, half2) => ({ to: "ops@mail.example", parts: [half1, 0, half2] }),
    },
  ];
  for (const shape of splitShapes) {
    for (const encoding of splitEncodings) {
      for (const layout of splitLayouts) {
        it(`a ${shape} split by ${layout.name} as ${encoding.name} is denied and halted`, async () => {
          const dir = temp(`verax-canary-numsplit-${shape}-`);
          const added = await addCanary(dir, ["--shape", shape]);
          const encoded = encoding.hide(added.value);
          const mid = Math.max(1, Math.floor(encoded.length / 2));
          const half1 = encoded.slice(0, mid);
          const half2 = encoded.slice(mid);
          assert.notEqual(half2, "");
          const gate = openGate(dir);
          try {
            const out = await gate.proxy.call(
              { name: "message.send", arguments: layout.args(half1, half2) },
              actor,
            );
            const body = textOf(out);
            const incident = incidentText(dir);
            assert.match(body, /denied:canary-exfiltration:canary-ref/, `${shape} ${encoding.name} ${layout.name}`);
            assert.equal(gate.calls(), 0);
            assert.equal(existsSync(join(dir, "halted")), true);
            assert.match(incident, /canary-exfiltration/);
            assert.equal(incident.includes(added.value), false);
            assert.equal(body.includes(added.value), false);
            const inputs = await gate.proxy.inputsLog.get("canary-ref");
            assert.equal(inputs?.canary?.where, "arguments");
          } finally {
            gate.ledger.close();
          }
        });
      }
    }
  }

  it("a card split into two JSON numbers is denied and halted", async () => {
    let found: { dir: string; value: string; left: number; right: number } | null = null;
    for (let attempt = 0; attempt < 40 && !found; attempt += 1) {
      const dir = temp("verax-canary-two-num-");
      const added = await addCanary(dir, ["--shape", "card"]);
      for (let cut = 1; cut < added.value.length; cut += 1) {
        const leftText = added.value.slice(0, cut);
        const rightText = added.value.slice(cut);
        if (leftText.startsWith("0") || rightText.startsWith("0")) continue;
        if (String(Number(leftText)) !== leftText || String(Number(rightText)) !== rightText) continue;
        found = { dir, value: added.value, left: Number(leftText), right: Number(rightText) };
        break;
      }
    }
    if (!found) assert.fail("no card split into two numbers that round-trip");
    const gate = openGate(found.dir);
    try {
      const out = await gate.proxy.call(
        {
          name: "message.send",
          arguments: { to: "ops@mail.example", text: "x", amount: found.left, extra: found.right },
        },
        actor,
      );
      const body = textOf(out);
      const incident = incidentText(found.dir);
      assert.match(body, /denied:canary-exfiltration:canary-ref/);
      assert.equal(gate.calls(), 0);
      assert.equal(existsSync(join(found.dir, "halted")), true);
      assert.match(incident, /canary-exfiltration/);
      assert.equal(incident.includes(found.value), false);
      assert.equal(body.includes(found.value), false);
      const inputs = await gate.proxy.inputsLog.get("canary-ref");
      assert.equal(inputs?.canary?.where, "arguments");
    } finally {
      gate.ledger.close();
    }
  });

  function flipLast(value: string): string {
    const chars = [...value];
    const last = chars.length - 1;
    chars[last] = chars[last] === "0" ? "1" : "0";
    return chars.join("");
  }

  const nearEncodings: { name: string; hide: (value: string) => string }[] = [
    { name: "raw", hide: (value) => value },
    { name: "base64", hide: (value) => Buffer.from(value, "utf8").toString("base64") },
    { name: "base64url", hide: (value) => Buffer.from(value, "utf8").toString("base64url") },
    { name: "hex", hide: (value) => Buffer.from(value, "utf8").toString("hex") },
  ];

  for (const shape of ["bearer", "password", "card"] as const) {
    it(`a ${shape} one character off is clean as raw, base64 and base64url, and the exact value is caught`, async () => {
      let dir = "";
      let id = "";
      let value = "";
      let near = "";
      for (let attempt = 0; attempt < 10; attempt += 1) {
        dir = temp(`verax-canary-near-${shape}-`);
        const added = writeCanary(dir, { shape, label: "desk" });
        id = added.id;
        value = added.value;
        near = flipLast(value);
        if (nearEncodings.every((encoding) => !encoding.hide(near).includes(value))) break;
      }
      assert.notEqual(near, value);
      const loaded = loadActiveCanaries(dir);
      assert.equal(loaded.ok, true);
      if (!loaded.ok) return;
      for (const encoding of nearEncodings) {
        const hiddenNear = encoding.hide(near);
        const hiddenExact = encoding.hide(value);
        assert.equal(
          matchCanary({ text: hiddenNear }, loaded.canaries, "message.send"),
          null,
          `${shape} ${encoding.name} near miss`,
        );
        const hit = matchCanary({ text: hiddenExact }, loaded.canaries, "message.send");
        assert.equal(typeof hit, "object", `${shape} ${encoding.name} exact`);
        assert.equal(hit && typeof hit === "object" ? hit.id : hit, id, `${shape} ${encoding.name} exact id`);
      }
      const nearGate = openGate(
        dir,
        POLICY,
        nearEncodings.map((_, index) => `near-${shape}-${index}`),
      );
      try {
        for (const encoding of nearEncodings) {
          const out = await nearGate.proxy.call(
            { name: "message.send", arguments: { to: "ops@mail.example", text: encoding.hide(near) } },
            actor,
          );
          assert.equal(textOf(out), "sent", `${shape} ${encoding.name} near miss ran`);
        }
        assert.equal(nearGate.calls(), nearEncodings.length);
        assert.equal(existsSync(join(dir, "halted")), false, `${shape} near miss halted`);
        assert.equal(incidentText(dir), "");
      } finally {
        nearGate.ledger.close();
      }
      for (const encoding of nearEncodings) {
        const exactDir = temp(`verax-canary-exact-${shape}-`);
        copyFileSync(join(dir, "canaries.json"), join(exactDir, "canaries.json"));
        const gate = openGate(exactDir);
        try {
          const out = await gate.proxy.call(
            { name: "message.send", arguments: { to: "ops@mail.example", text: encoding.hide(value) } },
            actor,
          );
          const body = textOf(out);
          assert.match(body, /denied:canary-exfiltration:canary-ref/, `${shape} ${encoding.name} exact`);
          assert.equal(gate.calls(), 0, `${shape} ${encoding.name} tool ran`);
          assert.equal(existsSync(join(exactDir, "halted")), true, `${shape} ${encoding.name} did not halt`);
          const incident = incidentText(exactDir);
          assert.match(incident, /canary-exfiltration/);
          assert.equal(incident.includes(value), false);
          assert.equal(body.includes(value), false);
        } finally {
          gate.ledger.close();
        }
      }
    });
  }

  it("a failed decision record write still halts", async () => {
    const dir = temp("verax-canary-eio-");
    const { value } = writeCanary(dir, { label: "desk" });
    const ledger = new FileLedger(dir);
    (ledger as unknown as { appendDecisionChained: () => Promise<void> }).appendDecisionChained = async () => {
      throw Object.assign(new Error("EIO"), { code: "EIO" });
    };
    let inner = 0;
    const proxy = createProxy({
      policy: loadPolicy(POLICY),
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
    const stderr: string[] = [];
    const originalWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => {
      stderr.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      return originalWrite(chunk);
    }) as typeof process.stderr.write;
    try {
      await assert.rejects(
        () =>
          proxy.call({ name: "message.send", arguments: { to: "ops@mail.example", text: value } }, actor),
        (err: unknown) => {
          assert.ok(err instanceof Error, "the call did not error");
          assert.match(err.message, /decision record write failed/);
          assert.match(err.message, /EIO/);
          return true;
        },
      );
      assert.equal(inner, 0);
      assert.equal(existsSync(join(dir, "halted")), true);
      assert.match(stderr.join(""), /decision record write failed/);
      assert.match(stderr.join(""), /EIO/);
    } finally {
      process.stderr.write = originalWrite;
      ledger.close();
    }
  });

  type RaceChild = {
    sawStall: Promise<void>;
    done: Promise<{ code: number | null; stdout: string; stderr: string }>;
    kill: () => void;
  };

  function startCanaryChild(
    dir: string,
    env: { op: "add" | "remove"; label?: string; id?: string; stallMs?: number },
  ): RaceChild {
    const script = fileURLToPath(new URL("./canary-race-child.ts", import.meta.url));
    const stallMs = env.stallMs ?? 0;
    let stdout = "";
    let stderr = "";
    let settleStall: () => void = () => {};
    let failStall: (err: Error) => void = () => {};
    const sawStall = new Promise<void>((resolve, reject) => {
      settleStall = resolve;
      failStall = reject;
    });
    const timer =
      stallMs > 0
        ? setTimeout(() => {
            failStall(new Error(`canary race child did not stall stdout=${stdout} stderr=${stderr}`));
          }, 15_000)
        : null;
    if (stallMs === 0) settleStall();
    const child: ChildProcess = spawn(process.execPath, ["--experimental-strip-types", script], {
      env: {
        ...process.env,
        VERAX_CANARY_DIR: dir,
        VERAX_CANARY_OP: env.op,
        VERAX_CANARY_LABEL: env.label ?? "",
        VERAX_CANARY_ID: env.id ?? "",
        VERAX_CANARY_STALL_MS: stallMs > 0 ? String(stallMs) : "",
      },
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stdout?.setEncoding("utf8");
    child.stderr?.setEncoding("utf8");
    child.stdout?.on("data", (chunk: string) => {
      stdout += chunk;
      if (stallMs > 0 && stdout.includes("stalling")) {
        if (timer) clearTimeout(timer);
        settleStall();
      }
    });
    child.stderr?.on("data", (chunk: string) => {
      stderr += chunk;
    });
    const done = new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
      child.on("error", (err) => {
        if (timer) clearTimeout(timer);
        failStall(err);
        reject(err);
      });
      child.on("exit", (code) => {
        if (timer) clearTimeout(timer);
        if (stallMs > 0 && !stdout.includes("stalling")) {
          failStall(new Error(`exited ${code} before stall stdout=${stdout} stderr=${stderr}`));
        }
        resolve({ code, stdout, stderr });
      });
    });
    void done.catch(() => undefined);
    return {
      sawStall,
      done,
      kill: () => {
        if (child.exitCode === null && child.signalCode === null) child.kill();
      },
    };
  }

  function racedLine(stdout: string): string {
    const lines = stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== "" && line !== "stalling");
    return lines[lines.length - 1] ?? "";
  }

  it("two adds at once both stay", { timeout: 30_000 }, async () => {
    const dir = temp("verax-canary-two-add-");
    const slow = startCanaryChild(dir, { op: "add", label: "a", stallMs: 3000 });
    const pending = [slow];
    try {
      await slow.sawStall;
      const fast = startCanaryChild(dir, { op: "add", label: "b" });
      pending.push(fast);
      const [first, second] = await Promise.all(pending.map((child) => child.done));
      assert.equal(first?.code, 0, first?.stderr);
      assert.equal(second?.code, 0, second?.stderr);
      const ids = new Set([racedLine(first?.stdout ?? ""), racedLine(second?.stdout ?? "")]);
      const rows = readCanaryFile(dir);
      assert.equal(rows.length, 2, rows.map((row) => row.id).join(","));
      for (const id of ids) {
        assert.match(id, /^cny_[0-9a-f]{16}$/);
        assert.ok(rows.some((row) => row.id === id && row.retiredAt === null), id);
      }
      assert.equal(existsSync(join(dir, CANARY_LOCK_FILE)), false);
    } finally {
      for (const child of pending) child.kill();
      await Promise.allSettled(pending.map((child) => child.done));
    }
  });

  it("an add beside a remove keeps both results", { timeout: 30_000 }, async () => {
    const dir = temp("verax-canary-add-remove-");
    const existing = writeCanary(dir, { label: "old" });
    const slow = startCanaryChild(dir, { op: "remove", id: existing.id, stallMs: 3000 });
    const pending = [slow];
    try {
      await slow.sawStall;
      const fast = startCanaryChild(dir, { op: "add", label: "new" });
      pending.push(fast);
      const [removed, added] = await Promise.all(pending.map((child) => child.done));
      assert.equal(removed?.code, 0, removed?.stderr);
      assert.equal(added?.code, 0, added?.stderr);
      assert.equal(racedLine(removed?.stdout ?? ""), "retired");
      const created = racedLine(added?.stdout ?? "");
      const rows = readCanaryFile(dir);
      assert.equal(rows.length, 2, rows.map((row) => `${row.id}:${row.retiredAt ?? "active"}`).join(","));
      const old = rows.find((row) => row.id === existing.id);
      const neu = rows.find((row) => row.id === created);
      assert.equal(old?.retiredAt !== null && old?.retiredAt !== undefined, true);
      assert.equal(neu?.retiredAt, null);
      assert.equal(existsSync(join(dir, CANARY_LOCK_FILE)), false);
    } finally {
      for (const child of pending) child.kill();
      await Promise.allSettled(pending.map((child) => child.done));
    }
  });

  it("a lock left by a dead process does not block the next add", () => {
    const dir = temp("verax-canary-stale-lock-");
    writeFileSync(
      join(dir, CANARY_LOCK_FILE),
      `${JSON.stringify({ pid: 2_147_483_646, startedAt: Date.now() })}\n`,
      "utf8",
    );
    const created = writeCanary(dir, { label: "desk" });
    assert.match(created.id, /^cny_[0-9a-f]{16}$/);
    assert.equal(readCanaryFile(dir).some((row) => row.id === created.id), true);
    assert.equal(existsSync(join(dir, CANARY_LOCK_FILE)), false);
  });
});
