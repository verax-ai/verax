# Verax

When an AI agent pays, writes or deletes something through a tool, who decided it could, and can you prove it afterwards without trusting the agent's own log?

Verax is an MCP server that sits between an agent and its tools. It runs a tool only after a signed allow is on the local ledger. The policy can also deny a request or hold it for an operator, and a request with an invalid token is turned away before the policy sees it. The ledger stays on the machine Verax runs on.

```sh
npx @verax-ai/body demo
```

![verax demo in a terminal: an allowed memory write, a signed refuse, and a payment authorization held until the operator answers y and types the amount](docs/demo.svg)

- **Signed decisions.** Verax signs the allow, deny and defer decisions it writes to the ledger; a refusal is kept the same way as an approval.
- **A person can approve a deferred call,** at this machine or, with the operator door set up, from another device with a passkey.
- **Spend authorization.** With a spend rule configured, a spend request that passes every check (scope, payee, currency, amount, and the daily cap and call limits if set) still waits for an operator; one that fails a check is refused. Verax records the authorization; it does not move money.
- **Check it without us.** `verax verify <stateDir>` reads the ledger back offline, with no Verax service involved; `--key` checks decision-record signatures against a public key you already hold.
- **Install the npm packages offline** on a host that cannot reach the registry: [docs/OFFLINE_INSTALL.md](docs/OFFLINE_INSTALL.md).

What it does not do: it decides only for calls that go through it, and it does not make a model safe. No independent audit has been done.

```sh
npm install -g @verax-ai/body
verax doctor
```

**Found a way through?** Tell us privately: [SECURITY.md](SECURITY.md#reporting-a-vulnerability). The bug bounty has ended. We may name reporters, with their permission.

> On 0.14.0 or earlier, read this before you upgrade to 0.14.1: [from 0.14.0](docs/STATUS.md#upgrading-from-0140) · [from 0.13.1](docs/STATUS.md#upgrading-from-0131) · [from 0.13.0](docs/STATUS.md#upgrading-from-0130) · [from 0.12.0](docs/STATUS.md#upgrading-from-0120).

Listed on: [npm](https://www.npmjs.com/package/@verax-ai/body) · [Glama](https://glama.ai/mcp/servers/verax-ai/verax) · [MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.verax-ai/verax) · [MCP Market](https://mcpmarket.com/server/verax) · [mcp.so](https://mcp.so/servers/verax) · [Docker Hub](https://hub.docker.com/r/veraxai/verax) · [AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-metwydss4u5im) · [Zenodo](https://doi.org/10.5281/zenodo.22811593)

[![agora](https://openforallofus.com/badge/io.github.verax-ai/verax.svg)](https://openforallofus.com/tools/io.github.verax-ai/verax)

By [VERAX Teknoloji](https://verax-ai.com). Sister projects:
[Conarium](https://github.com/dogrucanemek-alt/conarium) ·
[Tugra](https://github.com/dogrucanemek-alt/tugra) ·
[Cedulon](https://github.com/dogrucanemek-alt/cedulon). Decision records use
the Cedulon record format.

How Verax compares, dated 15 October 2026: of 40 projects that gate, log or
approve an agent's tool calls, nine are compared on four questions with a
source for every cell, and the page says where Verax falls short:
[verax-ai.com/compare.html](https://verax-ai.com/compare.html).

## See it run

The recording at the top is the output of one run in a terminal where the approval
question was answered `y` and the amount was typed. That run took about a
second; it is played back slowly here so it can be read.

What it prints, without a terminal to answer the approval question:

```text
verax demo

memory.put / memory.get
  allowed; two signed records

message.send -> ops@blocked.test
  refused egress-blocked (signed)
  ref 6c6e4925-b769-4a8b-8fc4-e2443613a5b6

spend 100 minor USD sample-merchant
  held
  no terminal to ask, so it stays held (run this in a terminal to be asked)

audit.explain of the refuse
  finding none
  trust-root own-key
  chain and signatures read back

records  5
effects  3
ledger   removed on exit (run with --keep to keep it and check it with verax verify)

Not shown here: data masking arrives with a downstream server such as Conarium; statement reconciliation needs a real statement (verax reconcile).
```

Node 22.6 or newer, `@verax-ai/body` 0.2.1 or later. The command records an
allowed memory write and read, a
signed refuse of a message to a host off the policy list, and a payment held
for the operator on this machine (approved when the terminal answers `y` and
then types the amount, `100`; up to 0.5.0 the demo did not print that second
question).

`--keep` leaves the temporary ledger on disk. `verax verify <dir>` reads it
back without a body, as in [Read the ledger back without us](#read-the-ledger-back-without-us).
To keep it and check it:

```sh
npx @verax-ai/body demo --keep
npx -y -p @verax-ai/body verax verify <the directory it printed>
```

## Start with the panel

In a normal terminal, with Node 22.6 or later:

```sh
npx @verax-ai/body install
```

It asks once, then sets Verax up in your own account, runs it in that terminal and opens the operator panel in your browser. (Where an administrator has installed Verax already, it opens the panel of that install instead, if that panel is on.) Type the code from the terminal there, enroll a passkey, sign in, and the panel shows the line that connects your agent. The same command the next day goes on with the same records. A Verax that runs in your own account stops when you press Ctrl+C or close the window, and its records stay on this machine, under `~/.verax/local`. A service that an administrator installed goes on running.

An agent that runs in your account can reach those records and approve its own calls. For work that matters, install it as an administrator, as below.

When an administrator has installed Verax on this computer, type `verax panel` in a normal window, not as administrator. It prints the panel's address, checks that what answers there is the panel the install recorded for your account, and then opens it in your browser. Where the panel is off or that check fails, it says so and opens nothing. The first sign-in asks for a code of 8 digits, good for five minutes: the administrator window of a first install may show one, and `verax panel` shows the command that makes a new one. If the window does not know `verax`, type the administrator's copy in full: on Windows `& "$env:ProgramFiles\verax-cli\verax.cmd" panel`; on Linux and macOS `/opt/verax-cli/bin/verax panel`, which needs `node` on the PATH.

## Connect your agent

Elevated `verax install` and `verax approve` run a copy of this program that only an administrator can change; a copy your account can change is refused. On Windows a passkey approves without an elevated shell: in the panel that `verax panel` opens, or from another device through the operator door (`verax install --operator-door <origin>`). The other way is an elevated CLI `approve`. It has to be run from a separate administrator account, not this account elevated, because a same-user elevated shell inherits that user's environment variables and PowerShell profile, which the agent can set. Clear `NODE_OPTIONS` in that shell (`Remove-Item Env:NODE_OPTIONS`). Start that other account's PowerShell with `-NoProfile` (an elevated shell otherwise runs your `$PROFILE`, which your account can change):

```powershell
npm install -g --prefix "$env:ProgramFiles\verax-cli" @verax-ai/body
& "$env:ProgramFiles\verax-cli\verax.cmd" install
```

On Linux and macOS, run elevated commands from a separate administrator session (a local console, or ssh as an administrator, not a shell the agent's account controls). `env -i` is an extra measure, not the control: an alias or a function in the agent's shell can still take over `env` or `sudo`. Do not use `sudo node`, and do not start an elevated command with `env node`. Sudo the full path of a root-owned Node such as `/opt/verax-node/<dir>/bin/node`. npm is `<node prefix>/lib/node_modules/npm/bin/npm-cli.js`, the official Node 22 archive layout this installer assumes: the prefix is the directory that contains `bin/node`. An elevated verax refuses `NODE_OPTIONS`, a preload flag (`--require`, `-r`, `--import`, `--loader`, `--experimental-loader`), `NODE_PATH`, `NODE_REPL_EXTERNAL_MODULE`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `OPENSSL_ENGINES`, and `NODE_COMPILE_CACHE` when one of them is still set. A preload that already ran and then cleared those names is not visible to that check.

```sh
sudo /opt/verax-node/<dir>/bin/node /opt/verax-node/<dir>/lib/node_modules/npm/bin/npm-cli.js install -g --prefix /opt/verax-cli @verax-ai/body
sudo /opt/verax-node/<dir>/bin/node /opt/verax-cli/lib/node_modules/@verax-ai/body/dist/cli.js install
```

The command installs `@verax-ai/body` from the npm registry into an administrator-owned directory after signature checks, runs that Node, and keeps the ledger under a service account. On Windows the agent token is `%ProgramData%\Verax\agent-token\<your SID>\agent.token` (Administrators and SYSTEM have full control, your SID can read the file and read-execute the directory). On Linux and macOS a child process running as your uid writes `~/.verax/agent.token` from its stdin. It prints the Claude Code line that reads that file. Port 8787 taken? `verax install --port 8797`. Node must be the all-users installer from nodejs.org on Windows; a Node your account can rewrite is refused. On macOS the remedy extracts the official tarball as root into `/opt/verax-node` (root:wheel, not group- or other-writable). On Linux the same place, `/opt/verax-node` (root:root), which SELinux labels `usr_t`. On SELinux systems install requires Node labelled `bin_t` or `usr_t` (distribution Node is; a tarball under `/usr/local/lib` is not) and prints the one-line fix. The service then runs in `unconfined_service_t`. The service account and the file permissions are the boundary.

Approve a held call with `verax approve <ref>`, in the panel that `verax panel` opens, or, when the install named an origin with `--operator-door`, from another device through the operator door with a passkey enrolled by a pairing code from `verax operator enroll`. On Windows run the approve from a separate administrator account, not this account elevated, in a `-NoProfile` PowerShell after `Remove-Item Env:NODE_OPTIONS`: `& "$env:ProgramFiles\verax-cli\verax.cmd" approve <ref>`. Linux and macOS: that separate administrator session, then `sudo /usr/bin/node /opt/verax-cli/lib/node_modules/@verax-ai/body/dist/cli.js approve <ref>` or `sudo /opt/verax-node/<dir>/bin/node /opt/verax-cli/lib/node_modules/@verax-ai/body/dist/cli.js approve <ref>`. The `<ref>` is in the answer the agent got; for a state directory of your own it is `verax approve <stateDir> <ref>`. Uninstall the same way, with `uninstall` in place of `approve <ref>` or `install`. **A full `uninstall` deletes the ledger, the record keys and everything else in the code and state directories, your own files and mounted disks included.** A directory elsewhere that `VERAX_KEYS_DIR` or `VERAX_MEMORY_HEAD_DIR` names stays, with what is in it: on Linux and macOS give it to root first, because an account made later can get the number of the service account. To upgrade or to keep the records, do not start with it: update the administrator's copy to 0.14.1 first and follow [the steps](docs/STATUS.md#upgrading-an-installed-service). On Linux and macOS, `uninstall --keep-state` of 0.13.1 can delete the service account.

The parts of a setup in your own user, which is not a boundary, by hand:

```sh
verax init --local ~/.verax
verax serve --env-file ~/.verax/verax.env
```

```sh
claude mcp add --transport http verax http://127.0.0.1:8787/mcp --header "Authorization: Bearer $(cat ~/.verax/local-issuer/agent.token)"
```

The token can read and write memory through the gate; it cannot approve. The shipped policy refuses `spend` until you add a rule for it; a call your policy holds waits for `verax approve` on this machine, or for an approval through the operator door when one is set up. See docs/THREAT_MODEL.md.

### With Conarium

`@verax-ai/body` 0.2.2 and later accepts `--with-conarium`. 0.2.1 does not
carry the flag. The flag has `npx` download `@conarium-ai/core` from npm and
run it as a child process; that needs a network.

Conarium masks the rows, and its sample policy denies its `public.secrets`
table. Verax puts each call through the same gate as its own tools, keeps a
signed record and a hash of the answer, and refuses a downstream tool the
policy does not name before the child sees the call. When Conarium marks its
answer as an error, the body tells the caller that it did, not what it said.
Do not count on that for a secret: the text of a protocol error goes through.

What it prints, without a terminal to answer the approval question:

```text
verax demo

memory.put / memory.get
  allowed; two signed records

message.send -> ops@blocked.test
  refused egress-blocked (signed)
  ref 6c6e4925-b769-4a8b-8fc4-e2443613a5b6

spend 100 minor USD sample-merchant
  held
  no terminal to ask, so it stays held (run this in a terminal to be asked)

conarium.query customers
  allowed; masked by Conarium before the rows left it
  measured [MASKED_PII] on every email and card

conarium.query public.secrets
  allowed by this gate; Conarium answered with an error and no rows
  recorded as a failed call

conarium.list_tables
  refused no-rule (signed)
  refused by this gate; the downstream server never saw the call

audit.explain of the refuse
  finding none
  trust-root own-key
  chain and signatures read back

records  8
effects  5
ledger   removed on exit (run with --keep to keep it and check it with verax verify)

Not shown here: a real database (these are Conarium's sample rows); statement reconciliation needs a real statement (verax reconcile).
```

## What ships

| Package | What it is |
| --- | --- |
| [`@verax-ai/body`](https://www.npmjs.com/package/@verax-ai/body) | The MCP server and the `verax` command: serve, `install`, `panel`, `uninstall`, `init`, `doctor`, `approve`, `operator`, `downstream`, `reconcile`, `witness`, `halt`, `resume`, `unlock` (`desktop` is not released yet). |
| [`@verax-ai/proxy`](https://www.npmjs.com/package/@verax-ai/proxy) | The decision proxy the body is built on: policy, signed records, ledger, `explain`, reconcile. |
| [`@verax-ai/inventory`](https://www.npmjs.com/package/@verax-ai/inventory) | The roster document a body serves and the panel lists, with its strict parser. |

The three packages are published together and carry the same version;
`npm view @verax-ai/body version` names the released one. The body is also
listed in the MCP registry as `io.github.verax-ai/verax`. What the version
in this tree carries, what it does not, and the test holding each row up
are in the capability matrix at the top of
[`docs/STATUS.md`](docs/STATUS.md).

## Read the ledger back without us

A ledger only the vendor's running service can read is evidence a buyer
rents, not evidence they hold. `verax verify` reads a state directory on
its own — no body listening, nothing on the network — and states each
check on its own line, because they fail separately. On a copy of the
ledger `npx @verax-ai/body demo --keep` leaves behind, 0.6.0 prints:

```
$ verax verify ./verax-state
ledger        ./verax-state
decisions     5
effects       3 (3 bound to a decision, 0 with none)
signatures    5 verify, 0 do not
chain         unbroken
verified with the key carried in these files
              verified against the key carried in the records themselves: this shows the files are internally consistent, not that the key was ever trusted. Pin a key you hold to check that.
effects with the key carried in these files
              verified against the key carried in the self effects themselves: this shows the files are internally consistent, not that the key was ever trusted. Pin a key you hold to check that.
same-org with no key
              no same-org effects, so no witness key was used
checkpoints with no key
              no checkpoints, so no checkpoint key was used
index: 5 ref(s), each still a decision
effect completeness checked
inputs: 5 record(s), each with its inputs row
tail: no checkpoint; removing the newest records with their effects is not detectable from these files
control: no control records
anchors: none (no checkpoint is registered with a transparency service)
approval signatures  signed-verified 0 | signed-failed 0 | unsigned-http 0 | cli 0
              no operator key was found in these files
control signatures   signed-verified 0 | signed-failed 0 | unsigned-http 0 | cli 0 | file 0
starts        1; largest gap none; previous beat missing at 1792241614080; 1 of 1 signed verify under the in-ledger record key

VERIFIED (internal consistency only)
```

This run approved nothing and halted nothing, so both signature counts are zero; an
approval given through the operator door is counted on the `approval
signatures` line ([remote approval](docs/design/remote-approval.md)). `tail`
and `anchors` are about checkpoints, below. `starts` summarizes the
heartbeat ([Watch for silence](#watch-for-silence)).

The `verified with the key carried in these files` pair is the point. Checking a ledger against the key
lying next to it proves the files agree with each other and nothing more —
anything able to write the ledger could write that key too. Pass
`--key <public.pem>` to verify decision records against a copy you hold, and
the answer says `a key you supplied` instead. Effects are signed with a
separate key. A `self` row is checked under the effect key: `--effect-key <public.pem>`
when you pin it, otherwise one key taken from the first `self` row. A `same-org`
row is checked under a witness key: `--witness-key <public.pem>` when you pin it,
otherwise one key taken from the first `same-org` row. `--witness-key` is
repeatable, and each `same-org` row must verify under one of the keys you pin:
the witness signs effect extracts under `keys/witness-extract.public.pem` and
checkpoints under `keys/witness.public.pem`, so a ledger it wrote before and after
it held the extract key needs both. Unpinned, two keys are taken only when the
rows switch once from the key of a checkpoint that verified to a key no other
role holds, and the line says so. In `--json`, `witnessTrust.publicKeyPem` is the
first witness key, and `witnessTrust.keys` lists each key with the rows it
answered (`rows`, `refs`) when there is more than one. Pinning `--effect-key` while
a `same-org` row is present requires `--witness-key` as well, and pinning
`--witness-key` while a `self` row is present requires `--effect-key` as well;
otherwise the result is not verified. Each of those lines says the
same thing: the files agree with each other, not that the key was ever yours.
The last line says it too: `VERIFIED (internal consistency only)` while any key,
operator credentials included, came from the files; `VERIFIED (tail not covered: ...)`
while newest records have no checkpoint over them; `VERIFIED (rollback not checked:
no anchored checkpoint)` without a receipt, and `anchor receipts not checked` there
when the files hold receipts and no `--anchor-key` was given; and
`VERIFIED (rollback not checked: the anchor service was not asked for a newer
checkpoint)` with all of those in place. There is no bare `VERIFIED`: a receipt
shows that its checkpoint was registered, not that it was the last one. Where
the verdict rests on conditions, the line ends with the first of them and how
many more there are: `; conditional: extract-root-same-operator and 4 more`.
Checkpoints are signed by the witness key. Every checkpoint row is checked under one key: `--checkpoint-key <public.pem>` when you pin it, otherwise one key taken from the checkpoint file, with the same note that agreement is not trust. The tail counts only checkpoints whose signatures verified. Someone who can rewrite the files can still roll that file back to an older valid prefix together with the records after it; only a checkpoint held elsewhere detects that. `--json` prints
the same result for a
pipeline; the exit code is 0 when it verifies and 1 when it does not, and a
directory with no ledger in it is never quiet success. A directory it is not
allowed to read ends with 77 and one plain sentence, with `--json` too.

Records are COSE_Sign1 with algorithm `-19` (Ed25519, RFC 9864), not the
older polymorphic `-8` (EdDSA). Some COSE libraries do not know `-19` yet:
as of go-cose 1.3.0 and pycose 1.1.0 both reject it, and support is tracked
in [go-cose#224](https://github.com/veraison/go-cose/issues/224) and
[pycose#126](https://github.com/TimothyClaeys/pycose/issues/126).
`verax verify` does not depend on either library.

### Verifiers other than ours

[`test-vectors/`](test-vectors/README.md) is a frozen set of ledgers, each with
the verdict and the stage a verifier should report. Two people have run the set
at `vectors-v1` with verifiers of their own and posted the results:

- Tymofii Pidlisnyi (Agent Passport System), with a runner in the APS
  conformance suite: a partial, stage-by-stage comparison across all 16
  vectors, not a whole-ledger verdict
  ([run](https://github.com/mirjak/audit-bof-preparation/issues/9#issuecomment-5972115527)).
- Roberto Locatelli (cryptovalid-opencore), with clean-room checkers written
  from the drafts, the RFCs and the vector README: with the checkpoint verified
  under the witness key, 16 of 16 verdicts and 15 of 16 first failing stages.
  One of those matches came from a rule added after reading the vector, as the
  run itself states
  ([run](https://github.com/mirjak/audit-bof-preparation/issues/9#issuecomment-5979503944)).

A matching run shows that another verifier reads these encodings and reaches
the same verdict at the same stage. It is not an independent audit of the body.

## Rehearse a policy before switching it on

`verax policy rehearse --policy <file> [--since <duration>] [--brain <id>] [--json] <stateDir>`
reads the ledger and re-evaluates each recorded decision under that policy.
It writes nothing and runs no tool. The table lists how many decisions stay
the same and how many move, for example allow to deny or allow to held
(`held` is the ledger's defer). A record that is not a policy decision, such
as an operator's approval, is left aside. When the rehearsed policy's hash is
the hash on the record, the decision is unchanged. Otherwise a decision the
rehearsal cannot reproduce is counted as not rehearsable, never as changed or
unchanged: a rule that needs an argument, a counter, free space or text
the record does not keep; a data-class policy, because the proxy refuses
arguments deeper than 64 before any rule and the record does not keep
them; a higher disk limit than the recorded policy, which the proxy checks
before any rule; an allow or a hold
whose recorded policy snapshot is missing or unreadable; a deny for
memory.get or audit.explain that would become an allow or a hold, because
the tenant gate reads arguments the record does not keep; or a timestamp
outside -8.64e15..8.64e15. Exit 0 when no rehearsed decision changes, 1 when
one changes or a ledger line had to be left out (it may be one that would
change), and 2 on usage or a read error.

A rehearsal shows what the recorded calls would get. It says nothing about
calls that were never made. The detail is in
[docs/design/policy-rehearsal.md](docs/design/policy-rehearsal.md).

## Install

```sh
npm install -g @verax-ai/body
verax --help
verax doctor
```

A host that cannot reach the npm registry can install from an offline bundle; the steps are in [docs/OFFLINE_INSTALL.md](docs/OFFLINE_INSTALL.md).

On an account where every process is elevated (the built-in Administrator, or `EnableLUA=0`), a command from a user-writable npm prefix is refused; use the administrator-owned copy at `%ProgramFiles%\verax-cli`.

Node 22.6 or newer. The body speaks MCP over Streamable HTTP at `/mcp` on
`VERAX_BIND` (default `127.0.0.1:8787`) and needs an issuer, a JWKS URL or a
JWKS file, an audience, a state directory and a policy file before it listens;
`verax doctor` names what is missing. The variables and the run steps are in
[`packages/body/README.md`](packages/body/README.md).

## Tools

The policy decides which of these a token's scopes may call;
`packages/proxy/policy/default.json` denies what it does not name.

| Tool | Description |
| --- | --- |
| `memory.get` | Reads one memory item behind the gate, stored per tenant. |
| `memory.put` | Writes one memory item behind the gate, stored per tenant. |
| `audit.explain` | Reads a decision back from the signed ledger, with its chain, its signatures and its findings. |
| `message.read` | Reads the inbox. |
| `message.send` | Writes to the outbox; reaches only hosts the policy allow-lists. |
| `spend` | Authorizes a payment and records it, under a cap, a payee list and, if set, a daily limit from the policy. One that passes every check, the currency included, always waits for an operator; one that fails a check is refused. The body does not move money. |

## Session taint

One session is the SHA-256 of the tenant key and the JWT `jti`. Session tracking applies to a call that carries a `jti`. Every call through the served body does: the body refuses a token with none, and every other `jti` is a session, including a long one or one with a control character. An in-process caller of `proxy.call` without a `jti` is not tracked. After `message.read` returns, a later `message.send` or `spend` on that same session is held for an operator, even when the rule would allow the send; with `"sessionTaint": "deny"` in the policy it is refused. `spend` was already held; the record then also names the call that tainted the session. `verax taint clear <stateDir> --session <jti>` clears the session that `jti` names when only one session has it; a `jti` over 4,096 characters or with a control character is named by the session's own hash instead. The same `jti` on another tenant is a different session, and one clear does not open both. The body signs that clear on its next sync. A tool call cannot clear it. `verax explain <stateDir> <ref>` prints the decision and the reason. When that call's inputs name a taint source, it also prints the source and the rule.

By default `memory.get`, `memory.put` and `audit.explain` do not taint a session and are not egress. A downstream tool nobody labelled is treated as both, unless the policy says `"unlabelledDownstream": "neither"`. `verax doctor` names it, or its server when the document lists no tools. The operator can label a tool in the policy (`toolLabels`) or in the downstream document (`labels`), including an empty list.

This follows sessions Verax can see. An agent that splits work across sessions, or across tokens it controls, is outside this rule. Content a tainted session writes with `memory.put` does not carry the taint: a later session that reads it with `memory.get` starts clean. The design is [docs/design/session-taint.md](docs/design/session-taint.md).

## Model pin

A brain may name its model on the inventory roster. `id` is the model
identifier. When the weights are a file on this machine, `weights` is
that path. `verax model pin --file <roster> --brain <id>` hashes the
file, shows the digest, the size and the path, and writes a
content-addressed manifest beside the roster only after the operator
types `yes`. The roster is not edited. The operator copies the printed
`"pin": "sha256:..."` line onto that brain. A hosted model has no
weights file, so the pin records the identifier only.

Verax hashes a pinned weights file when it starts, and again on a later
check when the file's identity, size, modification time or change time
differs from its last measurement. It does not hash the file on every
decision while those are unchanged. If the file is missing or cannot be
read, changes while it is hashed, or its bytes no longer match the pin,
or the pin manifest does not match the declaration, Verax
writes a signed `verax.model-incident.v1` envelope with the record key
and refuses that brain's decisions until the operator pins again. The
finding is `model-weights-changed:<brain>` or `model-pin-invalid:<brain>`.
The envelope names the brain, the pinned digest (or `pin` when the
manifest itself cannot be used), and the digest Verax just computed, or
null when the file could not be hashed. It does not halt the other
brains. This is not a `verax.incident.v1` record: that purpose stays a
global memory-integrity halt. When an alarm webhook is configured, the
same envelope is posted through the alarm outbox. A mismatch already
present at start stops the start, as `downstream-definition-changed`
does. Before that, Verax tries to write the signed envelope. When it is
written and an alarm webhook is set, the envelope goes to the outbox and
Verax tries one delivery. An envelope that was not delivered stays in
the outbox.

A roster file that is missing is no model declaration. A roster file
that exists and cannot be read, is not JSON, or does not parse,
including another brain's `state`, stays absence with its reason unless
model pinning is in use. Pinning is in use when a manifest file is in
the `models/` directory beside the roster, this process's last good
read had a brain that declared a model, or the state directory records
a verified pin or a pin refusal. Then the start stops with
`model-roster-invalid`. While running, that failed read refuses
a brain that declared a model in the last good read or has a recorded
pin refusal, and, before the first good read, a brain with a recorded
pin or a manifest in `models/` that names it. Other brains,
including a brain the roster does not name, are recorded with no model
unless that call carries a measured digest from the signed defer.
`verax approve` builds a fresh gate, so it has no last good read. When
the roster is invalid and a manifest in `models/` names the brain,
the state directory records its last verified pin, or the signed defer
row that matches the decision carries a measured digest, approve leaves
the request pending until the roster can be verified. The body's own
approval gate counts a measured digest on that signed defer after the
process has already started, including when that start found no manifest
and no pin record, and leaves the request pending while the roster is
invalid. A missing roster file stays no declaration. Neither condition
clears a recorded pin refusal.

`verax verify` and `verax doctor` read each model incident and say
whether its signature verifies. `verax verify` and `verax explain`
show the model identifier, the measured digest or `none`, and the
expected weights digest when recorded on a refusal. They read
these fields from the inputs row whose hash is the decision's
signed `inputsHash`. When that row was changed after signing, `explain`
says `model unverified`, and `verify` reports the row and prints no model for
it. A ledger written before this field still verifies.

The digest on a decision is a hash Verax computed, or
null. `source` is `measured` only when the digest is the one Verax
last computed for that file: when the process started, or when its
file identity, size or timestamps last changed (`verax approve` computes
it each time). The expected digest is stored in `expectedDigest` when
known, including when no stable measurement was available. A manifest
for the same brain and model still supplies that digest when its
weights path does not match the declaration, and when the roster drops
the weights field while the manifest still carries one; that refusal
records `digest` null.
A model carried from an earlier row when the gate returns
nothing is `declared` with `digest` null. A missing or unreadable
weights file is not recorded as the pinned digest with `measured`.

For a hosted model Verax records the operator's declaration and cannot see which weights answered.

## Tool description scan

When `verax downstream pin` lists a child, and again when a downstream attaches,
the body scans each selected tool's name, its description, and every key and string value in its
input schema. The list is fixed. It flags phrases that address the model, another tool's name from
this child or another child, `.ssh`, `.env`, `id_rsa`, `credentials`, a URL, an e-mail address,
and a description longer than 2048 UTF-8 bytes. At pin time the other children's names come from
their configured tool lists or from manifests whose digest checks; at attach they are the tools
actually attached. Without `toolDescriptionFindings` on the policy, or with
`"toolDescriptionFindings": "record"`, the body attaches and writes one stderr line per child
with the finding count and ids. `"toolDescriptionFindings": "refuse"` on the policy
stops the body's start unless each child's `ackFindings` lists every finding id. The pin manifest records
`descriptionRules` and `findings`. A manifest from before this list has no
`findings` field; a later pin reads that as none when it compares findings, and attach
computes the findings from the live tools. The scan cannot prove a description is safe. Other words for
the same instruction are not flagged, and annotations, titles, `_meta`, tool results and error text are not
scanned. Rule list 1 is in [docs/design/tool-pinning.md](docs/design/tool-pinning.md).

## Cryptographic inventory

`verax crypto` prints one inventory of this process. It names the Node
version, the OpenSSL version and the body version, profiles of algorithms
the code names, metadata from a state directory or an env file the operator
passes, and at most one stored header each for a decision, a checkpoint and
an anchor receipt. A stored header is the algorithm id in one file tail. The
command does not check that signature, the rest of the ledger, or which
process wrote the line.

The default is text on stdout. `--json` prints the same report. `--format cbom`
prints CycloneDX 1.6 JSON; a shell redirect stores that stream as a file. A
row with a named algorithm is a cryptographic asset. `X25519MLKEM768` is
recorded as that hybrid and as ML-KEM-768 and X25519.

`--probe-tls` opens a direct TLS connection to each configured HTTPS endpoint,
16 different ones at most (the rest are marked `probe-limit`), and records the
negotiated key-exchange group, the TLS version, the cipher, and the kind and
size of the peer certificate's public key. It sends no HTTP request. A hybrid
group describes that handshake's key exchange. It does not describe the socket
a Verax request uses, inbound TLS, or whether a service authenticates with a
post-quantum algorithm. Without the flag the command opens no connection.

The command does not read a private key. A code profile is support in the
source, not evidence that an installation used that algorithm. A public key
file is not evidence that the matching private key is present or that a
service is using it.

## Amount condition on a rule

A rule may carry an `amount` block. It names the argument that holds the
amount, a currency of three capital letters, and either a `currencyArgument`
that must equal that currency or no currency argument, in which case the
currency is fixed. `max` is a decimal string. At or below that maximum the
rule's mode applies. Above it the call is held when `above` is `approve`
and refused when `above` is `deny`. A missing or malformed amount is
`amount-invalid`. A currency that differs is `amount-currency`. When the
rule names no `currencyArgument`, a call that carries its own `currency`
with a different value, or a value that is not a string, is
`amount-currency` as well, and the tool does not run. A call with no own
`currency` property still matches the fixed currency. The block is refused
on `spend`, which keeps its own cap. A policy file with no `amount` key is
unchanged.

## The reference an operator approves

An approval can be used once, in any session of the tenant whose call was
held. The retry has to reach the body before the deadline, and the tool, the
arguments digest and the policy hash have to match the held call. The policy
is applied to the retry again, with the scopes of the token that it comes
with: a token that lacks a scope the rule asks for is refused. A caller of another tenant who presents that ref does not run
the tool. The same ref with
different arguments is `ref-reuse`.

`verax approve <short-ref>` refuses as `ambiguous-ref` when that short ref
matches more than one pending row, and approves nothing. It prints the
full refs. Passing one full ref approves that row only, unless it is also
the end of another waiting ref: settle the longer one first.

A pending approval is voided by a policy edit: the release is
`policy-changed` and the tool does not run. The caller makes a fresh call.
A release whose caller is not the tenant on the held inputs and on the
operator's allow is `principal-mismatch`. A 0.12.0 ledger with two callers
sharing one unscoped ref no longer releases either of them. If the start
mark cannot be written, the decision is `in-flight-unwritable` and the
tool does not run. A release that started and never recorded its effect
is `outcome-unknown` on the next retry. Since 0.14.0 the ledger records
that an approval is used, before the tool starts, and `verax verify` tells
an approval nobody used from a call whose effect row is missing. An
approval that an earlier version signed is judged as before, until its
call is started under 0.14.0.

## What the body does beyond the gate

Each line below is a row in the capability matrix in
[`docs/STATUS.md`](docs/STATUS.md), where it is stated against a version,
with what it does not do and the test that fails when it stops being
true.

- Approval: a held call is approved with `verax approve` on this
  machine (while the body runs, a command that was queued answers
  `approve-queued`, and the body writes the outcome to
  `approval-commands.applied.jsonl` or names it on stderr; after
  `approve-failed` look there before you send it again, because the command
  may still be applied), or through the operator door from another device with a passkey
  and an assertion for that request; the door is off unless an origin is
  named for it. A short ref that matches more than one pending row is
  `ambiguous-ref` and approves nothing. A policy edit voids a pending
  approval (`policy-changed`). A release for a caller who is not the tenant
  on the held inputs and on the operator's allow is `principal-mismatch`.
  On Windows the CLI approve runs from a separate
  administrator account. In a setup in your own account the panel approves
  with a passkey. The approver's operator id is bound into the signed record
  by hash.
- Witness: `verax witness` signs effect rows from a second process and writes
  durable checkpoints; without it the witness class is `self`, or `third-party`
  where a downstream server's own signed receipt was accepted.
- Halt and revoke: `verax halt` refuses every further call that reaches the
  gate, with a signed deny if the body can still write one, and does not stop
  a tool that runs already;
  a request with a revoked token id is refused before any record is written.
  A call that was already waiting in the body when its token was revoked or
  ran out does not run either, and the body records that if it can still write.
- Reconcile: `verax reconcile` matches recorded spends against a card
  statement export and names the matched, ghost and authorized-but-unpaid
  rows.
- Tenant key: memory and inbox are stored under a key derived from the
  token's issuer and subject, and its `tenant` or `org` claim; another tenant's
  id is answered with a signed deny.
- Bounds: rate and daily counters, a disk-low refusal (HTTP 507) when a deny
  could not be recorded, and an egress allow-list; counters that cannot be
  read fail closed.
- Doctor and heartbeat: `verax doctor` names what is missing or stale before
  the first call finds out.
- Downstream HTTP: an HTTP downstream must require a credential that only
  the Verax service holds, set in `headers`. A body without a JWKS file
  refuses one that has no credential in `headers`, that answers an
  `initialize`, a `tools/list` or a `tools/call` sent with none of those headers
  (`downstream-http-credential-required:<prefix>`), or whose probe cannot
  decide (`downstream-http-credential-undecided:<prefix>`). A body with a
  JWKS file refuses in the same cases when `VERAX_INSTALLED=1` (an
  administrator's `verax install` writes it into `verax.env`). The probe's `initialize` is the one
  the real connection sends: the same client name and version, the same
  capabilities, the same protocol version, and the same `Accept` and
  `Content-Type`, with none of the configured headers. It reads the stream
  as it arrives and counts only the message whose `id` is its request. A JSON-RPC `result` is enough
  (`"error": null` counts), and a 2xx that times out after the headers,
  passes 1 MiB before that message, or does not parse, is refused as
  `downstream-http-credential-required`. Only 401 and 403 count as the child
  refusing the probe. Any other status, a JSON-RPC `error`, a connection
  error, or a timeout before the headers is
  `downstream-http-credential-undecided`. `"unauthenticated":
  "acknowledged"` is the only way to attach it anyway, and that field is
  part of the pin. `verax doctor --env-file` loads the file the way `verax
  serve --env-file` does, fails when the probe sees a result or cannot
  decide, and warns for an acknowledgement. Doctor does not open `verax.env`
  unless the flag names it. `verax init --local`, and `verax install` in
  your own account, do not write `VERAX_INSTALLED` and only warn; at attach
  that warning is one line on stderr. A probe that passes shows that the downstream refuses these three
  requests when they come without a credential. It cannot check where else
  the downstream's own credential is stored, or which process listens on the
  port: over plain `http`, one that takes the port is sent the credential.

### Watch for silence

The running body pulses even while idle (10 s by default;
`VERAX_HEARTBEAT_EVERY_MS`, minimum 1,000 ms). Start rows in `starts.jsonl`
record gaps from the previous beat; `verax verify <stateDir>` summarizes
them offline. Since 0.5.0 start rows are signed by the record key.

```sh
verax watch ./verax-state --max-silence 30s
verax watch ./verax-state --once
verax watch --url https://host/healthz --token-file ./audit.token --once
verax watch ./verax-state --on-silence exec --exec "node isolate.mjs"
```

An unreadable, stale or far-future beat is silence. A local watch halts by
default; recovery never resumes it. An operator must use the existing
resume path. Remote watch reports silence and cannot halt remotely. Tokens
are read only from files; HTTPS is required except on loopback. An exec
command runs once per silence episode with `VERAX_WATCH_REASON` in its
environment, without a shell. Quote executable/arguments containing spaces.
`--once` exits 0 live, 3 silent or 2 on usage errors. Without it the watch
goes on, polls at `max-silence/3` and prints one JSON line per silence episode
and one per recovery. A remote watch with no `--exec` ends at the first
silence with exit 3, and so does a local one whose halt cannot be written.
Run it where the operator chooses; a same-host watcher shares that host's
trust and is not independent evidence if both ledger and watcher vanish.

### Canary

`verax canary add` prints a fake credential once and stores it
under the state directory, for its owner alone (on Windows also for
Administrators and SYSTEM and, in the state directory of an installed
service, for the account of that service). Put that value where an agent
would look: an environment file, a document it can read, or
`verax canary plant memory <id>`, which writes an ordinary memory note.
The body must be stopped. If it is running, the command refuses with
`canary-plant-body-running` and writes nothing.
Before a tool runs, a call that carries the value, or the same value in
base64 or base64url (including inside a longer run), hex in any letter case
(a query value, a path segment, or a `0x` prefix), or split across
whitespace, is a signed deny and, unless policy sets `canary` to
`deny`, a halt. A JSON number is read as its decimal digits, including
a number in an array; digits that do not survive that conversion are a
different value. Percent-encoding is read by decoding the text up to
three times. An invalid `%` sequence is left as it is, and `+` is also
read as a space. The raw value and the hex and base64 forms are searched
in each decoded form, and in that form with whitespace removed, so a
query value from `encodeURIComponent` or `URLSearchParams` is still the
value when a percent-encoded space or line break splits an encoding.
Ordinary text that does not carry the value is allowed only inside that
scan. With one active canary,
1,000,001 characters or an object 33 levels deep is a signed deny
`canary-unscanned` and does not halt. The raw value is still searched past
these two limits, and a value that is found halts. A request over 1 MiB is
refused before that with HTTP 413, and leaves no decision record.
`verax canary list` shows ids, labels and times, never the values. A
file under `incidents/` records the canary id and the place.
Its purpose is `verax.canary-finding.v1`. It is not signed and no alarm
is sent.

A canary catches exfiltration of the canary itself, not of every secret.

## Connect a client

The body listens on `http://127.0.0.1:8787/mcp` by default. A client
configuration looks like this; the token comes from your issuer.

```json
{
  "mcpServers": {
    "verax": {
      "url": "http://127.0.0.1:8787/mcp",
      "headers": { "Authorization": "Bearer <token from your issuer>" }
    }
  }
}
```

## Status

What the tree carries and what stays unproven is stated, item by item, in
[`docs/STATUS.md`](docs/STATUS.md). Nothing in this repository is a claim
beyond that file, and a paragraph there is not a release. The threat model is
in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md); how to report a
vulnerability is in [`SECURITY.md`](SECURITY.md).

## What else is in the tree

- `apps/panel` is the account-for screen: the overview, the records list,
  the black box and the status view, read from the signed ledger. The
  workspace is private; the page built from it travels in `@verax-ai/body`
  and signs in with a passkey at the panel's own listener. The page Vite
  serves for development uses the code flow. In both the token stays in
  memory and is dropped on refresh.
- `scripts/dev-issuer.mjs` is development only; not a production
  authorization server. It serves `GET /authorize` (PKCE S256) and
  `POST /token`, writes a token to `--out`, and never prints one. It listens
  on `VERAX_DEV_ISSUER_PORT` (default 8790). `NODE_ENV=production` exits.
- `scripts/demo-box.mjs` is development only: one command that starts the
  dev issuer and the body on loopback with a temporary ledger, mints itself a
  short-lived token through the issuer's code flow, and speaks MCP over stdio
  for a sandbox that cannot hold a token of its own, such as a directory's
  build check. The body is not changed by it: every call still passes the
  gate and is recorded, a `spend` within the demo policy's limits is held, and
  no operator is there to approve it. `NODE_ENV=production` exits. Not a deployment.

## Developing

```sh
npm ci
npm test            # guards, build, typecheck, unit and cost suites, panel
npm run pack:smoke  # pack the three packages and install them elsewhere
```

CI runs the suite as a non-root user on Linux and again on Windows, plus the
proxy performance check. Releases go out from the Actions tab:
`release.yml` publishes the three packages with npm trusted publishing and a
provenance attestation, then `mcp-registry.yml` updates the registry record
once npm answers for the new version. Neither runs on push.

Tested on every release on the platforms listed in docs/PLATFORMS.md, each row linked to its CI run.

To contribute, or to report a run on a platform that is not listed, see
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0.
