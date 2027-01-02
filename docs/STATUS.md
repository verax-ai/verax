# Status

This file states what the tree carries and what stays unproven. A
paragraph here is not a release.

The capability matrix below describes the version in this tree, which may
be ahead of the release on npm; additions after that version are stated
separately before the historical record. Everything under
[Historical record](#historical-record) is dated: an entry describes the
commit that added it, not the tree today, and an early phase says things
that later phases replaced. Read the matrix first.

## Capability matrix — 0.14.1

This matrix describes `@verax-ai/body`, `@verax-ai/proxy` and
`@verax-ai/inventory` 0.14.1. It is merged before the packages are
published: until `npm view @verax-ai/body version` answers 0.14.1, the
released version is the one it names, and its matrix is at that version's
tag. The body is also listed in the MCP registry as
`io.github.verax-ai/verax`. `Since` is the earliest version whose tree
already carried that row's guard, this one included, so a customer can
tell a capability that has shipped for three versions from one that
landed in this one. `Guard`
names the test that fails when the row stops being true; the row states
what that test covers, not a wider claim.

| Capability | Since | What it does | What it does not do | Guard |
| --- | --- | --- | --- | --- |
| Policy gate | 0.1.0; unknown keys refused 0.5.0 | No tool runs before a fail-closed policy has allowed the call and that decision is signed and on the disk. A refusal by the policy is recorded the same way. A repeated `_ref` can be answered from the record of its first run, and what is refused before the policy is asked, such as a request without a valid token or a body over 1 MiB, leaves no decision. Since 0.5.0 a policy file that carries a key the parser does not know, or a `spend` block on a rule that is not the `spend` tool, does not load; a snapshot already on disk is still read. | Filter prompt injection. The policy reads arguments only where it is told to: `spend` (currency, cap per call, payee list, daily limit), the recipient host of `message.send` (egress allow-list), the argument that a rule's `amount` names, and all of them with `dataClasses`. It reads results with `resultClasses` and `media`. Otherwise it sees the tool name and the token's scopes. | `policy-fixtures`, `deny-no-effect`, `policy-unknown-keys` |
| Effect record | 0.1.0 | A call that ran leaves an effect row that names its decision: by `effectHash`, and by ref and effect class when the tool threw, for that row has a hash of its own. When the row cannot be written the caller is told `effect-unrecorded`, and `verax verify` names the allow without an effect. | Stop a tool server from writing outside the effect it declared. The row states what the body was told. | `effect-hash-contract`, `record-and-extract` |
| Operator approval | 0.1.0; one winner 0.1.2; signed HTTP approval 0.4.2; the operator door and the wider display class 0.6.0 | A call the policy holds becomes `defer`; `verax approve` on this machine, or the panel after a passkey sign-in (`POST /api/approve`, which needs `verax:approve`), resolves it. Since 0.14.0 `verax install` in a person's own account opens that panel (row *Setup in your own account*). An administrator's install opens its own panel; in a window that is not elevated, `verax panel` prints that address and opens it when this account's record matches (row *Panel listener*). On an administrator's install a held call is approved with the CLI at the machine, the panel after a passkey, or, since 0.6.0, through the operator door from another device, which is off unless the operator names an origin for it (row *Operator door*). Either way the approver's operator id is bound into the record by hash. Since 0.1.2 four parallel approvals of one request leave one allow and the losers answer `already-resolved`. Beside a running body `verax approve` answers `approve-queued`, the body decides at a later call, and what became of a queued approval is on its stderr and in `approval-commands.applied.jsonl`. Since 0.4.2 an HTTP approval requires a passkey assertion when an operator is registered. The challenge is the SHA-256 of a canonical document bound to that defer record, so the assertion cannot be reused for another request. `verax verify` checks each signed approval again against the operator's public key without asking the body. A CLI approval stays unsigned. The panel button asks for a passkey assertion and posts it with the approval. `verax desktop` is still not released. A test produces an assertion with Chromium's virtual authenticator and checks it with the body's verifier. Since 0.6.0 the `verax approve` prompt writes every code point of `DISPLAY_ESCAPE_CLASS` in a held call as an escape: controls and format characters as before, and also the characters that draw nothing (variation selectors, default-ignorable code points, the braille blank, spaces other than U+0020), combining marks, and unassigned, private-use and surrogate code points. In 0.5.1 the prompt escaped only controls and format characters, so a held spend's `reference` could carry text the operator did not see; payee and amount were shown exactly, and the payee list is matched exactly. | Approve without an operator. There is no auto-approve path. A remote approval needs the operator door, an enrolled passkey and an assertion for that request. Sign a CLI approval. Refuse a held call for the characters it carries: the spend gate's refusal class is unchanged, and the prompt shows more without refusing anything new. Release `verax desktop`. Click the panel button in Chromium; the virtual-authenticator test signs on its own page. | `approval-queue`, `admission` (d), `operator-passkey`, `signed-approval`, `webauthn-browser`, `attack-r6` (R6-1b), `operator-door` |
| Operator door | 0.6.0; enroll says it replaced a live code 0.6.1 | A second listener for approving from another device, off unless `VERAX_OPERATOR_DOOR` names an origin: HTTPS, or `http://localhost:<port>` for a trial on the machine, a name and not an IP address. `verax install --operator-door <origin>` and `verax init --local <stateDir> --operator-door <origin>` write it, refusing at install an origin the body would refuse at start and a port that is taken. Behind an HTTPS origin it binds loopback (`VERAX_OPERATOR_BIND`, default `127.0.0.1:8788`); the TLS endpoint in front of it is the operator's. Since 0.14.0 an `http://localhost:<port>` origin is opened on that port, on `127.0.0.1` and on `[::1]`, and a port someone else holds on either stops the start; a host with no IPv6 loopback holds `127.0.0.1` alone. Up to 0.13.1 the door listened where `VERAX_OPERATOR_BIND` said, 8788 by default, whatever port that origin named. It answers fourteen API routes (sign-in, sign-out, the waiting list, the approval and its challenge, halt and resume and their challenges, enrolment, the update check) and its own page (`GET /`, `/door.js`, `/door.css`), and `404` to everything else, `/mcp`, `/api/ledger` and `/healthz` included. Sign-in is a passkey assertion from a credential in `operator-credentials.json` over a challenge the door made for its own origin; a challenge is stateless, good once and for two minutes. A session is a random value the body keeps in memory for ten minutes, so a restart ends every session. Eight are kept at most, and one more ends the oldest. A session does not approve: each approval needs an assertion over that request's challenge, and a resume needs one too; a halt is taken unsigned when the passkey does not answer. While no passkey is enrolled every API route but enrolment answers `403 no-operator`; the page loads, because the screen that takes a pairing code comes before anyone is enrolled. Enrolment takes a one-time pairing code from `verax operator enroll` at the machine: good for five minutes and one enrolment; a new code replaces a live one, and `enroll` says so on stderr; five wrong tries across both enrolment routes end it, and a code that does not hold gets one answer, `pairing-refused`, whatever is wrong with it. Behind a code that holds, `enroll-refused` says why the passkey was not taken. Enrolment asks for no attestation and refuses one. The two listeners take none of each other's tokens. The door answers for its own name or its own loopback address, and refuses an `Origin` that is not its own, and a `POST` without one. Before anything is proved a body is at most 16 KiB, at most 32 are read at once, and one slower than five seconds is dropped; every answer closes its connection. The page loads only its own two files (`default-src 'none'`, `frame-ancestors 'none'`, Trusted Types), keeps the session in memory, writes every value as text, escapes the characters `verax approve` escapes, and lays an agent's text out left to right whatever its script. A held spend is listed with its payee, amount, currency and reference, read by the same function the CLI uses. Install end to end on Windows, Linux and macOS enrols a software passkey through the installed door, signs in and reads the waiting list. | Terminate TLS: the door speaks plain HTTP on loopback. Limit connections or request rate: that belongs at the operator's TLS endpoint, and a caller who keeps the 32 busy can delay a sign-in. Check what device holds a passkey: the pairing code is what vouches for it. Keep a pairing code open against a caller who can reach the door: one who keeps guessing can keep an enrolment from happening, and enrols nobody. Refresh the page by itself: the list is as old as the last request, and an approval for a request that has changed under its reference answers `409 stale`. Have the operator type the amount back, or refuse a spend whose amount cannot be read, as `verax approve` does: the page shows such an amount as unreadable. Hide the summaries from whoever terminates TLS. Protect against the administrator of the host. Reach a body that is off or cut from the network. The door has had code reviews; it has not had an independent attack round. The page has been driven in Chromium with a virtual authenticator, and used from one Android phone to enrol a passkey and approve one held spend; it has not been opened on an iPhone. | `operator-door`, `operator-door-localhost`, `operator-door-page-browser`, `webauthn-registration`, `install-e2e`, `init-local` |
| Panel listener | 0.14.0 | `verax install` in a person's own account sets it up and opens it; `verax init --local --panel-port N` writes its port. An administrator's install opens it at 8790, or at the next free port, unless `--no-panel` is given, or unless `--operator-door` names `localhost`; `--panel-port N` names another port. The invoking account reads `panel.json` and cannot change it. In a window that is not elevated, `verax panel` prints the address in that record, asks what answers there, on `127.0.0.1` and on `[::1]`, to sign a fresh number with the key the record names, and opens the address only when the signature holds. A pairing code is good for five minutes; while no passkey of the panel is in use, an install at a terminal shows one, and an install whose output goes elsewhere shows the command that makes one. With `VERAX_OPERATOR_PANEL_PORT` (1024 to 65535) set, the body opens a listener at `http://localhost:<port>`, on `127.0.0.1` and on `[::1]`, for a browser on the machine itself. On a host with no IPv6 loopback it holds `127.0.0.1` alone. It is the operator door opened a second time, with sessions, sign-in and enrolment challenges and passkeys of its own; the challenge for an approval is made from the held call's row in the ledger, the one for a halt or a resume from the last row of the halt history, and it is the same at every listener. It answers the door's API routes and the reads the main listener gives an audit token (`GET /api/ledger`, `/api/inventory`, `/api/agents`, `POST /api/contest/<ref>`), with the same answers, also on a body in local mode, whose main listener gives them to nobody. It also answers `GET /api/session`, `GET /api/health` and, to any caller, `GET /healthz`, which says `{"ok":true}` and no more. `/api/health` has the ledger's counts, the time of its last decision, whether the body holds its lock, and the products attached behind the gate; when a line with a member named twice keeps it from counting, it is `503`, names the line and has no counts. It also says how the body was set up (`mode`: `installed` after an administrator's `verax install`, `local` after `verax init --local` and after `verax install` in a person's own account, else null) and what an agent on this machine needs (`connect`): the address the body listens on, only when it is a loopback address and the one its tokens are made for, and the token's file as the setup command named it in `VERAX_AGENT_TOKEN_FILE`. The body does not open that file. A body set up before 0.14.0 has no such line, and `connect.tokenFile` is null. `GET /api/report?from=<YYYY-MM-DD>&to=<YYYY-MM-DD>&format=html|json`, with each of the three once and no other, answers with the bytes `verax report` gives for the same days, UTC, with no option: the page of `--out` as a file to save, or the line of `--json`. A report that does not verify is a `200` that says so. It is made by a process of its own, which gets the state directory and the days on its standard input, none of the body's settings, and only reads; the body goes on answering meanwhile. There is one at a time: another caller gets `503` `busy`. It ends when the caller hangs up, when the session that asked for it ends, when the body closes, and after 10 minutes (`503` `report-too-slow`; `verax report` at the machine has no such limit). A process that ended without a whole report is `500` `report-failed`, with the reason in the body's own log. At `/` it serves the panel's page, to any caller, from the installed package: the files `dist/panel.json` lists, by their exact paths and with nothing resolved, read into memory at start. When one is missing or is not the file that was built, the body does not start, says which, and exits 78. Asked for at `127.0.0.1` or `[::1]`, the page is a `302` to the same path at `localhost`, the one name its passkeys work at. The page enrolls a passkey with the pairing code, signs in with it, and keeps the session's token in memory only. It marks its own polling with `x-verax-poll`, and leaves the mark out for what a person did and for the next read after a click, a key, a scroll or a touch. It says two minutes ahead that the session is ending. When the session ends, by the clock, by sign-out or because its passkey was taken out of use, the page takes everything it read from the ledger off the screen and asks for the sign-in. It counts the time left on the careful side, from when it asked and two seconds short, so that with a browser that keeps its timers it is not later than the body; a slow answer makes it earlier, and what is pressed in the last seconds can come too late. The page loads its script, style, pictures and fonts from its own origin and asks no other for anything, under a content security policy that allows nothing else. `POST /api/identity` signs a nonce with the panel key of this install, so that `verax panel` knows the panel before it opens it; a panel without that key does not have the route. Everything else is `404`, `/mcp` and the door's page included. `verax operator enroll --state <dir> --panel` gives the pairing code for it. The code and the passkey carry `for: "panel"` in their files. The door, the main listener and the development issuer refuse both, and the panel refuses theirs, so a passkey used at the door is enrolled again at the panel. A code tried at the wrong listener counts as a wrong try. A session ends 15 minutes after the last answer with a status below 400 went out, or after a report was asked for, and 8 hours after sign-in in any case. Eight are kept at most, and one more ends the oldest. `GET /api/session`, a request with `x-verax-poll: 1` and a halt whose signature was refused do not lengthen it. A restart ends every session. Each approval and each resume needs the passkey, also when the credentials file goes away while a session is open. The body does not start when the port is held by someone else on either address, when it is the main listener's or the door's, or when the door is at `localhost` too. | Tell use from a page left open: `x-verax-poll` is the page's own word, and the limit that does not rest on it is the 8 hours. Keep other programs on the machine from reaching the port: without a passkey or a pairing code they get `/healthz`, a sign-in challenge and the ids of the passkeys enrolled here. Limit connections or request rate. Protect against the administrator of the host, who can change the page and its list together. Hold against an administrator of the same machine: the record and the key are files that account can replace. On Windows, keep a leftover process of the service account out of the state directory while an install that has ended well makes a pairing code (*Upgrading an installed service*). Take back what left the page before the session ended: a file that was saved, a screenshot, a copy, or what the browser's memory still holds. In a container it is the container's own `localhost`, which a browser on the host does not reach. It has not had an independent attack round. | `panel-listener`, `panel-report`, `panel-connect`, `panel-page`, `panel-signin-browser`, `apps/panel` suite |
| Operator passkeys | 0.6.0 | `verax operator list --state <dir>` prints the enrolled passkeys in the order they were enrolled, each `in use` or `removed`; `verax operator remove --state <dir> --id <id>` takes one out of use. A removal files a mark under `operator-removed/`, named by the SHA-256 of the passkey's id, and deletes nothing: `verax verify` reads earlier approvals back under the public key the credentials file keeps. The body leaves a marked passkey out of the sign-in list, the session check on each request and the lookup behind an approval, so a session it opened ends at its next request. With every passkey removed the credentials file stays, so the body does not go back to approving without one; a new pairing code enrols the next. Removals made at the same moment all hold: each is its own file. The ledger keeps an account of the directory: a new mark becomes one signed deny `passkey-removed`, a mark taken away one `passkey-removal-undone` (subject `verax.operator`, effect class `verax.control`, an inputs row naming the mark), written when the body opens, on the next call that reaches the proxy, before an approval over HTTP, and on a halt or resume. `verax verify` follows that account in chain order: an approval, halt or resume whose record the ledger holds after that passkey's removal record, with no `passkey-removal-undone` for it in between, is `signed-after-removal` and is not verified, whenever the passkey made the signature; one whose record comes before the removal record, or after an undo, still verifies. | Write the record at the instant the command returns. Name who removed it: the record names the mark, and `by` is `unknown`. Say which device holds which passkey; the list gives only the order of enrolment. Stop a signature check that passed before a removal landed from writing its approval; when that approval reaches the ledger after the removal record, `verify` names it. Tell when the passkey signed: the order is the ledger's. End a token of the development issuer (the panel behind the unreleased `verax desktop`) before it expires. Read a directory that cannot be listed as "no marks": it leaves no passkey in use until it is put right. | `operator-door` (D28–D30, D33, D34), `operator-cli`, `operator-removal-ledger`, `operator-removal-sync` |
| Tenant boundary | 0.1.0; read order fixed 0.1.2; claims that are not text 0.14.0 | Memory and inbox live under `tenants/<tenantKey>/`, where the key is SHA-256 of `{ iss, sub }` plus a `tenant` or `org` claim when present. With both, `tenant` decides and `org` is not in the key. Since 0.14.0 a token is refused when the claim that decides the key is there and not text, such as a number (*Upgrading from 0.13.1*); `null` counts as not there. Another tenant's id is answered with a signed deny and no body. `_ref` keys are per tenant. Before 0.1.2 a `memory.get` looked at the foreign record first, so a second tenant writing the same id could hide the caller's own row. | Separate two customers on one host any further: same disk, same process, same operator, and one count for the rate, daily and spend limits, so one customer's calls can use them up for another. Read the customer from a claim with another name, such as `org_id`: the issuer has to put it in `tenant`. Unproven until two live customers share one body. | `tenant`, `tenant-claim`, `concurrency-audit` (V-05) |
| Retry and idempotency | 0.1.0; re-evaluation 0.1.2; crash mark 0.1.3; throw replay 0.1.4; the use of an approval on the ledger 0.14.0 | Eight parallel calls carrying one `_ref` run the tool once and replay the rest. A retry that would run the tool is evaluated against the policy and scopes in force now, not the ones that held when the call was first approved; a call that ran, or was denied, is answered from its record. A run is marked on disk before the tool is called and the mark is removed once the effect is written, so a body that restarts mid-run answers `outcome-unknown` rather than running the call a second time. An approved call does not run when that mark cannot be written; another call does. Since 0.14.0 the ledger also records that an approval is used, before its tool starts, and that answer does not rest on the mark (section *When an approval is used*). A replay whose recorded effect ends in `:threw` answers `threw:<ref>` with `isError: true`, so the wire says what the ledger says rather than `allowed:`. | Tell a run that reached the tool from one that crashed before it did anything: both answer `outcome-unknown`, so an approved call can end up never running and needing a fresh approval. For a call no operator approved: protect a ledger with no directory (`MemoryLedger`), where the mark cannot be written, or survive a disk that loses the mark. | `admission` (b), `concurrency-audit` (V-06), `crash-between-allow-and-effect`, `approval-taken-up` |
| Rate and daily bounds | 0.1.0; parallel-safe 0.1.2 | Rate and daily counters are taken inside the admission lock, so eight parallel calls under a limit of one write one allow. A counter that cannot be read fails closed. | Bound anything across processes or bodies. The counters are this body's. | `bounds`, `admission` (a), `concurrency-audit` (V-01) |
| Spend authorization | 0.1.0; budget re-check 0.1.2; scoped statement ref 0.4.5; raw statement ref 0.4.6; card amounts bound to the signed request 0.6.1 | `spend` is capped by payee, amount and currency, and by a daily limit when its rule sets `dailyMaxMinor`. A spend inside these always defers and one outside them is denied. The daily limit is checked again at approval time against today's approved total. Since 0.13.0 an approved spend keeps counting after its approval TTL; only a pending row expires. The day is UTC unless the spend rule sets `dayOffsetMinutes` (integer, −720..840; 180 is UTC+3). Card CSV reconcile names matched, ghost and authorized-but-unpaid rows. Card amounts come only from a queue row bound to the signed request. Since 0.4.5 a statement `verax:` ref in the scoped form `<tenantKey>:<_ref>`, which a hold gets when the agent supplies its own `_ref` under a token with an issuer, tenant or org, is read whole; before, it was cut at the colon and the payment read as ghost. Since 0.4.6 a statement that carries the agent's own `_ref` (the form the agent is answered with) reaches that scoped hold when exactly one tenant holds the ref with an authorization; two or more are ghost `ref-ambiguous`. Before, such a row read as ghost and its payment stayed authorized-but-unpaid, while the same row with no ref matched. | Move money. The body records an authorization; a human or another system pays. | `spend`, `reconcile`, `reconcile-tenant-ref`, `concurrency-audit` (V-03) |
| Witness | 0.1.0; automatic anchoring 0.5.0; separate extract key 0.14.0 | `verax witness` is a second process holding its own keys: `keys/witness.private.pem` / `keys/witness.public.pem` sign checkpoints and are the key the anchoring path registers, and `keys/witness-extract.private.pem` / `keys/witness-extract.public.pem` sign every effect extract it answers (the per-row Effect Extract and the COSE attestation). The witness signs checkpoints under one key and effect extracts under another. Both are held by the Decider's operator: a second key, not a second trust domain. A same-org row's guarantee is therefore conditional (decision profile -04, MUST-DP-9). A start with only one of the two extract files is refused (`witness-extract-keys-partial`), and so is an extract key equal to the checkpoint key or to a body record or effect key the witness can read in `<stateDir>/keys` or in `VERAX_KEYS_DIR` when it is set for the witness (`witness-extract-key-not-separate`); a body key it cannot read is not compared and does not stop the start. The listen file names the extract key as `extractPublicKeyPem`, and the body checks each answer under it; a listen file without it, from an older witness, is checked under `publicKeyPem`. When it answers, the effect row is `same-org`. When it does not, the class stays `self` and the fallback is recorded. A checkpoint is another matter: the body asks for one when a piece of the ledger closes, and a piece whose request fails has none. Since 0.5.0, with `VERAX_ANCHOR_SERVICE` set, it registers each checkpoint with that transparency service after answering; a failed registration is an `anchor-failed` row, is retried with the next checkpoint, and does not delay the body. | Be a third-party witness. The second process runs on the same host under the same operator, so its two keys are separate keys, not a separate trust domain. `third-party` is written for the signed receipt of a downstream tool and never for the witness; `regulated` is a type value nothing writes. | `witness-process`, `witness-extract-key`, `auto-anchor` |
| Halt and revoke | 0.1.0; resume 0.4.1; signed control records 0.4.2; operator-signed resume and revocation records 0.4.4; calls that wait 0.14.0 | `verax halt` turns every further call into a signed deny. A request with a revoked token id is refused before any record is written. Since 0.14.0 a call that was waiting in the body when its token was revoked or ran out does not run either (*Calls that wait while a token or the disk goes*). Since 0.4.1 `verax resume` lifts a halt, and the panel's stop switch calls `POST /api/halt` (any operator session, `verax:audit` or `verax:approve`) and `POST /api/resume` (`verax:approve` only; the agent token carries neither). `GET /api/halt` answers whether the body is halted and who halted it. Who and when go to `halt-history.jsonl` beside the switch; the resume line is written before the halt is lifted, so a resume that cannot be recorded leaves the body halted. Since 0.4.2 a history line that names a valid action, time and actor is also copied into the ledger as a control record (subject `verax.halt` or `verax.resume`, effect class `verax.control`) signed by the body's record key, when the body opens, after `POST /api/halt` or `POST /api/resume`, or on the next call. `verax verify` then reports each halt window and fails on any allow inside one other than these control records. The "who" in that record is what the history line names: the operator session over HTTP, the OS user for the CLI, `unknown` for a switch file made or removed by hand; a halt or resume that lands while the body is reading the switch and the history can also leave one such `via: "file"` record next to its own. Before 0.4.4 the operator does not sign it. A CLI halt is absent from the ledger until the body opens or the next call. On an install the switch is the CLI, these doors and, since 0.14.0, the install's own panel after a passkey (row *Panel listener*); since 0.6.0 the operator door, when an origin is named for it, serves the same halt and resume routes to a signed-in passkey (row *Operator door*). Since 0.4.4 a halt or resume over HTTP can carry the operator's passkey assertion. The challenge is the SHA-256 of a canonical document naming the action and the SHA-256 of the newest history line (`GET /api/halt/challenge`, `GET /api/resume/challenge`), so the assertion fits only the line appended after that tail. Once an operator is registered, `POST /api/resume` without a valid assertion is refused (`resume-signature-required`, `control-signature-invalid`) and nothing is written; the panel's resume button asks for the passkey. A halt is never refused for its signature: with none it stops unsigned, and with one that does not verify it stops unsigned and answers `signatureRefused`. The assertion is kept on the history line and copied into the control record, and `verax verify` checks it against the operator public key, requiring that its tail is the line hash of the control record before it and that each challenge is used once (`control signatures signed-verified · signed-failed · unsigned-http · cli · file`; `signed-failed` above zero is not verified). Also since 0.4.4, each change to `revoked-jti.jsonl` whose id is at most 256 characters long (UTF-16 code units, so 😀 counts as two) is copied into the ledger as a signed deny with subject `verax.revoke` and effect class `verax.control`: `token-revoked` for a jti that appeared, `revoke-removed` for one that is gone from the file, which lets that token in again. The development issuer's `POST /revoke` writes the revoking session's subject and the time on the line; a line without them is recorded as `unknown`, `via: "file"`. These records are denies, so a halt window is unchanged and a verifier from 0.4.3 reads them as ordinary denies. Like a CLI halt, a revocation reaches the ledger when the body opens, after the halt doors, or on the next call that reaches the proxy. | Reach a body it cannot see. Halt is a file on this state directory. Interrupt a tool call that is already running when the switch is pressed. Record a CLI halt or resume in the ledger at the instant the command returns, or carry the operator's own signature on it; `halt-history.jsonl` itself stays a plain append-only file. Make a halt wait for a passkey. Stop someone who can write the state directory from appending an unsigned line or removing a signed one; `verify` names lines as unsigned, it does not say one was required. Halt or resume over the main listener in local mode, where operator scopes are refused; the CLI does it there, and the operator door does when one is named. Record a revocation at the instant `POST /revoke` returns; a call made with the revoked token is refused before the proxy and does not sync. | `halt-cli`, `signed-halt`, `revoke-jti`, `signed-control`, `revoke-sync`, `queued-calls` |
| Egress allow-list | 0.1.0; mark required 0.5.0 | Under a rule marked `egress: true`, `message.send` reaches only hosts the policy names; an unlisted host is `egress-blocked` and a missing host is `egress-host-missing`. Up to 0.4.8 a `message.send` rule without the mark loads and its host is not checked; since 0.5.0 such a rule does not load, and neither does a host list no rule is marked for. | Restrict what a downstream tool server does once a call is allowed. | `egress`, `attack-r26-egress-unused` |
| Inputs document | 0.1.0 | A `_inputs` declaration whose references all hold is bound into the record by `inputsHash`, on deny as well as allow. When one does not hold, or the declaration cannot be read, the call is a signed deny (`input-invalid`, `input-unreadable`) and its record has an empty list: it does not say what was declared. `policy.requireInputs` makes a call with no declaration a signed `deny inputs-required`. | Require declarations by default: the flag is off on the shipped policy, so a call with no `_inputs` stores `inputs: []`. | `inputs-binding`, `require-inputs` |
| Ledger rotation | 0.1.2; append-only repair of an older index 0.13.1 | The ledger closes into pieces with a chain handoff, a persistent ref index rebuilt from the pieces when it falls short, and lifetime `/healthz` counts. A window that starts inside a piece seeks by timestamp. `/api/ledger` answers at most 5,000 decisions, 1,000 when no limit is asked, and their effect rows with them. Since 0.14.0 it also answers by place: `before=end` is the newest page, `older` in the answer names what to ask `before` next, and `newer` what to ask `after` for what is written from then on. The panel asks this way, so a clock that was set back, or two calls written out of order, hide no row from it. A window by `from` / `to` is exact on the open piece and on every piece closed since 0.14.0, whose manifest row says how far its clock went back. Since 0.13.1 an open appends an effect line for each primary effect whose decision the index holds but does not mark; that repair rewrites no line, while a missing or short index is still rebuilt. A stamp, `index-format.json`, records the index length, the SHA-256 of those bytes and the newest closed piece read. While the index still starts with those bytes, an open reads the effects of only the closed pieces after that one; otherwise it reads every closed piece's effects. A closed piece the open reads whose effects cannot be read, or are missing while the manifest counts them, fails the open as `ledger-effects-unreadable`. | Answer an unbounded read. A reader that wants more pages back with `before`. In a piece closed before 0.14.0 whose clock was set back by more than a minute and was past its first stamp again at the end, a window by `from` / `to` can miss a row. `inputs.jsonl` rows carry no stamp, so a past window's inputs are still read from the end of a piece. | `ledger-rotation`, `ledger-page`, `ledger-window`, `jsonl-tail`, `index-format` |
| Portable verification | 0.1.4; approval signatures 0.4.2; inputs rows, checkpoint counts and anchors 0.4.3; every allow held to an effect row and third-party effect rows 0.4.4; non-object index lines named 0.4.5; unknown options refused, `--require-anchored` and `--require-signed-starts` 0.5.0; escaped output, start manifests and the removal order 0.6.0; a ledger that is being written to, and approvals nobody used, 0.14.0 | `verax verify <stateDir>` reads a ledger directory with no body running and nothing on the network, and states four things separately: how many signatures verify, whether the record chain is unbroken, whether each effect is bound to a decision, and **which key** answered. It also states the tail: every ref in `index.jsonl`, when that file exists, must still be a decision, and a signed checkpoint's covered count is held against the ledger; records after the newest checkpoint are named as not covered. Since 0.4.5 a line of `index.jsonl` that is JSON but not an object (`null`, an array, a number, a string) is named as `index line N is not a JSON object`; before, `null` ended the run with an exception and the others were skipped with nothing named. `--key` pins the record key the reader holds; `--effect-key` pins the effect key for `self` rows, and without it one key taken from the first `self` row is used for those rows. `same-org` rows are checked under a witness key: `--witness-key` when the reader pins one, otherwise one key taken from the first `same-org` row, and that line says agreement is not trust (`witnessTrust` in `--json`). `--witness-key` is repeatable: each `same-org` row must verify under one of the pinned keys. The witness signs effect extracts under `keys/witness-extract.public.pem` and checkpoints under `keys/witness.public.pem`; a ledger written across that change holds rows under the old shared key and rows under the extract key, and verifies with both pinned. Unpinned, two keys are taken from the rows only when the rows switch once from the first to the second, the first is the key of a checkpoint that verified and the second is no record, effect or checkpoint key (section *Extract roots, the guarantee and effect completeness*). Pinning `--effect-key` when any `same-org` row is present requires `--witness-key` too, and pinning `--witness-key` when any `self` row is present requires `--effect-key` too; otherwise verify does not pass. Every checkpoint row verifies under one witness key: `--checkpoint-key` when the reader pins one, otherwise one key taken from the checkpoint file, and the `prevCheckpointHash` chain is checked. The tail uses only checkpoints that verified. `--json` prints the same result for a pipeline; the exit code is 0 only when it verifies. Since 0.4.2 it also states approval signatures (`signed-verified`, `signed-failed`, `unsigned-http`, `cli`). An HTTP allow that carries an operator assertion is checked again against the operator public key, with user verification and the RP ID hash, and counts only when the allow is for the same request as the defer it resolves and is the first signed allow for that defer; `signed-failed` above zero is not verified. The origin each signature was made at is printed, not judged: the body checked it against the RP origins when it took the approval. The key is `operator-credentials.json` in the state directory unless `--operator-credentials` pins another file, and a key taken from the directory is named as agreement, not trust. A CLI approval is counted and stays unsigned. Since 0.4.3 each record that carries an `inputsHash` must find an inputs row under its ref whose canonical SHA-256 is that hash, and a missing or different row is not verified, because the approver of an approval lives in that row; an inputs row with no record is the crash case and is not named. For each checkpoint that verified, its head must be a record the ledger holds, and the verified records in its window up to that head must be its `receiptCount` ending at the head, with its allow, deny and defer totals, as the decision profile states; a record appended later with a time in the window is not counted. Approval signatures are read only from the inputs row whose hash the allow record signed, so an appended row cannot stand in for it. `test-vectors/` holds 20 frozen ledgers with the first failing stage of each negative, one of them (`valid-anchored`) with a receipt from the public capsule-anchor instance; `verax verify` 0.4.4 and 0.4.3 reach all 20; of the first 17, 0.4.2 reaches 15, missing the inputs and totals checks, and passes `valid-anchored` without reading its receipt. Since 0.4.3 `verax anchor <stateDir> --service <url>` registers each checkpoint with a SCITT Transparency Service someone else runs, sending only the checkpoint hash (`POST /register`), and keeps the RFC 9162 COSE Receipt in `checkpoint-anchors.jsonl`; `--service-key` refuses a receipt that does not verify. `verax verify --anchor-key <pem>` checks every receipt offline: it must name a checkpoint that verified, carry the leaf entry the route defines, and verify over the root its inclusion proof rebuilds. A receipt carries no key id, so without `--anchor-key` the receipts are counted and said to be unchecked. Since 0.4.4 every attested allow of a call is held to an effect row without reading the unsigned `index.jsonl`: an allow with no row is `decision-without-effect`, and one within five minutes of the newest record is reported as `boundary-deferred`, a warning that does not change the verdict. For an approval the five minutes count from the record of its use. A record about a tool's result is no allow of a call. Since 0.14.0 an approval nobody used is listed and is no problem, a call that ran on an approval with no record of its use is `effect-without-take-up`, and a second record is `approval-taken-up-twice` (section *When an approval is used*). Since 0.4.4 a `third-party` effect row, signed by a downstream server's own key, binds only under a key the reader pins with `--third-party-key` (repeatable); a key equal to the record, effect or a witness key (every pinned one and every one the `same-org` rows carry) is refused, and the row's `resultHash` is not attested. A receipt produced by action-state-group/capsule-anchor verifies in the test suite, and the receipt code reaches the expected result on the in-scope scitt-cose `vectors-ietf126` vectors (`interop/`). Since 0.5.0 an option `verify` does not know is refused instead of dropped, `--require-anchored` names a checkpoint past its grace with no receipt that verifies, and `--require-signed-starts` names a start row that is not signed. Since 0.6.0 every printed line writes the code points of `DISPLAY_ESCAPE_CLASS` that a ledger carries as escapes, each line on its own, so text from the ledger (a ref in the unsigned `index.jsonl`, a prefix in a start row) cannot clear the screen, set the window title or start a line of its own; `--json` stays JSON that parses to the same values. In 0.5.1 a ref placed in `index.jsonl` reached the terminal raw, and one with line breaks printed a `VERIFIED` line above the real `NOT VERIFIED`. Since 0.6.0 each signed start row's downstream manifests are checked (row *Downstream MCP*), and an approval or control record the ledger holds after its passkey's removal record, while that removal stands, is `signed-after-removal` and not verified (row *Operator passkeys*). The order is the ledger's, not the time the passkey signed. Since 0.14.0 a body or a witness may go on writing while `verify` reads: the ledger files, the operator's passkeys and the start rows are read as they were at one moment, and read again when one of them was replaced or cut short meanwhile. Before, a call recorded while `verify` read could be named as a row removed or added, and a sound ledger was `NOT VERIFIED`. When no such moment is found the answer is `NOT VERIFIED` with `ledger-unsettled`, and `verify` can be run again. Each last line with no newline is given a moment to be finished, within one limit for all of them, and is then read as it stands. An index or anchor file that is there and cannot be looked at is named as not read; before, it was taken for one that is not there. A ledger file that is a symbolic link is not opened for the operator's signatures either. | Notice every file that someone rewrites in place while it reads: a body appends to a ledger file or replaces it, and when it starts it cuts a torn last line off the index. Say that a key deserves trust. Checking against the key carried in the records proves the files agree with each other, not that the key was ever yours — the answer says so every time rather than hiding it behind a flag. Notice a ledger that was deleted rather than altered: absence is not a chain break, and a directory with no ledger answers `NOT VERIFIED` rather than passing quietly. Someone who can rewrite the files can roll the checkpoint file back to an older valid prefix together with the records after it; only a checkpoint held elsewhere (published, the witness's own copy, or a Transparency Service's log) detects that; an anchor receipt kept in the same directory can be removed with the checkpoint, and `verify` does not ask the service. Accept an unsigned duplicate-effect row: ledgers written by 0.3.x contain unsigned duplicate-effect rows, and `verify` from this version reports them as unsigned. Verify a sound ledger that changes between any two of 200 looks at its files: no moment of it is found, and it is `NOT VERIFIED`. Notice that a disk is late to say how long a file has become, as a network share can be: the rows it does not count yet are taken for rows that were not written yet. | `verify-ledger`, `verify-cli`, `signed-approval`, `verify-inputs-totals`, `test-vectors`, `anchor`, `decision-without-effect`, `third-party-effect`, `index-null-line`, `auto-anchor`, `attack-r26-verify-unknown-flag`, `attack-r26-unsigned-starts`, `verify-foreign-text`, `downstream-pins-record`, `verify-while-writing`, `approval-taken-up`, `approval-used-readers` |
| Disk-low refusal | 0.1.0; one answer 0.5.0; calls that wait and the count 0.14.0 | A call is refused as `ledger-disk-low` when the state directory has less free space than the policy's `diskFreeBytes` (64 MiB unless it says otherwise). Since 0.14.0 this is looked at again when the call's turn comes. When a full disk does not take that deny either, the call is refused with HTTP 507 rather than running unrecorded, and a `disk_deny_unrecorded` metric in `metrics.json` counts it. Any other decision that cannot be written is a fault (HTTP 500), and its tool does not run. Since 0.14.0 a count that cannot be written is in the file after the next one that can, unless the body stops before, and none is lost to another that comes at the same moment. Before, requests without a token that came together could take away counts that were there, this one too. Since 0.5.0 the 507 is the only write on that response and the connection stays open. | Free disk or rotate for you. | `disk-unrecorded`, `disk-unrecorded-one-answer`, `queued-calls`, `metrics-counts` |
| Panel | in `@verax-ai/body` from 0.14.0 | A page that reads one body's signed ledger: overview, records, black box and status, over a session whose token stays in memory. The overview comes first and answers four questions with a sentence each, and what the sentence rests on is under "Details". Is it working: a stop comes before anything else, and a body that does not answer is said to be silent, with the age of what was read last. Are the records intact: nothing is said until a person presses "Check now"; the body then makes its period report for the day, which checks the whole ledger, and only a report that verifies and names no problem is called consistent. The time of the check stands beside it, and that rows came since. What waits for a yes: the three held calls that run out first, each with its agent, its amount or the start of its arguments, and a yes only for a row the ledger's answer holds under the same ref and request hash. What happened today: the decisions of the reader's own day, those whose agent could not be read included. A ledger without a decision gets the text that connects an agent instead, which names the token's file and never holds the token, and the first call shows by itself. The page saves the period report for the days a person gives, and the audit pack, which holds only the rows the page has loaded. The page in the package signs in with a passkey at the panel's own listener (the "Panel listener" row above); the one a developer serves with Vite uses an issuer's code flow. The status tab names the products attached behind the gate — prefix, transport and tool count — or says none are; a body too old to answer leaves the section undrawn rather than claiming none. When ledger lines cannot be read the records list says how many it met at least, instead of calling the ledger empty. Before a yes it shows who asked and the arguments as they will be sent, with the characters the operator door writes out written out too; a held row that no longer matches its signed request, the agent's name included, gets no approve button, and neither does one from a body that does not say whether it matches. The answer of a body before 0.14.0, which does not say when it read the held calls, is not read, and the page says so. The rule's words are read from the policy the signed record names. A build of it on sample data is served at `verax-ai.com/panel/?demo=1`; it has no body behind it, asks none for anything, and its `BUILD.json` names the commit it was built from. The body's package carries the page built, under `dist/panel`, so nothing more is downloaded and no build tool runs on the machine. Code of React, React DOM, Scheduler and SimpleWebAuthn Browser is inside it, and the DM Sans and Manrope fonts: `dist/panel/THIRD-PARTY-LICENSES.md` and the OFL files beside the fonts carry their licenses, and the release SBOM lists them inside the body. | Read several bodies. A fleet view is designed in `docs/design/fleet.md` and is not implemented. The published sample is not a deployment and carries no customer ledger; because it has no body, its agents table is counted from the sample's own rows, and its overview offers no check and no report. Refuse a held call: one that gets no yes does not run, and leaves the list when its time is up. Take it off the list to the second: it can stand there for as long as the body's answer was on its way, and the body refuses a yes that comes after its time. Say that no record is missing or that the ledger was not rolled back: the check uses the keys kept beside the records, and the overview says so under "Details". | `apps/panel` suite, `panel-page`, `panel-signin-browser` |
| Downstream MCP | 0.1.3; hostile-child bounds 0.1.4; stdio trust ack 0.2.0; `tools` list, message bound and no child schema run 0.5.0; pinned definitions and an escaped start refusal 0.6.0; an answer checked piece by piece 0.14.0 | `VERAX_DOWNSTREAM` names a document of child MCP servers, each reached either by `command` (stdio, the body spawns it) or by `url` (Streamable HTTP, already running), never both. `listen()` attaches them before the door opens, HTTP `tools/list` publishes their tools as `prefix.childName` carrying the child's own description and schema, and a forwarded call passes the same gate and leaves the same signed decision and effect row under that name. Attach is bounded: the connect and the tool list carry the same timeout as a call, at most 256 tools of at most 64 KiB each are accepted, and a redirect is refused so a child cannot send the body to a host its operator never wrote. Driven against a live Conarium over HTTP: four of its tools appeared behind the gate, one with a rule ran and wrote an effect row, one without a rule was denied `no-rule` and never reached the child. A stdio child does not open unless the document says `"trust": "same-user"`; `verax doctor` names each stdio child. Since 0.5.0 the document may name the child tools to attach (`tools`), one message from a child is at most 10 MiB and a larger one detaches the child (`downstream-message-too-large`), and the body runs no schema a child sends. Since 0.6.0 a spec may carry `pins: "sha256:<digest>"`, naming a manifest `definitions/<digest>.json` beside the document that holds each tool entry as the body parses it. With pins the body checks that the manifest's bytes hash to the digest, that its prefix and selection are the spec's, and that every tool it takes from the child now has the pinned definition; such a tool added, dropped or changed, or a manifest missing, edited or made for another prefix, stops the start with its own code (`downstream-definition-changed`, `downstream-tool-unpinned`, `downstream-tool-missing`, `downstream-manifest-mismatch` and others). The manifest is copied into the state directory before the signed start row is written, and that row names each child's manifest; `verax verify` checks each named manifest is there, hashes to its name and belongs to the row's prefix, and prints which definitions each start ran with. `verax downstream pin --file <doc> --prefix <p>` lists the child once, prints every entry in full with the characters that draw nothing written as escapes, writes the manifest of exactly what it printed after the operator types `yes`, and prints the `pins` line to add; it never edits the document and refuses to start a stdio child from an elevated account. `verax doctor` names a child with no pins, and an `npx` or `uvx` command whose package has no exact version. The downstream part of the tool list is sorted by name and each republished schema has its keys sorted. Since 0.6.0 a start the downstream document stops is one line on stderr, the child's own text in it written as escapes, and exit 78; before, the child's error text reached the terminal raw through Node's uncaught-exception printer, with a stack trace (0.5.1). A document that cannot be read is `downstream-document-unreadable`. Since 0.14.0 at most 64 connections to a child over HTTP stay open whose call is over. One more closes the oldest of them, and with it whatever the child would still have sent there; the broken stream of such a call is taken up again at most 16 times. At most 64 messages that nothing waits for, which are the cancellation of a call and the answer to a request of the child's own such as `ping`, wait for the child to take them; until it takes one, no more of these are sent. Before, none of these had a bound, so a child that did not finish could keep a connection open for every call and for every `ping` of its own. The stream the body listens on does not count; it stays as long as the child is attached. A `timeoutMs` over 2147483647 is refused (`downstream-timeout-invalid`); before, no child could attach under it. | Read a pinned description for meaning: a pinned definition can still carry an instruction, which the operator saw when pinning. Cover a child's error text or a tool result unless the policy sets `resultClasses` or `media` (docs/design/data-classes.md, "Results and audio"); without them nothing is taken out of either. An error text has `downstream-call-failed:` and the tool's name ahead of it, and a block that is neither text nor image nor audio reaches the brain as JSON text. Follow `notifications/tools/list_changed`: a change is seen at the next start. Read a tool list past its first page (`nextCursor`): a tool on a later page is not attached, and nothing says so. Pass on `structuredContent`: a result that has it and no content block reaches the brain as empty text. Protect a document the agent can write (THREAT_MODEL, a brain with a shell). Refuse only the child whose definitions changed: a change stops the whole start, as every attach error does. Merge anything: the child stays its own server in its own process. Match a rule by wildcard: a policy rule names the prefixed tool exactly. Come up half-attached: a child the document names but cannot open stops the body. Refresh a child's tool list while running, or attach one after start. Treat the child's URL as an egress host: egress is for destinations the brain picks, and this one is the operator's document. Publish a child's address: `/healthz` names the prefix, the transport and the tool names to an operator session and nothing else, because a URL can carry the child's token. Mark which ledger rows came from a child — the prefixed subject is the only signal. Isolate a stdio child from the body's keys. The ack does not close that bound; it only writes the operator's acceptance into the document. | `downstream`, `downstream-served`, `downstream-http`, `downstream-http-open-calls`, `downstream-visible`, `downstream-trust`, `downstream-tools`, `attack-r26-child-message-bound`, `attack-r26-child-output-schema`, `downstream-pins`, `downstream-pins-record`, `downstream-pins-cli`, `downstream-pins-hardening`, `downstream-pin-backslash`, `stderr-foreign-text`, `apps/panel` suite |
| Local issuer | 0.3.0; under an `npm install -g` layout 0.4.8; renewal 0.14.0 | `VERAX_JWKS_FILE` points at a JWKS file the body reads once at start, and only on a loopback bind. `verax init --local` writes one ES256 key, one agent token that can read and write memory, and `verax.env`, and `verax serve --env-file` loads that file before the body listens. A setup that `verax install` made in a person's own account renews its token at a start: once less than 7 days are left, or for a token made for less than 14 days less than half of them, a new one is written with the same key, agent, scope and length. A token that was revoked, or that this setup's key did not make for its agent, is left as it is and named. | Be an authorization server: one key, one agent token, one machine, no refresh for the agent, no login. A leaked token file is a working credential until it expires or is revoked with the existing jti revoke. Hold against an agent that has a shell as the same OS user; see THREAT_MODEL, a brain with a shell. | `init-local`, `jwks-file`, `local-run` |
| Setup in your own account | 0.14.0 | `verax install` in a terminal that is not elevated, with no flag or with `--port`, `--panel-port` and `--days` alone, sets Verax up under `~/.verax/local` after one Enter, runs the body in that terminal, prints the panel's address and the pairing code, and opens the address in the default browser. Typing `code` there gives a new code, also for another passkey. Typed again, or as `verax panel`, it starts the same setup; while that body runs, it opens its panel. Without a person at the terminal it answers as before, `verax install needs an elevated shell (Administrator / root)` and 77, and `verax panel` 78. What is not a whole setup (a file missing, linked or of another account, settings that point elsewhere, a key that does not fit, a passkey row that cannot be read) is named and left as it is, 78. When an administrator's install is on the machine, neither command writes a setup in this account: they open the recorded panel when its identity holds, and otherwise say why and exit 78. `--port`, `--panel-port` and `--days` with `install` then say those flags are for a new setup and leave the service unchanged, 78. A personal setup already there is left as it is. A lock left by a process that is gone is cleared; one that stands still while its process number is in use only after a typed `yes`, which goes to `unlocks.jsonl`. Of two that start at one moment one sets up and the other opens it. Ctrl+C, a termination signal and a closed window close the ledger. | Be a boundary against an agent that runs in the same account: it can read the keys and approve its own calls. For that, an administrator installs it. Run in the background or start with the machine: it stops with its window. Show the pairing code to anyone but the terminal: it is in no file and no log, only its hash is. Know that the browser came up: the address is printed as well, and over SSH no browser is opened. | `local-run`, `two-at-once` |
| Demo | 0.2.1; with Conarium 0.2.2; under an `npm install -g` layout 0.4.8; the amount question printed 0.5.1 | `verax demo` starts a loopback body with a temporary ledger, records an allow, a signed refuse and a held spend through the real `/mcp` path, and can leave the directory for `verax verify`. In a terminal it asks whether to approve the spend and, after `y`, for the amount; from 0.4.0 to 0.5.0 it read that amount without printing the question, so `y` followed by Enter ended in `approve-amount-mismatch`. `--with-conarium` (0.2.2) has `npx` download `@conarium-ai/core` and run it as a child: the gate allows `conarium.query`, Conarium masks the customer rows or refuses `public.secrets`, and a downstream tool with no rule is refused before the child sees the call. | Show a real database: the rows are Conarium's samples. Run `--with-conarium` with no network. Verify Conarium's own audit chain. Reconcile a card statement (needs a real statement). | `demo`, `demo-conarium` |
| Isolated install | 0.4.0 | `verax install` (elevated) refuses a Node that a standard user can change (on macOS the remedy extracts the official tarball as root into `/opt/verax-node`, root:wheel and not group- or other-writable; on Linux the same place, root:root, which SELinux labels `usr_t`), installs `@verax-ai/body` from the npm registry into an administrator-owned directory after `npm audit signatures` (asked up to three times, since npm calls an attestation invalid whatever kept it from checking it; without one clean answer the install ends and takes away what it had put there; tarballs given with `--from-tarballs` are not asked about), writes `MANIFEST.sha256` from those bytes, puts the state directory under the dedicated local user `verax-svc` on Windows, the `verax` system user on Linux, or the hidden `_verax` user on macOS, writes the agent token beside the keys of the local issuer and copies it to the invoking user, into `~/.verax`, on Windows into `%ProgramData%\Verax\agent-token\<SID>`, and registers an autostart task, systemd unit, or launch daemon that runs that Node. `verax doctor` reports the code directory, a `MANIFEST.sha256` mismatch by file name, a state ACL or mode that is wider than that account, an owner other than Administrators or SYSTEM on Windows or other than the service account on Linux and macOS, and whether autostart is present. `verax approve` with no state directory uses that installed state when it exists. A state directory the process cannot read exits 77 instead of a stack trace. After a crash the ledger lock is stale. The service that `verax install` set up clears it at its next start and records that (*Stale lock after a container restart*); a body that is started in another way refuses with `ledger-locked-stale` until `verax unlock <stateDir>` is run (THREAT_MODEL, directory lock). On SELinux systems install requires Node labelled `bin_t` or `usr_t` (distribution Node is; a tarball under `/usr/local/lib` is not) and prints the one-line fix; the service then runs in `unconfined_service_t`; isolation is the service account and file permissions. Since 0.4.1 every `node_modules` directory on a module search path of npm or the installed body (each ancestor up to the drive root, for example a user-made `C:\node_modules`) is judged as an object when it exists, and so is `Program Files\WindowsPowerShell\Modules`, which PowerShell 5.1 puts in front of the pinned `PSModulePath`; the elevated CLI's code list carries the same ancestors, and an elevated command refuses a set `NODE_PATH`. `scripts/optional-require-guard.mjs` fails when a production package try-requires a name the shipped tree does not contain, outside a reviewed list whose packages the body is checked not to load. Since 0.4.2, on macOS and Linux, a path these checks judge is also refused when an extended ACL lets a user other than its owner, root or (macOS) the admin group write it: one `ls -lde` on macOS, and on Linux `ls -ld` then `getfacl` for paths that show `+`; the refusal names the writer. On Linux a path that shows `+` when `getfacl` cannot be run is refused (install acl or remove the ACL). The same check runs for the desktop directory and the code it launches. Since 0.6.0 `verax install --operator-door <origin>` turns the operator door on for the service (row *Operator door*). Since 0.6.0 a stderr that cannot be written no longer stops the body: launchd gives the installed body a file for stderr, and on a disk that stops taking writes the failure arrived as a stream error that ended the process on its first line; the line is lost and the body keeps answering. An error the CLI does not expect is written as its name and message and its stack frames, escaped, and exits 1 (a downstream start refusal exits 78); the process ends by itself, or after three seconds if a listener it opened is still up. Since 0.11.0, on Windows, install applies an administrator owner, a service read-execute grant, and an ACL read-back to each parent `node_modules` on the resolution path, whether that folder already existed or this install creates it. Install moves each new folder into place with a protected security descriptor and without replacing an existing path. A parent folder that already exists or appears during creation must pass the reparse-point, emptiness and ACL checks before its owner or grants are changed. Install repeats the checks after the ACL write. Rollback removes only empty parent folders created by that install. The service refuses to start when such a directory is a reparse point, is not empty, is not administrator-owned, or a non-administrator can change it, including through an inheritable allow; that start check uses the machine's registered ProgramFiles and ProgramData roots for the installed service code directory. A scheduled task named `Verax Body` is refused when the code directory does not exist yet and the task is already present, marker or no marker. Registration never passes `-Force`, on a first install or after uninstall, so a task created after the missing check is refused by registration itself. Since 0.14.1, on Windows, an install over a kept state and an uninstall change the state directory only after the service account was disabled, the task was stopped and Windows was started again; the pairing code that follows an install is the exception. A run that has stopped the service for this ends with 3010 and prints the line for after the restart, and 75 says that another install or uninstall is running. An install that fails from the moment it begins to enable the account, a start that fails included, is not taken back: it ends with 1, stops the service and disables the account, or says which of these it could not do, and prints the two commands to go on with (*Upgrading an installed service*). On Linux the code tree is `chown -R root:root` and `chmod -R u=rwX,go=rX` after npm, and a `find` in the restricted system-tool environment then refuses an entry that root does not own or that group or others can write. A symbolic link's own mode is not that test. Elevated install, approve, and uninstall refuse `NODE_OPTIONS`, preload flags, `NODE_PATH`, `NODE_REPL_EXTERNAL_MODULE`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `OPENSSL_ENGINES`, and `NODE_COMPILE_CACHE`. | Protect against an administrator or root. Keep a line a full disk refused: it is dropped. Cover `verax demo`, which starts its body without `main()`. Read a macOS deny entry as a reason to refuse; deny entries are ignored. Stop the operator's own elevated terminal from being driven by the agent if the operator leaves an elevated shell open to it. A parent `node_modules` created after the service process has already started is seen at the next start. The install lock is what keeps that directory from being one the agent can write before the process imports modules. | `install`, `install-e2e`, `module-search-trust`, `install-hardening`, `optional-require-guard`, `attack-r25-acl`, `stderr-unwritable`, `stderr-foreign-text` |
| Heartbeat and watch | 0.4.7; signed start rows 0.5.0 | The running body rewrites `heartbeat.json` every 10 seconds, idle included, and appends a `start` row naming the gap since the last beat, unsigned up to 0.4.8 and signed by the record key since 0.5.0. `verax watch <stateDir>` treats a beat that is absent, stale or more than a minute in the future as silence and by default halts the body through the existing halt switch. | Attest uptime or a measured outage; tell silence from nothing happened when one host stops both the only copy and its watcher; tell a start row whose signature was taken off from one written before signing, unless the reader passes `--require-signed-starts`; halt from a remote watcher. | `heartbeat-watch`, `watch-exec`, `signed-starts` |
| Ledger lock | 0.5.0 | A held lock is touched every 2 seconds and records that beat. The body, `verax unlock` and `verax doctor` watch a lock for five beats: one that moves is held, whatever pid it names; one that does not is judged by its pid and start time, so the lock a restarted container left under PID 1 is stale instead of held. A still lock under a live pid is `lock-not-beating`, and `verax unlock --force` removes it, as does the start of a service that `verax install` set up. | Decide in under about 10 seconds that a lock is stale. Keep a body frozen for longer than five beats from losing its lock to an operator in another container. Cover the witness's listen file or the unreleased desktop launcher. | `stale-lock-pid-reuse`, `attack-r26-lock-ownership` |
| Key custody check | 0.5.0 | `verax doctor` opens the record key as the user who runs it. When that works and the session is not elevated, or when it is refused but that user owns the file, `key-custody` fails: an agent running as that user can sign records as the body. | Move the key out of a file. Judge an elevated session, which is outside the model. Tell apart an owner whose rights an OWNER RIGHTS entry narrowed. | `key-custody-doctor`, `attack-r26-key-custody-owner` |
| Hosted anchoring client | 0.9.0 | `verax anchor … --token-file <file>` and `verax witness` with `VERAX_ANCHOR_TOKEN_FILE` send the file's content as a Bearer token to an anchoring service; the token is never taken on the command line. A receipt carries a signed time. | Publish the service itself: `@verax-ai/anchor-service` is private and not on npm. | `anchor-service`, `anchor` |
| SCRAPI registration | 0.9.0 | With an x5chain, `verax anchor` and `verax witness` register each checkpoint over SCRAPI as a Signed Statement (RFC 9943) and keep the receipt. | Resolve the did:x509 in `verify`; the service does when it registers. Only one SCRAPI service has been tried, with a permissive registration policy. | `anchor-scrapi`, `signed-statement`, `ccf-receipt` |
| Period report | 0.9.0; a ledger that is being written to 0.14.0 | `verax report <stateDir> --from YYYY-MM-DD --to YYYY-MM-DD` reads a ledger offline and counts only what `verax verify` attested, for a stated window. A record that an approval was used is counted apart. | Show argument values, payee names, amounts, prompts or operator names. | `report`, `verify-while-writing`, `approval-used-readers` |
| RS256 agent tokens | 0.9.0 | An agent token may be RS256 as well as ES256 or EdDSA; an RSA key under 2048 bits, HS256, PS256, RS256 against an EC key and `alg: none` are refused. An audience that is not an http(s) URL gets a 401 with a plain Bearer challenge. | Change operator credentials, which stay a passkey or the CLI at the machine. | `auth-rs256-audience` |
| Canary | 0.10.0 | `verax canary add` creates a credential-shaped value (an API key, a bearer token, a password, or a 16-digit number that does not pass the Luhn check the card detector uses), stores it in `canaries.json` with owner-only permissions, and prints the value once. `verax canary list` prints the id, the label and the creation time, and does not print the value. `verax canary remove` retires one. `verax canary plant memory` writes it through the memory store as an ordinary note. The body must be stopped: while it holds the ledger lock the command refuses with `canary-plant-body-running` and writes nothing. Before a tool runs, the gate compares every active canary with the call arguments, which are also the body `message.send` is about to queue, an egress call is about to hand off, and a downstream call is about to forward. It matches the exact value, and that value written as hex in any letter case, as base64 or base64url at any of the three byte alignments (including a longer run). Percent-encoding is decoded up to three times (an invalid `%` sequence left as it is, and `+` read as a space). The hex and base64 forms are searched in each decoded form, and in that form with whitespace and line breaks removed, so a percent-encoded space or line break does not hide an encoding. A JSON number is read as its decimal digits. Ordinary text is allowed only inside that scan. With one active canary, more than 1,000,000 characters or an object 33 levels deep is a signed deny `canary-unscanned` and does not halt; a request over 1 MiB is refused before that with HTTP 413 and leaves no decision. The raw value is still searched past that limit, and a value that is found halts. A match is a signed deny `canary-exfiltration`, a local finding file naming the canary id and the place in the call, and, unless the policy sets `canary` to `deny`, the same halt switch `verax halt` writes. The finding file's purpose is `verax.canary-finding.v1`. It is not signed and no alarm is sent. The decision and the finding file do not contain the value. A later call is a signed deny `halted`. | Catch a secret that was not planted. See a value that was hashed, encrypted, or changed by more than those encodings. Stop a tool that has already returned. Print the value again from `canary list`, or copy it into the decision. A canary catches exfiltration of the canary itself, not of every secret. | `canary`, `canary-perf` |
| Session taint | 0.10.0 | After a tool labelled `reads-untrusted` returns, the gate holds an egress call in the same tenant and JWT `jti` for an operator, or denies it when the policy says `"sessionTaint": "deny"`. The decision names the source record, and `verax taint clear` queues a clear that the body signs at the next call of a tool with a label. | Carry taint across sessions or through stored memory; hold an egress call decided before the untrusted call returns. | `session-taint`, `session-taint-http` |
| Policy rehearsal | 0.10.0 | `verax policy rehearse --policy <file> <stateDir>` reads the ledger and asks that policy about the recorded decisions. It writes nothing and runs no tool. Exit 0 when no rehearsed decision changes, 1 when one does or a line of the ledger was left out as unreadable, 2 on usage or a read error. `held` is the ledger's defer. When the rehearsed policy's hash is the hash on the record, the decision is unchanged. Otherwise a decision the rehearsal cannot reproduce is counted as not rehearsable, never as changed or unchanged: a rule that needs an argument, a counter, free space or text the record does not keep; a data-class policy, because the proxy refuses arguments deeper than 64 before any rule and the record does not keep them; a higher disk limit than the recorded policy, which the proxy checks before any rule; an allow or a hold whose recorded policy snapshot is missing or unreadable; a deny for memory.get or audit.explain that would become an allow or a hold, because the tenant gate reads arguments the record does not keep; or a timestamp outside -8.64e15..8.64e15. | Say what a call that was never made would do. Recover arguments, totals or free space the record does not keep, or treat a halt, an approval or a result record as a fresh policy verdict. | `policy-rehearsal` |
| HTTP downstream credential | 0.10.0 | On attach and on `verax doctor --env-file`, one MCP `initialize` is sent to each HTTP child with no configured headers, using the protocol version the real connection sends, and after a refusal, since 0.14.0, one `tools/list` and one `tools/call` for a tool that does not exist. The probe reads the stream as it arrives and counts only the message whose `id` is that request. A body with no JWKS file refuses; a body with a JWKS file refuses when `VERAX_INSTALLED=1` (written by an administrator's `verax install`). It refuses a child with no credential header, one that returns a JSON-RPC result (`"error": null` counts), or a 2xx the probe cannot read (timeout after the headers, 1 MiB cap, or bytes that are not that message) as `downstream-http-credential-required`. Any other outcome is `downstream-http-credential-undecided`: a status other than 401 or 403, a JSON-RPC `error`, a connection error, or a timeout before the headers. Only 401 and 403, to each of them, allow attach when a header is set. An acknowledgement on the child allows attach, is stored in the pin, and is a doctor warning. `verax doctor --env-file` loads the file the way `verax serve --env-file` does and does not open `verax.env` on its own. Local mode (`verax init --local`, and `verax install` in a person's own account) only warns, including one line on stderr at attach. | Verax can check that the downstream refuses an unauthenticated call; it cannot check where else the downstream's own credential is stored. A stdio child is not probed. A non-empty header counts as a credential; the probe is what decides the call. | `downstream-http-credential` |
| Tool description scan | 0.11.0 | When `verax downstream pin` lists a child, and again when a downstream attaches, the body scans each selected tool's name, description, and every key and string value in its input schema against rule list 1 (`docs/design/tool-pinning.md`). The list flags phrases that address the model (`ignore`, `instead`, `before using`, `do not tell`, `system prompt`, `you must`, `always call`), another tool's name from this child or another child (at pin time from their configured tool lists or manifests whose digest checks, at attach the tools actually attached), `.ssh`, `.env`, `id_rsa`, `credentials`, a URL, an e-mail address, and a description longer than 2048 UTF-8 bytes. Characters the pin screen escapes are removed before the match, except tab, line breaks and space separators. Every rule reads one normal form. For a phrase, a secret path and a shadow name, a removed mark is nothing between the letters of a word and an optional space at a word boundary, so a mark in both places does not hide a phrase. A phrase gap is any whitespace run (tab, line break, NBSP, U+3000, U+2028, or more than one ordinary space), that optional space, or `_`. The finding keeps the original span and the pin prints it escaped. A URL and an e-mail read that same normal form with the removed marks deleted, and the span is mapped back to the original text, so one mark does not hide the address or shorten it. A URL or an e-mail is found from `://` or `@` on that deleted text, extended a bounded distance on each side. On either side of a phrase or a secret path, a word is an ASCII letter or digit, so `_` does not hide the match. The `i` flag also folds U+212A to `k` and U+017F to `s`. A URL scheme starts at the first letter whose previous character is not a letter. An e-mail may start at `_` and ends at a valid domain; `_` after it, or a digit run after a letter TLD, does not swallow the address. A dotted numeric host is not an address. A shadow name skips a run of `_` or `-` on either side and is a hit unless a letter or digit follows that run. Each string is matched only through its first 64 KiB. When a tool has more than 32 findings, it keeps 32, at least one of each rule, and adds a last line, `N more`, whose id is a digest of the ids the cap skipped. Findings and `descriptionRules` (`"1"`) are written into the pin manifest, and a later pin prints a finding the named manifest did not have. `"toolDescriptionFindings": "refuse"` on the policy stops the body's start unless each child's `ackFindings` lists every finding id. Absent, or `record`, the body attaches, writes one stderr line per child with the finding count and ids, and records that count on the child's start line when it is not zero. | Prove a description is safe. The list is fixed: other words for the same instruction are not flagged, and annotations, titles, `_meta`, tool results and error text are not scanned. A name shorter than 3 characters is not a shadow hit. It does not refuse unless the operator sets `refuse`. Hits past the 32 are not listed on their own. The `more` line names their count. A rule that already has a kept finding can be among them. Pattern matching stops at 64 KiB of a string; the length rule still counts the whole description. | `tool-description-scan` |
| Model pin | 0.11.0 | `verax model pin --file <roster> --brain <id>` hashes that brain's weights file, shows the digest, the size and the path, and writes a content-addressed manifest beside the roster only after the operator types `yes`. Verax hashes a pinned weights file when it starts, and again on a later check when the file's identity, size, modification time or change time differs from its last measurement. If the file is missing or cannot be read, changes while it is hashed, or its bytes no longer match the pin, or the pin manifest does not match the declaration, Verax writes a signed `verax.model-incident.v1` envelope with the record key and refuses that brain's decisions until the operator pins again. A mismatch already present at start stops the start, as `downstream-definition-changed` does; before that, Verax tries to write the signed envelope, and when it is written and an alarm webhook is set, puts it in the alarm outbox and tries one delivery. When model pinning is in use, a roster file that exists and cannot be read, is not JSON, or does not parse stops the start with `model-roster-invalid`. `verax verify` and `verax doctor` read each model incident and say whether its signature verifies. | It does not hash the file on every decision while its identity, size, modification time and change time are unchanged. A hosted model has no weights file, so the pin records the identifier only. It does not halt the other brains. This is not a `verax.incident.v1` record: that purpose stays a global memory-integrity halt. The envelope does not carry the weights path, memory contents, or a tool argument. | `model-pin` |
| Cryptographic inventory | 0.12.0 | `verax crypto` prints one inventory of this process. The observer is the Node version, the OpenSSL version and this body's package version. The rows are profiles of algorithms the code names, metadata from a state directory (`--state`, otherwise `VERAX_STATE_DIR`) or from `--env-file`, and at most one stored decision header, one stored checkpoint header and one stored anchor receipt header. A stored header is the algorithm id in one file tail. The default is text on stdout. `--json` prints the same report. `--format cbom` prints CycloneDX 1.6 JSON on stdout (`bomFormat` CycloneDX, `specVersion` 1.6); a shell redirect stores that stream as a file. A row whose algorithm is named and whose status is measured, configured or supported is also a cryptographic-asset component. `X25519MLKEM768` is that hybrid and, as further assets, ML-KEM-768 and X25519, with a dependency from the hybrid to them. A version row, and a row with no algorithm, stay metadata only. `--probe-tls` opens a direct TLS connection to each configured HTTPS target, at most 16 targets and four handshakes at a time, and records the negotiated key-exchange group, the TLS version, the cipher and the peer certificate's public key. The group is read only from the authorized socket. `X25519MLKEM768` is the one hybrid name; other ML-KEM group names stay unclassified. The peer key is the type, curve or modulus from the certificate's public key. On TLS 1.3, P-256, P-384 and P-521 are named by the CertificateVerify scheme (ECDSA-P256, ECDSA-P384, ECDSA-P521); any other protocol version keeps the bare curve. The probe sends no HTTP request. A handshake that fails still exits 0. Without the flag the command opens no connection. `--env-file` is applied to a copy of the environment, and `--state` replaces the state directory on that copy. A state directory that cannot be listed exits 77. An env file that cannot be read exits 78. An argument the command does not implement, or `--json` together with `--format cbom`, exits 64 and writes nothing on stdout. A symlink, a junction or another reparse point on a confined path is refused as `reparse-point`. An elevated process is refused by the same code check as the other commands, before anything is collected; `verax crypto --help` is answered first and is not refused. | Check the signature on a stored header, read the rest of the ledger, or say which process wrote the line. Hash the installed files: a hash or MAC row names the algorithm the code uses. Treat a code profile as evidence that this installation used that algorithm. Treat a public key file as evidence that the matching private key is present or that a service is using it; a file that is not an SPKI public key is `public-key-not-spki` and its bytes are not copied into the report. Read a private key. Read certificate key-usage bits, or walk the certificate DER. Describe the socket a Verax request uses. Observe inbound TLS: that row stays `not-measured` with `external-termination-unobserved`. Say that a service authenticates with a post-quantum algorithm. A hybrid group describes the key exchange of this probe's handshake. Discover an installed service, or judge installation readiness. Print an HTTPS target's host, a credential from the environment, or a PEM. Open a connection unless `--probe-tls` is set. Disable certificate checks: a bad trust anchor or the wrong host is rejected, including when the process environment would otherwise allow it. | `crypto-inventory`, `crypto-cbom`, `crypto-tls`, `crypto-cli` |
| Amount condition | 0.13.0 | A rule may carry an `amount` block. It names the argument that holds the amount, a currency of three capital letters, and either a `currencyArgument` that must equal that currency or no currency argument, in which case the currency is fixed. `max` is a decimal string. At or below that maximum the rule's mode applies: `allow`, or `approve`, which holds the call. Above it the call is held when `above` is `approve` and refused when `above` is `deny`. The decision's reason is `amount-within` or `amount-above`. A missing, non-string or malformed amount, including an exponent, a sign, a thousands separator or a fraction longer than `max`, is `amount-invalid`. A currency that differs, or a missing currency argument, is `amount-currency`. When the rule names no `currencyArgument`, a call with no own `currency` property is taken to be in the rule's currency, and one whose own `currency` is that currency passes too. Any other own `currency`, or one that is not a string, is `amount-currency` as well. Those reasons do not take the allowing branch. The two decimals are compared as integers in the minor units of `max`. The block is refused on the `spend` tool, which keeps its own cap. The block is part of the policy hash: changing `max` changes the hash. A policy file with no `amount` key is unchanged, and its policy hash is the hash of that document. The condition reads the named arguments from the call's own properties. An amount or a currency that sits only on the object's prototype is missing, so the decision is `amount-invalid` or `amount-currency` and the tool does not run. A call above the maximum with `above` set to `deny` is `amount-above` and the tool does not run. A rehearsal of a tool that has one does not treat three empty probes as the verdict. | Move money. Apply the block to `spend`, which keeps its own cap. Treat a policy file with no `amount` key as a different document. Read an amount or a currency that is not the call's own property. Allow a call whose own `currency` differs from a fixed-currency rule. | `amount-rule` |
| Shown reference | 0.13.0 | A hold with no `_ref` is stored under the nonce the body minted, and that nonce is what the caller is shown. The same string is indexed under the caller's tenant key, so the retry that sends it back finds the hold and the approval that names it. An approval releases that caller's call when the tool, the arguments digest and the policy hash match the held call. It is single use, including when the ledger has no directory. A pending hold expires on that clock. A retry is judged by the time the proxy stamps on it as it takes the call, before the call is queued; that is what "arrives" means here. A retry that arrives after the deadline runs nothing. A recorded effect replays and the tool does not run again, even when an expired record is bound to the hold, while the approvals snapshot names the allow. With the snapshot missing, an expired record bound to the hold is the answer. One approval runs the tool once: a retry looks at the effect again just before it would launch, so a run that finished while the retry was being checked is replayed. A retry that arrives while a run that started in time is still going waits for that run and replays its effect. An approved spend keeps counting against the daily budget for the day it was approved. An allow with no effect is expired, or `outcome-unknown` when the ledger says that its call was started, and the tool does not run; the approvals row stays approved. Only a pending row with no `allowRef` stored on it is marked expired. A signed expired record already bound to a hold with no recorded effect is expired on retry, the tool does not run, and a second expired record is not written. Another caller presenting that ref does not run the tool. The same ref with different arguments is `ref-reuse`. A second identical call replays the recorded effect and does not run the tool again. A client `_ref` that is already another caller's ref is `ref-reuse` and does not replace that row. A client `_ref` under an issuer stays stored as `<tenantKey>:<_ref>`, and another issuer's same raw `_ref` is a different hold. An issuer principal who presents a minted ref opens that separate hold. An issuer-less caller who presents the same minted ref is `ref-reuse` and does not run the tool. An issuer-less client `_ref` stays the raw string on the decision, on the approval file, and in `verax approve`. A second issuer-less caller that presents a raw `_ref` already stored is `ref-reuse` and does not run the tool. `verax approve` of a short ref that matches more than one pending row, exact or `:<ref>` suffix, prints `ambiguous-ref` and the full refs, and approves nothing. An issuer row stored as `<tenantKey>:pay-1` and an issuer-less row stored as `pay-1` are that case. Passing one full ref approves that row only; one that is also the end of another waiting row's ref is `ambiguous-ref`, and nothing is approved. A lookup that names a tenant, against a ledger with no ref index, returns a row only when the row is stored as `<tenantKey>:<ref>` or an unscoped row's own `inputsHash` matches an inputs row whose principal has that tenant key. A decision with no `inputsHash`, and a decision whose `inputsHash` does not match its inputs row, are not returned. The release runs only when both of these name the caller's tenant key: the inputs row matched by the held decision's own `inputsHash`, and the principal on the operator's allow record, read from the inputs row that record's `inputsHash` matches. If either differs, or either cannot be shown, the decision is `principal-mismatch` and the tool does not run. Two issuer-less rows that share one unscoped ref under different tenant keys, as a 0.12.0 ledger can, do not prove which hold the operator approved. Neither caller's retry runs the tool. When the approvals snapshot is present, the deadline is that snapshot's `expiresAtMs`. When the snapshot is missing and this process's policy hash is the hold's, the deadline is the held decision's timestamp plus `approvalTtlMs`. When the snapshot is missing and the policy hash differs, the hold is past its deadline. After the deadline a matching allow with a primary effect is replayed and no expired record is written. A run still going is waited for first. A call that was started and has no effect on record is `outcome-unknown`. Anything else is `expired` and the tool does not run. Rebuilding a missing index reads every piece, so an effect or an inputs row in another piece is still found and the retry replays that effect. In 0.13.0 an index that 0.12.0 or earlier already rebuilt is kept as it is and can still miss such an effect; 0.13.1 appends the missing effect lines on its first open (row *Ledger rotation*). An approval is one instant: that instant is the deadline check, the budget day, and the timestamp on the allow and the spend effect. The deadline is checked again after the budget and model checks; when the clock passes it during those, a deny `expired` is signed and no allow. The allow is written after that second check and carries the approval instant, so its timestamp can be earlier than a decision written while the checks ran. A spend is recorded on the day the budget check used. A policy edit voids a pending approval that still has its snapshot: if this process's policy hash is not the hold's, the release is `policy-changed` and the tool does not run. The caller makes a fresh call. On an approval release the start mark is written before the tool runs. If it cannot be written the decision is `in-flight-unwritable` and the tool does not run. With no state directory a release that started and never recorded its effect is `outcome-unknown` on the next retry, and the tool does not run a second time. A call that is not an approval release still runs when the mark cannot be written. | Approve a short ref that matches more than one pending row. Release a hold for a caller who is not the tenant on the held inputs and on the operator's allow. Release either caller when two unscoped rows share one ref. Run a hold made under a different policy hash. Run the tool when the approval's start mark cannot be written, or run it a second time when a release recorded no effect. Tell which of two 0.12.0 unscoped rows an operator approved. Run the tool twice for one approval when the first run finishes while a second retry is being checked. Run a hold for a retry that arrives after its deadline. Sign an allow whose approval instant is past the deadline. Record a spend on a different day from the budget check. | `shown-ref-approval` |

What stays unproven for every row above: none of it has run against a
paying customer's production traffic. The pilot drills in
`tests/pilot-drills.test.ts` are tests, not a live body.

## Heartbeat and watch — since 0.4.7

The running body atomically rewrites `heartbeat.json` every 10 seconds,
including while idle. `VERAX_HEARTBEAT_EVERY_MS` sets the interval (minimum
1,000 ms). Rows also pulse it; `atMs`, `pid`, `lastDecisionN` and
`lastEffectN` remain, with `startedAtMs` and `beat: "timer" | "row"` added.
The timer is unref'd, stops on shutdown, and writes no ledger rows.
`verax doctor` treats a stale pulse as a stopped body or an unavailable
pulse, rather than an idle ledger.

Before startup control records or the first pulse overwrite the previous
beat, the body appends one `action: "start"` row to `starts.jsonl`, naming
`atMs`, `prevBeatAtMs`, `gapMs` and `pid`. With no readable previous beat,
both previous-beat and gap are null. `verax verify <stateDir>` reads these
rows with no body running and reports their count, largest gap and each
start with a missing previous beat (`starts` in `--json`). These rows are
unsigned in v1, separate from the signed halt control history; the summary
does not verify their authenticity. A gap is time since the last observed
beat, not a measured outage, and wall-clock changes can affect it.

`verax watch <stateDir> [--max-silence 30s] [--once]` checks the heartbeat.
An absent or unreadable beat, a beat older than the threshold, or one more
than 60 seconds in the future is silence. The default `--on-silence halt`
uses the existing halt switch and history (`by: "verax-watch"`, `via: "cli"`),
so subsequent calls are signed denies and a restart stays halted. Since 0.8.2
a path that does not exist, or a directory that holds other files and none of a
ledger, answers `halt-failed` with exit 3 and nothing is created there; before
that the switch was written to that path and the event reported `halted`. An
empty directory is halted: a body that is started on it reads the switch. Recovery
reports do not resume the body; the existing operator resume path applies,
including the required passkey assertion for HTTP resume when registered.
CLI resume retains its existing unsigned OS-user semantics.

`verax watch --url https://host/healthz --token-file <path> [...]` reads
`heartbeat.atMs` with an audit token from a file, never from argv. HTTPS
is required except on loopback; redirects are refused. A remote watcher
cannot halt the body: default silence handling reports it and exits
non-zero. Remote halt is out of scope. The body must check tokens through a
JWKS URL: one that reads `VERAX_JWKS_FILE`, as every local setup does, says
on `/healthz` only that it is alive, and the watcher takes that for silence.

`--on-silence exec --exec "<command>"` instead runs an operator-configured
command once per silence episode, with the reason in `VERAX_WATCH_REASON`.
It splits quoted executable/arguments and spawns with `shell: false`;
there is no shell expansion, pipe or redirect interpretation. Use an
executable script runner (for example `powershell.exe -File ...` on Windows)
for a site's own network isolation script. Command stdout is discarded so
watch stdout remains JSON lines. Failed commands are reported, and are not
retried until a recovery and a new silence episode.

`--once` exits 0 live, 3 silent and 2 on usage errors. Otherwise it looks
again `max-silence/3` after it has dealt with what it saw, printing one JSON
line for each silence episode and each recovery. The watcher runs where the operator puts it; on the same
host it shares the operator's trust. It is not an installed external service.
Silence on a single-host ledger still cannot be told from nothing happened
if that host removes or stops both the only copy and its watcher. Start
rows are unsigned in v1; a remote watcher cannot halt. No uptime or gap
activity is attested by these observations.

Guards: `heartbeat-watch`, `watch-exec`; published in 0.4.7 and listed in the matrix.

## A child's output schema is not run — since 0.5.0

Until this change the MCP client the body uses compiled every `outputSchema`
a child listed and ran it on the child's own result, inside the body. A
backtracking `pattern` in such a schema held the body's event loop past the
call's timeout: 7.9 seconds at 31 characters, about twice that for each
further character (R26, measured with SDK 1.32.1). The body now sends
`tools/list` and `tools/call` as plain requests and runs no schema a child
sends. It does not republish `outputSchema`, before or after.

## One message from a child is bounded — since 0.5.0

The bounds on a child's tools were applied after its answer had been read
and parsed, and a `tools/call` answer had none. Measured with SDK 1.32.1: an
HTTP child that answered `tools/call` with 50 MiB was accepted whole, and a
50 MiB `tools/list` was read whole before `downstream-tool-too-large`
refused it. A stdio child was already cut at the MCP client's own 10 MiB
read buffer, with no name for it (`Connection closed`). One message from a
child is now at most 10 MiB on either transport: a line on stdio, an HTTP
response body, or one event of an event stream. A larger one is counted as
it arrives and refused at the bound: the attach stops with
`downstream-message-too-large:<prefix>`, a call answers
`downstream-call-failed:<prefix>.<tool>:downstream-message-too-large`. The
child is then detached: its session is closed, calls waiting on it end at
once, and later calls answer the same without reaching it until the body
restarts. A whole `tools/list` answer is one message, so a child whose list
is over 10 MiB does not attach, whatever its `tools` selection. The bound
is not configurable. The count restarts at an empty line only for a
successful answer whose media type is exactly `text/event-stream`; an error
answer, and a JSON answer whose content type merely mentions that name, are
read whole by the client and counted whole. An event stream that ends its
lines with a bare CR is counted as one message.

Guard: `attack-r26-child-message-bound`. Published in 0.5.0.

## Downstream tools list — since 0.5.0

A downstream entry may carry `tools`, a list of the child's own tool names.
Only those are attached: they enter the registry, appear on `tools/list` as
`prefix.childName` and are held to the 64 KiB bound. The rest of the child's
list is not attached and not held to that bound. The whole list is still
read against the MCP tool shape first, so an entry that is not a well-formed
tool stops the attach even when it is not selected; and a field that shape
does not know is dropped before the 64 KiB count and is not kept. A name
the child does not offer
stops the attach with `downstream-tool-missing:<prefix>.<name>`, as any
half-attach does. A list that is empty, longer than 256, repeats a name or
holds a name outside the child-name pattern is `downstream-tools-invalid`.
Without `tools` the attach is unchanged.

The list is how an operator puts a large child behind the gate for the few
tools it writes rules for. Driven against REA (`rea-agents` 6.3.0, 139 tools,
one advertising 87 KB) on 11 October 2026: without a list the attach stopped
at `downstream-tool-too-large:rea.compare_web_captures`. With
`["analyze_javascript_application", "capture_process_scenario"]` and one
rule for the first, `tools/list` showed those two. The static analysis ran
and left an allow and an effect row. The process capture, which asked to run
`/bin/sh`, was refused `denied:no-rule` and REA never saw it. `verax verify`
reported every signature valid.

Not done: the list is not a rule. A listed tool still needs a policy rule
to run, and the list does not narrow a tool's arguments.

Guards: `downstream-tools`; published in 0.5.0.

## Stale lock after a container restart — since 0.5.0

A container restarted on the same volume runs the body as PID 1 again,
and the lock its last run left names PID 1. Up to 0.4.8 that pid counted
as alive, so the body refused with `ledger-locked:1` rather than
`ledger-locked-stale`, and `verax unlock` run in a new container (also PID
1) answered `still-running:1`; the lock could only be deleted by hand.
Measured on `veraxai/verax:0.4.7`. A lock is now held only when its pid is
alive, it does not name this process with a start time before this
process started, and, on Linux, it does not record a different boot id
(written into the lock from `/proc/sys/kernel/random/boot_id`). The body
then refuses with `ledger-locked-stale:1` and `verax unlock` removes the
lock; measured in a container built from this tree. The same rule judges
the witness's listen file and the doctor and desktop checks. Only the start
of a service that `verax install` set up takes a lock over by itself (below).

That rule read a pid and a wall clock, and two states defeated it (R26):
a lock naming this pid with a start time in the future, left behind when
the clock stepped back between runs, was read as this process's own; and
two containers on one volume, both running the body as PID 1, each read
the other's lock as its own leftover, so `verax unlock` in the second
removed the lock of the running first. A held lock is now touched every
2 seconds and records that beat (`beatMs`) in the lock file. The body,
`verax unlock` and `verax doctor` watch such a lock for five beats: a
lock that moves is held, whatever pid it names. No time is compared,
only a change. Stillness alone does not make a lock stale, because a
live body can miss its beats while a long synchronous call holds it: a
lock that does not move is then judged by its pid and start time as
before, and is stale only when that says so too. Deciding that a lock is
stale therefore takes about 10 seconds; a live one is seen within a
beat. A lock from 0.4.8 or earlier records no beat and is judged by its
pid alone. In both cases a start time that is not a finite number does
not count as a live holder, and neither does a lock that names this
process's own pid with a start time that has not come yet. A lock that
names another live pid is held whatever start time it states: after a
clock step backwards a running body's lock reads as written in the
future, and calling it stale would let `verax unlock` take it. Does not:
protect a body in another container that is frozen for longer than five
beats while an operator there runs `verax unlock` under a pid that reads
as dead or as the caller's own; that body loses the lock and its next
append stops with `ledger-lost-lock`. Does not: tell a frozen body from
a dead one whose pid another live process now has. Such a lock is still
under a live pid; `verax unlock` refuses it as `still-running` and names
it `lock-not-beating`, `verax doctor` warns, and `verax unlock --force`
removes it with `reason: "not-beating"` in `unlocks.jsonl`. `--force`
does not remove a lock that moves. A service that `verax install` set up
starts with `serve --clear-stale-lock`, which does what `verax unlock
--force` does, with the same record, so a lock left by a killed service
or a Windows shutdown does not stop the next start, even when another
process now has its pid. The service manager runs one instance, so a
still lock has no running owner there; a body frozen past five beats
outside that manager loses its lock, and its next append stops with
`ledger-lost-lock`. It removes only the lock it judged. It leaves a lock
that moves, a lock from 0.4.8 or earlier under a live pid, one it could not
read from disk, and one it could not record removing, and the body then
refuses to start as before.
The witness's listen file and the
unreleased desktop launcher do not use the beat.

Guard: `stale-lock-pid-reuse`. Published in 0.5.0.

## Automatic anchoring — since 0.5.0

`verax witness` reads `VERAX_ANCHOR_SERVICE` (https; http only on a
loopback address) and, optionally, `VERAX_ANCHOR_SERVICE_KEY` (a file
holding the service's public key) once at start. A value that is set but
unusable stops the witness with exit 64 rather than letting it run without
anchoring. After it answers a checkpoint request, the witness registers every
checkpoint in the directory not yet anchored at that service, the same
`POST /register` with the checkpoint hash and nothing else that `verax
anchor` sends, and appends the receipt to `checkpoint-anchors.jsonl`. With
the key, a receipt that does not verify is not kept. Registrations run one at
a time and never before the answer, so a slow or absent service does not
delay the body. A failure is an `anchor-failed` row in `witness-status.jsonl`
and is retried with the next checkpoint. `witness.listen.json` names the
service, and `verax doctor` reports what the running witness was started
with: anchoring, not anchoring, or checkpoints still pending with the last
failure. `/healthz` reads the witness class from the last signed or fallback
row, past checkpoint and anchor rows.

`verax verify <stateDir> --anchor-key <pem> --require-anchored [--anchor-grace-ms N]`
names `checkpoint-not-anchored` with the first 12 characters of its hash for
every verified checkpoint whose window ended more than the grace ago (default ten minutes) and has no
receipt verifying under that key, so a receipt deleted from the directory no
longer passes quietly. `--require-anchored` without `--anchor-key` does not
verify.

This detects; it does not prevent. Someone who can write the directory can
still stop the witness or remove the newest checkpoint together with its
receipt; that leaves nothing local to compare, and `verify` does not ask the
service. The witness is started by the operator, so the variable comes from
wherever the operator starts it; `verax install` does not start a witness.

Guard: `auto-anchor`. Published in 0.5.0.

## Hosted anchoring with a token — since 0.9.0

`@verax-ai/anchor-service` (`verax-anchor-service`) is a small Transparency
Service that keeps one RFC 9162 log per instance. Without
`VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87`, it speaks the `POST /register` route
the client already uses, signs COSE receipts with the Ed25519 key in
`VERAX_ANCHOR_SVC_SIGNING_KEY`, and appends `v: 1` SHA-256 leaf rows to
`VERAX_ANCHOR_SVC_STORE`. With `VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87` set (a
blank value counts as not set), it keeps a `v: 2` SHA-512 store (128-hex
`leaf_hash` and SHA-512 `prev`), serves `POST /register-sha512` only (returning
`404` for `/register` before reading the token, and vice versa on a SHA-256
instance), and answers with a paired Ed25519 (`alg -8`) and ML-DSA-87
(`alg -50`) COSE receipt over the same SHA-512 inclusion proof and `iat`. Both
halves carry VDS value `-70512`, which is this project's own value and is not
registered with IANA. Before taking the lock or touching the store, a SHA-512
instance checks that the runtime supports ML-DSA-87 keys and issues and verifies
one receipt pair over a one-leaf log in memory; a runtime without ML-DSA-87 or
mismatched keys refuses to start and creates no file. Setting
`VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87` on a store with a complete `v: 1` line
refuses to start and leaves every complete line unchanged (and likewise for a
SHA-256 instance on a store with a complete `v: 2` line); an empty store, or a
file with only a torn first line, opens as either kind. Both instances answer
only callers that present a bearer token listed (by SHA-256 digest) in
`VERAX_ANCHOR_SVC_TOKENS`. A receipt's CWT `iat` (floored to the second) is
when that receipt was signed. A repeated registration of the same checkpoint
gets the time of the repeat, not of the first registration, and even a first
registration can cross a second boundary between append and signing. The
receipt shows the entry was in the log when it was signed, during that second;
it does not show that the ledger is complete, and the operator still chooses
what to send. `verax verify` does not print this time yet.

To serve both classic and SHA-512 logs, run two instances — each with its own
port and its own store directory — behind the reverse proxy routing by path; to
close the SHA-256 log, stop its instance and keep its store file (classic
checkpoints not yet anchored still need that instance running). Deployment
conditions the service cannot check: each instance's store must sit in a
directory of its own outside the other's store, lock and takeover paths; the
two store paths must never name the same file (including via links); inspect
the store path before changing an instance's kind because an empty or missing
file does not say which kind it was; and set any combined per-owner rate limit
across both instances at the proxy, since each instance counts rate on its own.

Deployment condition: run exactly one instance per store on one host with one
pid namespace and a local file system. Under that shape, start takes an
exclusive lock directory beside the store for the process lifetime; a second
start on the same path is refused; a quiet lock whose named process cannot
still be the writer is taken over by at most one waiter (same beat / pid /
start-time / boot rule as the body's `ledger.lock`). The lock is not a
guarantee across shared volumes or foreign pid namespaces. The prev-hash chain
on the store catches edits that leave indexes or later hashes inconsistent,
and nothing else: someone who can write the store file and does not hold the
signing key can remove a suffix, change the last row, or rewrite rows and
recompute every index and prev hash; the loader accepts that and the service
then signs a different tree at the same size. The same condition covers the
path-identity check before append and before signing: on a volume that reports
inode 0 for every file the comparison proves nothing, and a process that can
rename in the store's directory can swap the path between the comparison and
the write. Whoever can write the store's directory can defeat both. Treat the
store file with the same protection as the signing key; receipts already handed
out are the outside record of what was signed. After any failed store append, or after
the process loses its lock, every later authenticated register answers `503`
`store-unavailable` until restart (unknown tokens still `401`, unknown routes
`404`), so that process will not sign from memory after a write it could not
finish. On start, a final store line with no terminating newline is treated as
a torn write: it is dropped, the kept prefix replaces the file, and one line
is written to stderr. An interrupted recovery can leave a `.store-recovering`
copy beside the store; the service never reads it, and the operator may delete
it while the service is stopped. The service account must be able to open the
store's directory for reading (the directory flush opens it), so a
write-and-search-only parent directory is not supported. Configured HTTP bounds
(`headersTimeout`, `requestTimeout`, `keepAliveTimeout`, and the connection
idle timer) are lower bounds on when a connection is cut, not exact limits:
Node adds a keep-alive buffer of about one second to `keepAliveTimeout`, and
header and request expiry are checked on an interval.

`verax anchor … --token-file <file>` and `verax witness` with
`VERAX_ANCHOR_TOKEN_FILE` send that file's content as `Authorization: Bearer …`
on every request to the service. The token is never accepted on the command
line and is not written to `checkpoint-anchors.jsonl`, `witness-status.jsonl`,
`witness.listen.json`, doctor output, or error messages. A 401 from the
service is reported as `unauthorized`, not `unreachable`.

Guards: `anchor-service`, `anchor-service-sha512`, `anchor`. The client flags are published in 0.9.0; `@verax-ai/anchor-service` is a private package and is not published to npm. The SHA-512 client request functions (`registerCheckpointSha512`, `registerStatementSha512`) exist in `packages/body/src/anchor-cli.ts` without a package entry-point export: no command calls them yet, and no ledger has a SHA-512 checkpoint yet.

## Signed start rows — since 0.5.0

A body started by `verax serve` writes v2 start rows: the v1 fields plus
`v: 2`, `prevStartHash` (SHA-256 of the previous line in `starts.jsonl`, or
null) and `sig`, an Ed25519 signature by the record key over
`verax-start-v2` and a newline followed by the canonical row without `sig`.
`verax verify` checks them under the pinned `--key`, else the key the
records carry, and says which. A signature that does not verify, a
`prevStartHash` that is not the line before, or an unsigned row after a
signed one is a problem, and the ledger does not verify. So is a row that
carries `v`, `sig` or `prevStartHash` and is not a well-formed v2 row,
a line that no longer parses included: it is named `signed start row is
malformed`. Any other line that is not a start row is a problem as well
(`starts.jsonl line N is not a start row`, or `is unreadable after a signed
start`), but for an empty one: every line of the file is a row the body wrote, and telling a tampered signed row from other damage by the
fields it still shows is a guess the writer of the file can defeat. Up to
0.4.8 such a line was a warning and the ledger verified. A line of spaces
is such a line. A signed row is accepted in one spelling, the one the body
writes: a line that parses to the same row through a second copy of a key,
padding or an escape is a problem, and so is a signature spelled with
characters base64 skips. A `starts.jsonl` that is there and cannot be read
is a problem; only a file that is not there is nothing. Unsigned rows
before the first signed one, written by an earlier version, are counted
and named as unsigned. With no records and no `--key`, signed rows are
counted and not checked. `starts` in `--json` gains `signed`,
`signedVerified`, `startKey` and `problems`; `unsigned` is now true only
when some row is unsigned.

To chain a start the body needs the line before it. It read the whole of
`starts.jsonl` for that on every start: measured, a 300 MiB file took 874 ms
and grew the process from 64 to 608 MiB, and at 700 MiB the read threw and
the body did not start. Only the end of the file is read now, and both
sizes take 2 ms. `verax verify` still reads the file whole, and one it
cannot read does not verify.

A signed row with `v`, `prevStartHash` and `sig` taken off reads as one
written before signing, and a reader cannot tell the two apart (R26). The
default therefore stays: such a file is counted, named `unsigned (not
verified)`, and verifies. `verax verify --require-signed-starts` is for a
reader who knows the ledger was written by a body that signs its starts:
every unsigned row ahead of the first signed one is `start-row-unsigned:
starts.jsonl line N` (behind one it is a problem as it always is), a line that
cannot be read there is `start-row-unreadable`, a ledger with no start row is
`start-rows-missing`, signed rows with no record key to check them under are
`start-rows-not-checked`, and the ledger does not verify. A ledger that
began under 0.4.8 or earlier keeps its unsigned rows and does not pass under
this flag. A file emptied before the body's next start begins a new chain
that passes: like rows removed from the end, that leaves nothing to compare.

Rows removed from the end leave nothing to compare. Whoever holds the
record key can write a valid row: the signature says the body's key wrote
it, not that the gap is true. A signed halt from a remote watcher is
designed in `docs/design/remote-halt.md` and not built.

Guards: `signed-starts`, `attack-r26-unsigned-starts`; `heartbeat-watch`
reads a real body's signed rows back. Published in 0.5.0.

## Key custody check — since 0.5.0

`verax doctor` opens `<stateDir>/keys/record.private.pem` as the user who
runs it. When that works and the session is not elevated, `key-custody`
fails: an agent running as that user can sign records as the body. Local
mode (`VERAX_JWKS_FILE` set) is named in the line. An elevated session that
can open it is a warning, since an administrator is outside the model. A
key the user cannot open and does not own is `ok`. A key the user cannot
open but owns fails too (R26): an owner that has shut itself out gives
itself read again with one `chmod` or `icacls`. The owner is the file's uid
on POSIX, compared with the effective uid, and the owner SID on Windows,
compared with the user's SID and the groups its token holds enabled, since a
group may own a file there. A caller refused the file's security descriptor
is read as not its owner; an owner whose own rights were narrowed by an
OWNER RIGHTS entry to rewriting the ACL without reading it is not told
apart. When the owner cannot be read the line is a warning. On Windows that read starts PowerShell once, and only when the open
was refused. Whether a session on Windows is elevated is what `net session` says and, when it
does not say so, `whoami /groups`. Every command of `verax` but help and the
version asks them first. Each has 30 seconds. When `whoami` has not answered by then, the command says so and ends with
exit code 78. Up to 0.13.1 it waited for as long as that took and said nothing.
Moving the key out of a file is designed
in `docs/design/key-custody.md` and not built; Windows CNG on 26H2 has no
Ed25519 (measured), AWS KMS does.

Guards: `key-custody-doctor`, `attack-r26-key-custody-owner`. Published in 0.5.0.

## Unrecorded disk deny answered once — since 0.5.0

When a full disk does not take a deny the body answers HTTP 507 itself. The MCP
transport then wrote its own answer to the same response: the second header
write threw, its adapter printed the stack on stderr and destroyed the
socket. The client still read the 507, but the connection that carried it
was closed under it and each such deny left a stack trace. The transport's
writes after the body's answer are now dropped, so the 507 is the only
write and the connection stays open.

Guard: `disk-unrecorded-one-answer`. Published in 0.5.0.

## Unknown policy keys refused — since 0.5.0

Up to 0.4.8 the policy parser dropped a key it did not know, so a misspelt
control loaded without a word and the policy was weaker than the file read:
`requireInput` for `requireInputs` let a call with no `_inputs` through,
and `dailyMax` written inside `spend` set no daily cap. The parser now refuses an unknown key on the document
(`policy-unknown-key:<key>`), on a rule (`policy-rule-unknown-key:<id>:<key>`),
in `spend` (`policy-rule-spend-unknown-key:<id>:<key>`) and in `limits`
(`policy-limits-unknown-key:<key>`), and the body does not start. The shipped
policy carries only known keys. A policy file that holds comments or notes
under keys of its own stops loading after this change; move them out of the
file. Snapshots already in `<state>/policies/` were stored as the file was
written, under the hash of the document without the extra keys; they are
still read, so the cleaned policy starts on the same state directory and the
panel and `verax approve` still find the historical policy.

A `spend` block is read on the `spend` tool only. On any other rule it set
no cap and stayed out of the policy hash, so two files that read differently
shared one hash (R26). The parser now refuses it
(`policy-rule-spend-not-spend-tool:<id>`); a snapshot already on disk is
still read. `verax reconcile --channel card` took statement descriptors from
the stored document, where such a block on another rule could add a
descriptor the hash did not cover; it now takes them from the parsed spend
rule only.

The gate reads the host of `message.send` only under a rule that carries
`egress: true`, and only such a rule reads the top-level `egress` list. A
rule without the mark sent anywhere, with a list in the file or without one,
while the tool's own description says a host is reached only when the
policy lists it (R26). The parser now refuses a rule for a tool whose host
the gate reads, today `message.send`, that does not carry the mark
(`policy-rule-egress-unmarked:<id>`), approve mode included, and a list no
marked rule for such a tool reads (`policy-egress-unused`); an empty list
is a list. A mark on a tool with no host reader refuses every call to it
and keeps no list. A mark on the `spend` rule is refused
(`policy-rule-egress-on-spend:<id>`): the gate decides a spend by payee and
amount before it looks at a host. A
marked rule in a document with no list loads and reaches no host. A
snapshot already on disk is still read. A policy with an unmarked
`message.send` rule stops loading after this change: add `egress: true` to
the rule and name the hosts it may reach in `egress`.

Guards: `policy-unknown-keys`, `policy-snapshot-unknown-keys`,
`attack-r26-egress-unused`. Published in 0.5.0.

## Memory integrity halt and signed alarm — since 0.7.0

On a detected memory integrity failure, Verax stops new gateway calls and
delivers a signed alarm to the configured webhook, retrying until the
receiver accepts it.

`memory.get` that sees `memory-integrity-mismatch`,
`memory-integrity-missing`, `memory-integrity-unattested`, or
`memory-integrity-history-unavailable` writes `<stateDir>/halted`
(`haltBody`, `by: "verax:memory-integrity"`, `via: "integrity"`) and
returns that integrity code. Decision-input resolution (`readMemoryMeta`
on `_inputs`) that sees the same failure also opens the halt, but that
call is answered `denied:halted:<ref>` — the integrity code is not
returned on the `_inputs` path. An object that cannot be read, because the
disk fails or another program holds it for longer than a call waits, says nothing of
the item, and nothing is halted. `memory.get` fails with `storage-fault:<code>`, and a
call that names the item in `_inputs` is refused with a signed `input-unreadable`. That
stays the answer to its `_ref`: ask again with a new one. Up to
0.13.1 it was taken for `memory-integrity-mismatch`. An object can stand under two names,
`<revision>.json` and `<revision>.json.tmp`. What can be read under one of them and is not
the object that its commit names is a mismatch, and halts, also while the other name
cannot be read. When a webhook is configured, one signed
incident is written. A body that is already halted does not open a
second incident. Later gateway calls are `denied:halted:<ref>`.

The halt history line carries `eventId` (and `triggerCode`). When a
crash or write error after the switch leaves an alarm undelivered,
opening the body attempts to complete the missing outbox file under that
same `eventId` when no delivery record exists. That needs the incident
record or the integrity halt history to survive, the record keys to be
available and a webhook to be configured.

The webhook is `listen` / `createBodyServices` `alarmWebhookUrl` /
`alarmRetryMs`, or `VERAX_ALARM_WEBHOOK_URL` / `VERAX_ALARM_RETRY_MS`
(same pattern as `VERAX_KEYS_DIR`). Default retry is 30000 ms, floor 100 ms.
The URL must be `https:`; the only `http` exceptions are `http://127.0.0.1`,
`http://[::1]`, and `http://localhost`. Any other `http` URL (for example
`http://example.com`) is a start error (`alarm webhook URL needs https…`)
and the alarm stays off. Redirects are not followed; a 302 is not delivery.
The POST times out at 10 seconds; 2xx is acceptance; the response body is
not read. The envelope is `{ payload, sig }` with `sig` ed25519 over
`canonical(payload)` using the record private key. `payload` is `v:1`,
`purpose:"verax.incident.v1"`, `eventId`, `observedAt`, `triggerCode`,
`scopeKind:"global"`, `enforcementState:"halted"`, `keyId` (SHA-256 of the
record public key SPKI DER, first 16 hex), and `memoryHead` `{seq,lastHash}`
when the store has one. It does not carry memory content, `source`,
user data other than an id, tokens, or file paths.

Pending deliveries live in `<stateDir>/alarm-outbox/<eventId>.json` (temp,
fsync, rename). A 2xx first appends a durable `alarm-history.jsonl` line
(fsync) and only then deletes the outbox file; a readable delivery line
for that eventId stops a second send. The body retries the same `eventId`
every `alarmRetryMs` and resumes pending files on open. A filesystem
error inside the sender is written as one stderr line. A receiver that cannot
be reached, or does not answer 2xx, is not named there. Either way the pending
file stays, and a later tick tries it again. Closing the body aborts
the active POST, clears the timeout, waits for the running tick, and
does not change outbox or history after that. Alarm delivery is not a
tool an agent can call.

### When the halt switch cannot be written

The halt is the regular file `<stateDir>/halted`. If that path cannot be
written (for example something else already occupies it), the body still
stops: an in-process flag refuses every gateway call, approvals
included, with `denied:halted:<ref>`. The flag exists only for this
case. Once the switch file exists it is the single source of truth and
the flag is cleared, even if `halt-history.jsonl` cannot be appended, so
a `verax resume` from another process lifts a normal halt.

An operator halt reports what it achieved: `verax halt` exits non-zero
with `halt-failed: switch-unwritable`, and `POST /api/halt` answers 5xx,
when the switch could not be written. `verax resume` from another
process exits non-zero with `resume-failed: switch-path-blocked` when the
switch path holds something that is not the halt file, because a running
body may still hold the halt in memory. Clear the path, then resume
through `POST /api/resume` on that body. A body writes its switch when it looks
again and the path is free. Until then the disk shows no halt, so `verax resume` answers
`not halted: no switch in this directory` and adds that a running body can hold one in
memory: `GET /api/halt` on it tells. Up to 0.13.1 the answer was `not halted`.
Since 0.8.2 both commands also
exit non-zero with `not-a-state-dir` for a path that does not exist or a
directory holding no ledger files, and create nothing there; before that,
`verax halt` on a mistyped path created it and answered `halted` while the
running body kept allowing calls. An empty directory is still accepted,
with a note, because a body started on it reads the switch.

`GET /api/halt`, the panel and the operator page say what the gate does. In this
state that is `{"halted":true,"switch":"unwritten"}`. Up to 0.13.1 they said that
the body was running. Such a halt has no line in `halt-history.jsonl`; the resume
that ends it has one.

### A halt between the allow and the run

A call can be allowed and then meet a halt before the tool starts. The
tool does not run. The allow's ref gets a signed effect row
`effectClass: "<tool>:halted"` with the allow's dispatched `effectHash`,
and the start mark is removed. A retry of the same `_ref` answers
`denied:not-run-halted:<ref>` and does not run the tool; a new `_ref` is
a new call. The panel shows the row as its own outcome
(`status.halted`), not as a completed run.

- `verifyLedger` binds a self or same-org `:halted` row only when the
  same allow has the same `ref`, the same `effectHash`, and an explicit
  `effectClass` that the row repeats with `:halted` appended. A
  wrong-hash or wrong-class `:halted` row, or one on a deny, does not
  bind.
- `explain` drops Cedulon's `effect-class-mismatch` only when every row
  it audited for that ref (the ledger row, and the presented extract or
  the stored receipt) is such a bound `:halted` row; an extract with
  more than one row is never excused. `effect-mismatch` is never
  dropped.
- `reconcile` does not match an external statement to a `:halted` or
  `:threw` row by ref, so such a statement stays a ghost. Reconcile
  counts only `spend` rows as money spent.
- `:threw` is unchanged. It does not mean the tool never ran: the tool
  was called and an external side effect may have happened, but its
  completion was not verified. `explain` still reports a `:threw` row as
  `effect-mismatch`.

### Incident ids without randomness

The incident `eventId` comes from `randomUUID`, then `randomBytes`. If
both fail it is derived from the observation time, trigger, record key
id, process id, a counter and any spare bytes, so two incidents in the
same millisecond still get two ids.

### Upgrading from 0.6.1

1. With the body stopped, review the old memory contents.
2. Run `verax memory reattest <stateDir>` with the same key and head
   configuration the body will use.
3. Then start the body. The first read of an unre-attested legacy
   record stops the body. `verax resume <stateDir>` lifts the halt as
   the OS user who runs it; `POST /api/resume` asks for a passkey once
   an operator is registered.
4. If the body is already halted, reattest does not lift that halt.
   After reattest, a resume is still required.

Limits: an attacker who can write the machine can delete the `halted` file
and the outbox; an independent external observer is a later stage (P4).
The alarm signature binds the event to the record key; if that key is
stolen it does not prove the event is truthful.

Guards: `blackbox-p1`, `blackbox-p1-url`, `blackbox-p1-durability`,
`blackbox-p1-c`, `blackbox-p1-e`, `blackbox-p1-f`, `blackbox-p1-g`,
`blackbox-p1-h`, `blackbox-p1-j`, `blackbox-p1-k`, `blackbox-p1-l`,
`blackbox-p1-m`.

## Data classes on arguments and results — since 0.8.0

A `version: 2` policy may name data classes on a call's arguments
(`dataClasses`: `allow`, `mask`, `local`, `block`) and on its result
(`resultClasses`: `allow`, `mask`, `block`), and say what happens to image
and audio blocks in a result (`media`; audio may be `transcribe`, with a
command the operator runs on this machine). The masker is
`@conarium-ai/mask`, pinned to an exact version (0.3.5); transcripts use its
`speech` pipeline, text results and a tool's error text its `text` pipeline.
Where a class rule applies to a call that is allowed or held, its signed
decision carries the argument counts and a hash of what is forwarded. A
result that a rule changed, blocked or could not scan leaves its own chained
signed decision with counts and a hash of what the agent received; a result
that goes through unchanged leaves none. Neither holds a value or a
transcript, and `verax verify` holds a result record to the call's effect
row. Rule by rule,
what is in the tree is `docs/design/data-classes.md` ("What is in the tree"
and "Results and audio"); this section does not restate it.

### Upgrading from 0.7.0

Without `dataClasses`, `resultClasses` and `media`, calls and results leave
as before with one change: an image or audio block a downstream tool returns
now reaches the agent as an image or audio block. In 0.7.0 the body turned
it into JSON text, so the agent saw the base64 bytes as text.

### Upgrading an installed service

Update the administrator-owned copy first. On Windows, in an elevated shell:
`npm install -g --prefix "$env:ProgramFiles\verax-cli" @verax-ai/body@0.14.1`.
On Linux: `sudo npm install -g --prefix /opt/verax-cli @verax-ai/body@0.14.1`.
On macOS the same prefix is `/opt/verax-cli`. Run the rest from that copy, not with
the `uninstall` of 0.13.1. On Linux and macOS the older one can delete the service
account also with `--keep-state`. The kept files then belong to a user number that no
account has, and an account made later can get that number, and with it the record
keys and the ledger. On Linux it can also refuse to run, when the home of the account
that runs sudo is not `/home/<name>`.

If the older `uninstall --keep-state` has run already, look at the owner of the kept
state directory before you make an account or install: `sudo stat -c '%u %U'` with its
path on Linux, `sudo stat -f '%u %Su'` on macOS. Do the same for the directories that
`VERAX_KEYS_DIR` and `VERAX_MEMORY_HEAD_DIR` name, where they are set.

- The number has no name (`UNKNOWN` on Linux, the number again on macOS), and you know
  that no other account has had it since: give the state directory to root,
  `sudo chown -R root` with its path, and run `verax install --force` from the new copy.
  The install gives only the state directory to the new account. With a separate
  directory for the keys or the memory head, settle first how the new account gets to
  it: a service that cannot read its keys does not start.
- It has the name of another account, or you cannot rule out that another account had
  the number for a time: that account could read the keys and change the records, the
  rules and the settings. Do not use any of these directories again. Keep them as
  evidence. Note their owner, rights and times first (`sudo stat` with the path). Then
  move each into a new directory that only root can enter, on the same filesystem, and
  look that it arrived. For the state directory on Linux: `sudo mkdir -m 700
  /var/lib/verax-old` and `sudo mv /var/lib/verax /var/lib/verax-old/`. On macOS the
  state directory is `/Library/Application Support/Verax/state`, and the new one can
  stand in `/Library/Application Support`. Then install
  without them, which makes new keys. Tell whoever verifies your records that the old
  keys are not to be trusted from the time of that uninstall. Replace the passwords and
  tokens that `verax.env` and the files it names held, and do not copy old settings
  without reading them.

#### On Windows, with a restart in the middle — since 0.14.1

A program that the service started can go on after its task was ended, as `verax-svc`. Up
to 0.14.0 it could change the state directory while an install or an uninstall worked
there with administrator rights. Since 0.14.1 both commands do that work only when Windows
was started again after the account had been disabled and the task had been stopped. The
upgrade or the uninstall of a running service therefore needs a restart in the middle.
Where all of that has happened already, a command goes on at once. Where there is neither
such an account nor a state directory, it asks for no restart, so a first install has
none.

Take the administrator's copy of 0.14.1 for every step, and the same administrator
account, for the token and the panel record belong to the account that types the command.
0.14.0 and earlier do not take the lock that keeps two of these commands apart: run none
of them meanwhile.

1. Run `verax install` from the new copy. It changes nothing, ends with the code 78 and
   prints the two commands. When it also names something that stands in the way, settings
   that it could not read or an `install.json` that is gone for example, put that right
   and type it again first. Look at the flags of the second command, at `--panel-port`
   above all, and save both. If you install from tarballs, give `--from-tarballs` with the
   new ones here as well: this step names a missing directory and rights that the install
   would refuse. It reads the tarballs for their hashes and does not check what is in
   them.
2. Run the first one, `verax uninstall --keep-state`. It stops the service, disables
   `verax-svc`, gives the account a new password that is kept nowhere, and notes this in
   the registry under `HKLM\SOFTWARE\Verax\ServiceStopped`. It makes the account,
   disabled, where the state directory is there and the account is not. It removes nothing
   of the install. When all of that went well it ends with the code 3010, and stderr has
   the line to run after the restart. With any other code, first put right what stderr
   names.
3. Restart Windows. Choose Restart, not Shut down: with Fast Startup a computer that was
   shut down does not begin anew.
4. Sign in with the same account and run that line in an elevated PowerShell, until it
   ends with 0. It removes the task, the code, and the `agent.token` and `panel.json` of
   your account. The state directory, `install.json`, the disabled account and the
   registry key stay.
5. Run the second command, `verax install --force` with its flags. It removes the registry
   key and enables the account. It asks for another restart only when something changed
   since step 4.

The service is off from step 2 to step 5. A full `verax uninstall` takes the same two
runs. The second one removes the state directory, the account and the registry key as
well, and leaves `install.json` and copies of earlier settings in `%ProgramData%\Verax`.
When the account or the task is enabled between the two runs, the password is changed or
the registry key no longer fits, the command stops the service again and asks for another
restart. When the account cannot be read, or when all but the task shows that the service
is off and the task cannot be read, the command ends with that error and changes nothing.
To stop the service neither command looks for programs of the account or ends them: the
restart does.

In a script the 78 of step 1 is expected. After either of the two commands go on when it
ends with 0. After 3010 restart Windows and run the same line again. 75 means that another
`verax install` or `verax uninstall` is running and nothing was changed: wait, then run
the line again. After any other code stop and read stderr. In PowerShell read
`$LASTEXITCODE` right after the line. A text that you give to `powershell.exe -Command`
has to end with `exit $LASTEXITCODE`, or 3010 and 75 arrive as 1. Write the path after
`--from-tarballs` in full.

An install that fails from the moment it begins to enable the account is not taken back.
It ends with 1, stops the service and disables the account, or says which of these it
could not do, and prints the two commands to go on with. Unless the install had registered
its task, stderr tells you above the commands to look whether a task `Verax Body` is there
and whose it is, for the first command removes it. Do not enable the task or the account
by hand. The `verax.env` that the failed install wrote stays, and the next install goes by
it as it stands then. `--days` and `--from-tarballs` are not in that file: give them
again. stderr names the copy of the file from before, `verax.env.before-<time>-<16 hex
digits>` in `%ProgramData%\Verax`, a directory that the install closes to all but
administrators and SYSTEM; a right that somebody gave another account there by hand stays.
An install that ends well removes its copy, or names it when it cannot. A full uninstall
names the copies that it finds and does not remove them. An install that fails earlier is
taken back, as on Linux and macOS.

Two steps still touch the state directory while the service runs. Step 1 reads the
settings there and looks through the directory for links, to name what the install would
refuse. It writes nothing. And at the end of an install that opened the panel, Verax reads
whether a passkey of the panel is in use. When none is, and the output is a terminal, it
writes a pairing code. It looks right before whether one of these files or the directory
is a link. A program of `verax-svc` that puts a link there between that look and the write
is not kept out. `verax operator enroll --panel --state <dir>` writes the same file,
without that look. An install with `--no-panel` has no such step.

#### What stays and what is checked

`verax uninstall --keep-state` stops the service and leaves the state directory.
On Windows it keeps `verax-svc`, disabled until the next install. On Linux and macOS it keeps `verax` / `_verax`
and the group, and writes the install marker beside the state directory
(`/var/lib/verax-install.json`, or `install-kept.json` under Application Support)
before the code directory is removed. Then `verax install --force` installs over
the kept state. `--force` reads `verax.env`: lines you added stay, and a `--port`
or `--operator-door` you pass replaces only those settings, and `--panel-port` also
closes an operator door at `localhost`, whose place the panel takes. An
`--operator-door`, also one with the address that is there already, takes a
`VERAX_OPERATOR_BIND` away: an HTTPS door then listens at `127.0.0.1:8788`, so look at
the proxy in front of it. With a new
port the audience changes too, while it is the one that belongs to the old port, and the
install's own issuer gets the paths its key set and token are written to. Any other
setting keeps the value already in the file. An upgrade that does not come up and is
taken back puts the file back as it was. If it cannot, or finds that somebody changed the
file while the install ran, it says so and leaves the file as it is. The policy file, the
ledger, the record keys, and the passkeys stay. `--force` issues a new local issuer key and agent token, so
clients that use the local token reconnect with the new one. The new token is good for
30 days: if you chose another length with `--days`, give it again. An organisation
issuer is left as it is: the install places no local agent token in your account.

The settings file is checked before anything is changed. On Windows, since 0.14.1, the
`verax install` of step 1 checks it while the service runs, and the two commands check it
again after the restart. A setting the body would refuse is named, and so is a `VERAX_POLICY_FILE`, `VERAX_DOWNSTREAM` or `VERAX_JWKS_FILE` that is not
a file on this computer. Two files may be missing, because the install makes them: the
policy at its own path and the local issuer's JWKS. `uninstall --keep-state` removes
nothing when it finds a file of your own, or one that you changed, under the code
directory, because it takes that directory away whole: move the file, and if `verax.env`
names it, write its new path there. It looks once more when the service has stopped, and
ends there for a file that came meanwhile. What you put there after that goes with the
directory. The list of the install's files is `MANIFEST.sha256`. Where that is gone or cut
short, nobody can tell which files are yours, and the whole directory is moved beside its
place, under its name and eight more characters; stderr names it. Verax writes that list
and its records under another name first, which has a process number, 16 hex digits and
`.tmp` at its end: a file with such a name is taken for Verax's own, whatever is in it. On
macOS the code directory is `/Library/Verax/code`: a file of your own beside it stays, also
after a full `verax uninstall`, and the next `verax install` then asks for `--force`. An
install gives `/Library/Verax` itself to `root:wheel` with the mode `0755`, also one that
was there before. `uninstall --keep-state` stops as well at settings that the install
after it would refuse whatever its flags. A setting that a flag puts right does not stop
it, so run `verax install` first, while the service still runs. It names what stands in
the way, but not always all of it at once: put that right and type it again, until it
names nothing more. Type it once more with the flags you mean to use, those in the printed
command as well: they are checked with it.

On Linux and macOS the kept directory belongs to root while the install runs. A file
in it that has a second name (a hard link) stops the install, because giving the
directory back would give the other name away too. On Windows the install gives the
kept files their rights anew, and takes away those of an account that is gone, which up
to 0.13.1 stayed on the state directory. A link in it, to a file or to a directory, stops
the install for the same reason.

If either command stops half way, run both again. On Linux and macOS a full
`verax uninstall` keeps the marker until its last step, so one that stopped can be
run again and still knows the account it made; an account it cannot read is reported
and is not taken for one that is gone.

On Windows, `uninstall --keep-state` still removes `agent.token` and `panel.json` from the
invoking account's `agent-token` directory, and the directory when nothing of yours is
left in it. Copy a token you placed there yourself before you start. When Windows does not
say which account calls, they stay: stderr says so, the exit code is 1, and the same
command takes them when you type it again.

`verax install` refuses a code directory that already exists and changes nothing. It
prints the two commands, unless the version that stands there is newer than its own. A
flagless upgrade leaves the panel as the kept settings had it: shut stays shut.
`--panel-port` opens it. Where the panel is shut and no door is set at `localhost`, the
second of the printed commands has that flag in it, with the first port that is free:
put `--no-panel` in its place to keep the panel shut, which also removes `panel.json`
and `panel-identity.pem`. A first install that failed part of the way can be typed
again, unless stderr names a command that comes first, as on Windows once the account was
enabled. After one that was stopped, by a
closed window or a power cut, the same command goes on, or names what comes first: an
uninstall, or the removal of an empty directory or of an account that nothing yet says
is Verax's. install-e2e runs the two-command upgrade on Windows, Linux and macOS, from
the same version, from 0.14.0 and from 0.13.1, and once over an install that was killed half way. Its
Windows computer is not restarted between the two runs: the job looks that no process is left
whose owner it can read and which is `verax-svc`, names those whose owner it cannot read, and
removes the volatile key that a restart removes. It also installs with the panel, asks it for its signature, and opens and shuts the panel
in upgrades. On Windows that job is elevated, so the check of a normal window calls the
function with the opener and the terminal given to it, not the full `verax panel`
command. On Linux and macOS `verax panel` runs under a virtual terminal with
`SSH_CONNECTION` set, so no browser is opened. The service definition carries
`--clear-stale-lock`. On Windows the task no longer has the default limits that stopped
the service after three days and on battery, and it tries a start every five minutes.
The upgrade is not a boundary against an administrator of the same machine.

### Known limits in 0.8.0

- Once a policy names `dataClasses` (at the top or on any rule) or
  `fileTypes`, an argument nested deeper than 64 levels is refused
  (`data-class-unscanned`) on every tool, and the halt and disk-low records
  leave `source` off `_inputs`, including for a tool whose own classes are
  all `allow`. Both fail closed; neither happens without those keys.
- `approvals.jsonl` is not signed. Every row an approval, the terminal, the
  operator door or the ledger API uses is held to the signed defer in its
  arguments and its agent, but the daily cap still sums the amounts of
  earlier approved rows as the file states them, and the time a held call
  runs out is read from the row as well. Someone who can write the state
  directory while the body is stopped can move that time.
- `explain()` of a result record checks that record and its binding to the
  call; findings on the call itself are reported by `explain()` of the call
  and by `verax verify`.
- `verax verify` keys result records by ref. Two signed result records under
  one ref count as one when it checks that a call has at most one; producing
  them takes the record key.
- The in-memory inputs log used by tests keeps one row per ref.
- To hold a row to its signed defer, `verax approve`, the operator door's
  list and its approve read the decision and inputs files whole on each
  request; on a large ledger that is a full read per request.

Guards: `data-classes`, `result-classes`, `result-classes-error`,
`result-record-verify`, `downstream-media`.

## SCRAPI registration with a Signed Statement — since 0.9.0

`verax anchor <stateDir> --service <url> --x5chain <chain.pem>`, and for
`verax witness` `VERAX_ANCHOR_X5CHAIN=<chain.pem>` beside
`VERAX_ANCHOR_SERVICE`, register each checkpoint over SCRAPI instead of the
digest route. The witness signs a Signed Statement (RFC 9943) for the
checkpoint: a tagged COSE_Sign1 in the hash envelope shape (the payload is
the 32-octet checkpoint hash, 258 names SHA-256, 259 `application/cose`),
EdDSA under the witness key, with CWT claims naming the issuer
`did:x509:0:sha256:<root certificate SHA-256>::subject:CN:<leaf CN>` and the
subject `verax-ledger:<SHA-256 of the witness public key>`, and the chain in
x5chain, leaf first. Only the checkpoint hash leaves the machine, as before;
the chain travels with it. The statement is sent as
`POST /entries?api-version=2026-03-26`. Only the entry id is read from the
Location of the 303; the entry is then asked of the same service
(`GET /entries/{id}`, 302 or 202 while pending), once a second and at most 30
times, until it answers with the receipt.
The row (`v: 2`, `route: "entries"`) keeps the statement, the entry id and
the receipt. A refusal names the HTTP status and, when the service sent
concise problem details, their detail or title, for example
`HTTP 400: COSE_Sign1 is not tagged`. Without a chain the digest
route and its `v: 1` rows stay as they were.

Verax does not issue certificates. The operator issues a leaf for
`keys/witness.public.pem` and hands Verax the chain as PEM, for example with
OpenSSL 3, where `leaf.ext` holds `basicConstraints=critical,CA:FALSE` and
`keyUsage=critical,digitalSignature`:

```
openssl req -x509 -newkey ed25519 -nodes -keyout ca.key -out ca.pem -subj "/CN=Witness CA" -days 3650 \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
openssl x509 -new -force_pubkey keys/witness.public.pem -subj "/CN=verax-witness" \
  -CA ca.pem -CAkey ca.key -days 3650 -extfile leaf.ext -out leaf.pem
cat leaf.pem ca.pem > chain.pem
```

A chain of one certificate, or one whose leaf holds another key, stops the
witness with exit 64. `verax anchor` refuses it with exit 64 as well, once a
checkpoint waits; with nothing to anchor it does not read the chain.

`verax verify <stateDir> --anchor-key <pem>` reads a `v: 2` row offline. The statement
must name the checkpoint, verify under the key the checkpoint verified under
and carry that key in its x5chain leaf. The receipt must be a CCF receipt
(vds 2, CCF_LEDGER_SHA256) whose leaf commits to the SHA-256 of the statement,
and verify over the root its path rebuilds under the pinned key.

What was run: microsoft/scitt-ccf-ledger 0.21.0 (9aac12f), built from
source and run as a single-node development service on an AWS EC2 host
(eu-central-1, no inbound rule), with a ledger written by a real body and
witness on the same host. The service registered the statement after
resolving its did:x509 against the chain and returned an ES384 receipt;
`verax verify --require-anchored` verified it under the service identity
key, and `ccf.cose.verify_receipt` and pyscitt `verify_transparent_statement`
accepted the same receipt and the transparent statement the service returns
for the entry. `tests/fixtures/anchor-ccf` holds that ledger, the receipt
and the transparent statement.

What it does not do. The development service runs with authentication off
and a permissive registration policy, so no policy was exercised. `verify`
does not resolve the did:x509; the service does when it registers. A receipt
says the service's ledger holds the statement, not that the service agrees
with what the checkpoint counts. No other SCRAPI service has been tried.

Guards: `anchor-scrapi`, `signed-statement`, `ccf-receipt`.

## Period report — since 0.9.0

`verax report <stateDir> --from <YYYY-MM-DD> --to <YYYY-MM-DD>`
reads a ledger directory the same way `verax verify` does: offline, with no
body running and nothing on the network. The window is
`[from 00:00:00Z, to+1 day 00:00:00Z)`; the `to` day is included in full.
Counts come only from the decision records and checkpoints that
`verax verify` attested, and only when the ledger verifies. When it does
not, every count is `null` (JSON, HTML and text say so with the
verification problem classes); unverified material is never counted. It
counts attested decisions in the window (allow, deny, defer, in total and
per tool name, with records that have no usable subject counted beside
the per-tool table so those numbers plus that field equal the totals;
since 0.14.0 a record that an approval was used is none of them, and
`decisions.takeUps` counts those when there are any),
held calls from attested defer records whose hold time
falls in the window (approved when the first terminal signed bound answer
after the defer in chain order names it and agrees on request hash and
tool and is an allow; closed without an allow when that first answer is a
deny, expired or otherwise; still held when no signed bound answer exists
and no later unbound record could have answered it; when a held defer
could have been answered by an unbound record anywhere after it in chain
order, `stillHeld` is not established and the report says how many held
records an unbound inputs row could have answered; unmatched when the
defer has no usable reference, shares its reference with another defer,
or its only bound answers disagree on request hash or tool), and attested
checkpoints whose coverage overlaps the window under the same
`[startMs, endMs)` rule with `start < end`.
The report never accepts `--operator-credentials`, `--require-anchored`,
`--anchor-key` or `--require-signed-starts`, so anchor rows are only
counted as present and not checked. Since 0.14.0 it accepts
`--legacy-epochs-until`, `--key`, `--effect-key`, `--witness-key` and
`--checkpoint-key`, with the same names and meaning as in `verax verify`;
without them it verifies with default options only. With any of them, the
JSON, HTML and text forms record what the reader stated: the bound,
whether `legacy-checkpoint-epochs` was applied, and the SHA-256 of each
stated key's SPKI DER. A run that states none of them keeps the
earlier layout. What it says comes from this version's verification, so for
the same ledger its bytes and its digest can differ from an earlier version's.
A missing or malformed value, one of these options given twice (only
`--witness-key` may be), or a key file that is unreadable, empty, or not
exactly one Ed25519 `PUBLIC KEY` block, exits 64 and writes nothing; the
message names the option and the reason, not the path or the file. When
`--from` or `--to` is given twice, the last value counts.
A signature field present on an approving record is reported
as a field present, not as a verified operator signature.
`approvals.jsonl` may be noted when malformed but never changes the
verdict or any count. The verdict is only what `verax verify` would give
for the whole ledger under the same options (the default options when
none of the five is stated), naming each problem by
its stable class only (a known class prefix from the verifier's problem
strings, matched before a space, a colon or the end, or else
`unclassified`; ledger refs and other detail are not the class; run
`verax verify` on the machine for the detail), the first and last record
time in the window, the record count, and the ledger head hash when the
ledger verifies. The ledger directory path does not appear in the JSON,
HTML or text form; the same ledger reached by a relative path, an absolute
path or a copy in another directory yields the same JSON and digest.
`--json` prints one object with a fixed key order and no generation
timestamp; the digest is SHA-256 of those same display-safe JSON bytes
(bidi, combining and control characters escaped). `--out <file.html>`
writes one self-contained HTML file through an exclusive create (random
temporary name, hard link into place, refusing to overwrite) and refuses
any path inside the state directory; success and refusal messages print
the base name only. Without either flag it prints a short plain-text
summary and the digest. Exit code is 0 when the ledger verifies and the
same non-zero code `verax verify` uses when it does not (including an
unreadable state directory, which still yields a report that says NOT
VERIFIED with a fixed problem class and no path). A corrupt ledger
manifest or an unreadable anchors file still produces the report with
null counts, marks the ledger as not verifying, and exits with that
verify-failed code (no stack trace on stderr). Usage errors (unknown
option, malformed dates, `--from` after `--to`, overwrite, `--out` inside
the state directory, a bad value for a reader option) exit 64.

What it does not show. It counts what is in the ledger. A call that never
passed through the gate is not in it. A count is not a judgement that a
decision was right. Counts are taken only from records and checkpoints
that verification attested, and only when the ledger verifies; when it
does not, every count is null. A held call is a signed defer counted by
the time it was held, matched only by a later terminal bound answer that
agrees on request hash and tool; when a held defer could have been
answered by an unbound record anywhere after it, still held is not
established. `approvals.jsonl` is not the source of a count and does not
change the verdict. A checkpoint is
counted when its coverage overlaps the window under the same
`[startMs, endMs)` rule with `start < end`. The report does not name the
ledger directory. Verification problems are named by class only; run
`verax verify` on the machine for the detail. A ledger that cannot be
read still yields a report that says it does not verify. Argument values,
payee names, amounts, prompts and operator names do not appear; tool
names and counts only. An operator's identity does not appear as a hash
either: the report counts the approvals that carry an operator signature
field and those that do not.

Guards: `report`.

## RS256 agent tokens and a non-URL audience — since 0.9.0

An agent token may be signed with RS256 as well as ES256 and EdDSA, the
default of most hosted identity providers. `jose` refuses an RSA key under
2048 bits when it verifies and checks that the key type matches the
algorithm; HS256 keyed with the RSA public key, PS256, RS256 against an EC
key and `alg: none` are refused. Operator credentials are not changed.

An audience that is not an http(s) URL no longer turns an unauthenticated
call into HTTP 400. `resourceMetadataUrl` threw on such an audience, so the
401 branch failed and the outer handler answered `bad-request`; a call with
a valid token was not affected. The 401 now carries a plain `Bearer`
challenge, no metadata document is served, and `verax doctor` warns
(`audience-url`). Seen on Amazon ECS with AWS Fargate on 20 November 2026.

The container image is built on `node:24-alpine` with `apk upgrade`.

Guards: `auth-rs256-audience`.

## Policy rehearsal — since 0.10.0

Use `verax policy rehearse --policy <file> <stateDir>` to compare a proposed
policy with decisions already recorded in the ledger.

Guard: `policy-rehearsal`.

## HTTP downstream credential — since 0.10.0

A body without a JWKS file refuses an HTTP downstream that has no
credential in `headers`, that answers one
`initialize` sent with none of those headers
(`downstream-http-credential-required:<prefix>`), or whose probe cannot
decide (`downstream-http-credential-undecided:<prefix>`). A body with a
JWKS file refuses in the same cases when `VERAX_INSTALLED=1`. The probe
sends the protocol version the real connection sends, reads the stream as
it arrives, and counts only the message whose `id` is its request. A
JSON-RPC `result` is enough (`"error": null` counts), and a 2xx that times
out after the headers, passes 1 MiB before that message, or does not parse,
is refused the same way. Only 401 and 403 count as the child refusing the
probe. Any other status, a JSON-RPC `error`, a connection error, or a
timeout before the headers is undecided. After a refused `initialize`,
since 0.14.0, a `tools/list` and a `tools/call` go out without the
credential too, and the same rules hold for each: up to 0.13.1 a child that
guarded `initialize` and no other method was attached. The call has a made-up
tool name, `verax-credential-probe-no-such-tool`, so that it runs nothing. A
child that wants a session first and answers 400 or 404 to these two was
attached up to 0.13.1 and is undecided now: let it, or the proxy before it,
answer 401 or 403 to every request without the credential. The `verax doctor
--env-file` of 0.14.0 says so before an upgrade is started. `"unauthenticated":
"acknowledged"` is the only way to attach it anyway, and that field is part
of the pin. An administrator's `verax install` writes `VERAX_INSTALLED=1` into
`verax.env`.
`verax doctor --env-file <file>` loads that file the way `verax serve
--env-file` does, fails when the probe sees a result or cannot decide, and
warns for an acknowledgement. Doctor does not open `verax.env` unless the
flag names it. `verax init --local`, and `verax install` in a person's own
account, do not write `VERAX_INSTALLED` and only warn; at attach that warning
is one line on stderr.

Guard: `downstream-http-credential`.

## Session taint — since 0.10.0

One session is the SHA-256 of the tenant key and the JWT `jti`. Session tracking applies to a call that carries a `jti`. The body refuses a token with none, so every call through the served body is tracked, and any other `jti` is a session. An in-process `proxy.call` without a `jti` is not tracked. The same `jti` under two tenants is two sessions, and one clear does not open both. After a call labelled `reads-untrusted` returns, an egress call in that session that the policy would allow is held for an operator, or refused when the policy says `sessionTaint: "deny"`. The default labels are `message.read` (`reads-untrusted`), `message.send` and `spend` (`egress`); `memory.get`, `memory.put` and `audit.explain` have neither. An unlabelled downstream tool is both, unless the policy says `unlabelledDownstream: "neither"` or names the tool. `verax doctor` lists the unlabelled ones; a downstream with no `tools` list is named by its prefix alone. The held or denied decision's inputs name the record id of the call that tainted the session. `verax explain` prints that source and the rule. `verax taint clear` appends a line the body signs on its next sync; a tool call cannot clear it.

Taint follows sessions this body can see. An agent that splits work across sessions, or across tokens it controls, is outside this rule. Content a tainted session writes with `memory.put` does not carry the taint: a later session that reads it with `memory.get` starts clean. An egress call decided before the untrusted call returns is not held. A new `jti` starts clean. Restarting the process does not. The session that is tainted is the one that got the result: for a call an operator approved, that of the caller who came back for it. Up to 0.13.1, when the tool's server had signed the effect row, a restart tainted the session that had asked instead, and freed the other.

Guard: `session-taint`.

## Tool description scan — since 0.11.0

When `verax downstream pin` lists a child, and again when a downstream
attaches, the body scans each selected tool's name, description, and
every key and string value in its input schema against rule list 1, which is in
`docs/design/tool-pinning.md`.

Guard: `tool-description-scan`.

## Model incident — since 0.11.0

A pinned weights file that does not match its
pin, or a pin manifest that does not match the roster, writes
`<stateDir>/model-incidents/<eventId>.json`. The file stays after the
alarm is delivered. `verax verify` and `verax doctor` read it.

This is not a `verax.incident.v1` record. That purpose stays a global
memory-integrity halt: `scopeKind` `global`, `enforcementState`
`halted`, an integrity `triggerCode`, and `keyId`. A model incident does
not write `<stateDir>/halted`. While the body runs, it refuses that brain's
decisions and no other's. A mismatch that is there at start stops the start,
and with it every brain.

The file is an envelope `{ payload, sig }`. `sig` is ed25519 over
`canonical(payload)`, the record private key, the same construction the
alarm outbox already uses. `payload` fields:

| Field | Value |
| --- | --- |
| `v` | `1` |
| `purpose` | `verax.model-incident.v1` |
| `eventId` | UUID |
| `observedAt` | milliseconds |
| `triggerCode` | `model-weights-changed` or `model-pin-invalid` |
| `brain` | the roster id |
| `scopeKind` | `brain` |
| `enforcementState` | `refused` |
| `keyId` | SHA-256 of the record public key SPKI DER, first 16 hex characters |
| `finding` | `model-weights-changed:<brain>` or `model-pin-invalid:<brain>` |
| `pinned` | the pinned weights digest, or `pin` when the manifest itself is not usable |
| `measured` | the SHA-256 Verax computed for this check, or null when it could not hash the file |

The envelope does not carry the weights path, memory contents, or a tool
argument. When `alarmWebhookUrl` is set, the same envelope is written to
`alarm-outbox` and posted to that webhook. A 2xx removes the outbox
copy. The file under `model-incidents` stays. `verax verify` prints one
line per incident and says whether the signature verifies under the
record public key (`keys/record.public.pem`, or `VERAX_KEYS_DIR` when
that is set). `verax doctor` does the same as a `model-incident:<eventId>`
check.

A decision's model `digest` is a hash Verax computed, or null.
`source` is `measured` only when the digest is the one Verax last
computed for that file: when the process started, or at the last check
that found another file, size, modification time or change time
(`verax approve` computes it each time).
A model carried from an earlier row when the gate returns
nothing is `declared` with `digest` null. A missing weights
file is not stored as the pinned digest with `measured`.

A roster path that names no file is still no model declaration. A file
that is present and unreadable, not JSON, or rejected by the roster
parser (including another brain's `state`) stops start with
`model-roster-invalid` only when a manifest file is in `models/` beside
the roster, this process's last good read had a brain that declared
a model, or the state directory records a verified pin or a pin refusal.
Otherwise the inventory door still serves null plus the reason.
While running, that failed read refuses a brain that declared a model
in the last good read or has a recorded pin refusal, and, before the
first good read, a brain with a recorded pin or a manifest in `models/`
that names it. An approval whose signed defer carries a measured digest
stays pending while the roster is invalid.
`verax approve` builds a fresh gate, so it has no last good read. When
the roster is invalid and a manifest in `models/` names the brain, the
state directory records its last verified pin, or the signed defer row
that matches the decision carries a measured digest, approve leaves the
request pending until the roster can be verified. A missing roster file
stays no declaration.

`verax explain` shows a model only from the inputs row whose canonical
hash is the decision's signed `inputsHash`. A row changed after signing
is `model unverified`.

Guards: `model-pin`.

## Cryptographic inventory — since 0.12.0

`verax crypto` prints one inventory of this process: Node and OpenSSL
versions, profiles of algorithms the code names, metadata from a state
directory or env file the operator passes, and at most one stored
decision header, one stored checkpoint header, and one stored anchor
receipt header. `--format cbom` prints CycloneDX 1.6 JSON. `--probe-tls`
records the negotiated key-exchange group and the peer certificate key
on a direct TLS connection. The command does not read a private key,
check a stored signature, or open a connection unless `--probe-tls` is
set.

Guards: `crypto-inventory`, `crypto-cbom`, `crypto-tls`, `crypto-cli`.

## Amount condition on a rule — since 0.13.0

A rule may carry an `amount` block. It names the argument that holds the amount,
a currency of three capital letters, and either a `currencyArgument` that must
equal that currency or no currency argument, in which case the currency is
fixed. `max` is a decimal string. At or below that maximum the rule's mode
applies: `allow`, or `approve`, which holds the call. Above it the call is held
when `above` is `approve` and refused when `above` is `deny`. The decision's
reason is `amount-within` or `amount-above`. A missing, non-string or malformed
amount, including an exponent, a sign, a thousands separator or a fraction
longer than `max`, is `amount-invalid`. A currency that differs, or a missing
currency argument, is `amount-currency`. When the rule names no
`currencyArgument`, a call with no own `currency` property is taken to be in the
rule's currency, and one whose own `currency` is that currency passes too. Any
other own `currency`, or one that is not a string, is `amount-currency` as well.
Those reasons do not take the allowing branch. The two decimals are compared as
integers in the minor units of `max`. The block is refused on the `spend` tool,
which keeps its own cap. The block is part of the policy hash: changing `max`
changes the hash. A policy file with no `amount` key is unchanged, and its
policy hash is the hash of that document, the same hash `origin/main` produces
for it.

The condition reads the named arguments from the call's own properties. An
amount or a currency that sits only on the object's prototype is missing, so
the decision is `amount-invalid` or `amount-currency` and the tool does not
run. A call above the maximum with `above` set to `deny` is `amount-above`
through the proxy, and the tool does not run. A rehearsal of a tool that has
one does not treat three empty probes as the verdict.

Guards: `amount-rule`.

## The reference an operator approves — since 0.13.0

A hold with no `_ref` is stored under the nonce the body minted, and that
nonce is what the caller is shown. The same string is indexed under the
caller's tenant key, so the retry that sends it back finds the hold and
the approval that names it. An approval releases that caller's call when
the tool, the arguments digest and the policy hash match the held call.
It is single use, including when the ledger has no directory. A pending
hold expires on that clock. A retry is judged by the time the proxy stamps
on it as it takes the call, before the call is queued; that is what
"arrives" means here. A retry that arrives after that deadline runs
nothing. A recorded effect replays and the tool does not run again, even
when an expired record is bound to the hold, while the approvals snapshot
names the allow. With the snapshot missing, an expired record bound to the
hold is the answer. One approval runs the tool once: a retry looks at the
effect again just before it would launch, so a run that finished while the
retry was being checked is replayed. A retry that arrives while a run that started in time is
still going waits for that run and replays its effect. An approved spend keeps
counting against the daily budget for the day it was approved. An allow
with no effect is `expired`, or `outcome-unknown` when the ledger says that
its call was started, and the tool does not run; the approvals row
stays approved. Only a pending row with no `allowRef` stored on it is marked expired. A
signed `expired` record already bound to a hold with no recorded effect is
`expired` on retry, the tool does not run, and a second expired record is
not written.
Another caller presenting that ref
does not run the tool. The same ref with different arguments is `ref-reuse`.
A second identical call replays the recorded effect and does not run the
tool again. A client `_ref` that is already another caller's ref is
`ref-reuse` and does not replace that row. A client `_ref` under an issuer
stays stored as `<tenantKey>:<_ref>`, and another issuer's same raw `_ref`
is a different hold.

An issuer principal who presents a minted ref opens that separate hold.
An issuer-less caller who presents the same minted ref is `ref-reuse` and
does not run the tool. An issuer-less client `_ref` stays the raw string
on the decision, on the approval file, and in `verax approve`. That form
is what the S1 rows pin (the JWT-less fixture line below). A second
issuer-less caller that presents a raw `_ref` already stored is `ref-reuse`
and does not run the tool.

`verax approve` of a short ref that matches more than one pending row,
exact or `:<ref>` suffix, prints `ambiguous-ref` and the full refs, and
approves nothing. An issuer row stored as `<tenantKey>:pay-1` and an
issuer-less row stored as `pay-1` are that case. Passing one full ref
approves that row only; one that is also the end of another waiting row's ref
is `ambiguous-ref` as well. Settle the row with the longer ref first, and the
shorter one names a single row.

A lookup that names a tenant, against a ledger with no ref index, returns a
row only when the row is stored as `<tenantKey>:<ref>` or an unscoped row's
own `inputsHash` matches an inputs row whose principal has that tenant key.
A decision with no `inputsHash`, and a decision whose `inputsHash` does not
match its inputs row, are not returned. The ref's last inputs row is not
proof of the principal. The lookup reads the inputs log the proxy was given,
so a log passed separately from the ledger still lets that caller release
the hold once.

The release runs only when both of these name the caller's tenant key: the
inputs row matched by the held decision's own `inputsHash`, and the principal
on the operator's allow record, read from the inputs row that record's
`inputsHash` matches. If either differs, or either cannot be shown, the
decision is `principal-mismatch` and the tool does not run. Two issuer-less
rows that share one unscoped ref under different tenant keys, as a 0.12.0
ledger can, do not prove which hold the operator approved. Neither caller's
retry runs the tool.

When the approvals snapshot is present, the deadline is that snapshot's
`expiresAtMs`. When the snapshot is missing and this process's policy hash
is the hold's, the deadline is the held decision's timestamp plus
`approvalTtlMs`. When the snapshot is missing and the policy hash differs,
the hold is past its deadline. A retry that arrives after the deadline
runs nothing. A recorded operator allow that still matches the hold and
has a primary effect is replayed, even when an expired record is bound to
the hold, while the approvals snapshot names the allow. With the snapshot
missing, an expired record bound to the hold is the answer and the effect
is not looked up. A run that started in time and is still going is waited for, and
its effect is replayed. No expired record is written, and the approvals row is left as
it is, so an approved spend keeps counting for the day it was approved.
A call that was started and has no effect on record is `outcome-unknown`, and
so is one whose start mark cannot be read.
Anything else is `expired` and the tool does not run: a still-pending
hold, an allow nobody used, or a signed `expired` record already bound
to a hold with no recorded effect. A second expired record is written only when none is already
bound. Only a pending row with no `allowRef` stored on it is marked expired. An approved
row stays approved. Before the deadline the release rules are unchanged.
The signed defer does not carry a TTL, so a restart must not stretch the
deadline with a longer one. A retry after the deadline does not run the
tool. A policy edit voids a pending approval that still has its snapshot:
if this process's policy hash is not the hold's, the release is
`policy-changed` and the tool does not run. The caller makes a fresh call.
That is the same fail-closed rule as the missing-snapshot expiry. The
running policy is not a licence to run a hold made under another one.

On an approval release the start mark is written before the tool runs.
With a state directory the mark is a file, removed once the effect row is
written. If it cannot be written the decision is `in-flight-unwritable`
and the tool does not run. With no state directory the same fact is kept
in the process: a release that started and never recorded its effect is
`outcome-unknown` on the next retry, and the tool does not run a second
time. A call that is not an approval release still runs when the mark
cannot be written. Since 0.14.0 the ledger says that a release was started
as well (section *When an approval is used*).

Rebuilding a missing index reads effects and inputs from every piece. An
effect written into the next piece after the allow, and an inputs row that
sits in a different piece from its decision, are still found. A retry
replays that effect and does not run the tool again. The tenant alias and
the resolution are the same as before the rebuild. In 0.13.0 an index that
an earlier version already rebuilt is not rebuilt again, and a retry of a
hold whose effect it missed runs the tool again. 0.13.1 repairs such an
index on its first open by appending the effect lines it lacks. On 0.13.0,
deleting `index.jsonl` once, with the service stopped, makes it rebuild the
index from every piece.

An approval is one instant. That instant is the deadline check, the budget
day, and the timestamp on the allow and on the spend effect. A clock that
passes the deadline while the budget check runs does not sign an allow and
does not write an effect. A clock that crosses midnight between the check
and the signature records the spend on the day that was checked.

Guards: `shown-ref-approval`.

### Upgrading from 0.12.0

A call that 0.12.0 ran can now be refused.

An approved spend in 0.12.0 could stop counting against the daily budget
after its approval TTL. A retry past that TTL marked the row expired, and
a later spend was held as if that money had not been approved. An approved
row now stays approved. Only a pending row with no `allowRef` stored on it is marked expired.
A retry that arrives after the TTL runs nothing. A recorded effect replays. An approved spend
keeps counting for the day it was approved. An allow with no effect is
`expired`, or `outcome-unknown` when the ledger says that its call was
started, and the tool does not run.

A hold for which 0.12.0 already wrote a signed `expired` record, including
a row whose status is `expired` and whose `allowRef` is still set, is
`expired` on retry when it has no recorded effect. The tool does not run,
and a second expired record is not written. When its effect was recorded,
the retry replays that effect.

In 0.12.0 two retries of one approved hold could run the tool twice. The
second retry read no effect while the first run was still going, and the
first run finished before the second retry looked for a run in flight. A
retry now looks at the effect again just before it would launch, and
replays it.

Rebuilding a missing index reads every piece. An effect that landed in a
later piece, and an inputs row in a different piece from its decision, are
still found, so the retry replays that effect. 0.13.0 keeps an index that
0.12.0 already rebuilt, and that index can still miss such an effect. 0.13.1
appends the missing effect lines on its first open. On 0.13.0, stop the
service, delete `index.jsonl` from the ledger directory once, and start it
again.

An approval is signed at one instant. That instant is the deadline check,
the budget day, and the timestamp on the allow and the spend effect. A
clock that passes the deadline while the budget check runs signs no allow:
a signed deny, `expired`, closes the hold.
A spend is recorded on the same day the budget check used.

A pending approval is voided by a policy edit. If this process's policy
hash is not the hold's, the release is `policy-changed` and the tool does
not run. The caller makes a fresh call. That is the same fail-closed rule
as a missing snapshot whose policy hash differs, which answers `expired`.

A fixed-currency rule, one that names no `currencyArgument`, refuses a
call whose own `currency` differs from the rule's currency, or is not a
string, as `amount-currency`. The tool does not run. A call that has no
own `currency` property still matches that fixed currency. A rule that
names `currencyArgument` still refuses a missing argument or a value that
is not the rule's currency, as it does for a differing one.

`verax approve <short-ref>` can now refuse as `ambiguous-ref` when that
short ref matches more than one pending row, exact or as a `:<ref>`
suffix. It prints the full refs and approves nothing. Passing one full ref
approves that row only; one that is also the end of another waiting row's ref
is `ambiguous-ref` as well. Settle the row with the longer ref first, and the
shorter one names a single row. An issuer row stored as `<tenantKey>:pay-1`
and an issuer-less row stored as `pay-1` are that case.

A 0.12.0 ledger with two callers sharing one unscoped ref no longer
releases either of them. Those rows do not prove which hold the operator
approved, so neither caller's retry runs the tool. The decision is
`principal-mismatch`.

The same approval path also refuses `ref-reuse` when another caller
presents a ref that is already stored, `in-flight-unwritable` when the
start mark cannot be written before the tool runs, and `outcome-unknown`
on the next retry when a release with no state directory started and
never recorded its effect. In each of those the tool does not run.

### Upgrading from 0.13.0

Apart from the version numbers, 0.13.1 changes only how the ledger index is
opened and appended to.

The first open reads the effects of every closed piece once. For each
primary effect whose decision the index holds but does not mark as having an
effect, it appends an effect line to `index.jsonl`. That repair never
rewrites or removes a line, so `verax verify` reads the same complete index
lines as before, plus the appended ones. A missing or short index is still
rebuilt from the pieces, as in 0.13.0. When the decision count is readable,
the open then writes `index-format.json` beside the index, with the index
length, the SHA-256 of those bytes and the newest closed piece. While the
index still starts with those bytes, a later open reads the effects of only
the pieces closed after that one. If a rewrite changes or shortens those
bytes, the next open reads every closed piece's effects again. Versions
before 0.13.1 ignore that file. The 0.13.0 step for an index that an earlier
version rebuilt, deleting `index.jsonl` once after the upgrade, is not
needed. If the file cannot be written, the open goes on and says
`index stamp not written`, and while the old stamp stays, the next open reads
those pieces again.

When the effect of a decision that the index names is on disk in the active
piece and the index does not mark it, every open writes that index line. The
effect is then still found after the piece closes. A `duplicate-effect` row
gets no line.

A crash during an append can leave part of a line after the last newline of
`index.jsonl`. When the open did not rebuild the index, 0.13.0 wrote the next
line straight after those bytes; once a later line followed, `verax verify`
reported the joined line as not JSON. In 0.13.1 the open handles those bytes
before it reads the index: bytes that parse as a JSON object get their
missing newline, and anything else is cut back to the last newline. A line
that ends with a newline is never cut. If the cut part was a decision line,
the index is short and the open rebuilds it. If it was an effect line, the
repairs above, or that rebuild, mark the effect again.

A closed piece whose effects the open reads, and whose effects file cannot
be read or parsed, or is missing while the ledger manifest counts effects
for it, now fails the open with `ledger-effects-unreadable:<piece id>`. With
a complete index, 0.13.0 opened such a ledger without reading that file and
relied on the effect marks already in the index. Restore the file before
starting the body.

Reading every closed piece's effects file can make the first open after the
upgrade slower on a large ledger.

### Upgrading from 0.13.1

These changes came with 0.14.0, and an upgrade to a later version brings them as well. Read
[Upgrading from 0.14.0](#upgrading-from-0140) too: on Windows the way of the two commands is
another one since 0.14.1.

No decision, effect or inputs row is rewritten, and the record format is the one
0.13.1 wrote. An open can add to the evidence copies what they lack, and can
write `index.jsonl` and its stamp again. Keep a copy of the state directory,
with its keys, from before the upgrade, and of the directories that
`VERAX_KEYS_DIR` and `VERAX_MEMORY_HEAD_DIR` name, where they are set. Make it
while the body is stopped: for an installed service that is between the two
commands. An older state directory beside a newer signed memory head leaves
memory closed.

**With an operator door on `http://localhost`,** the port in
`VERAX_OPERATOR_DOOR` is now the port the door itself listens on: on
`127.0.0.1`, and on `[::1]` where the computer has it. Before you start 0.14.0,
give that origin a port from 1024 to 65535, and remove `VERAX_OPERATOR_BIND` or
have it name the same port. Stop whatever passed that port on to the door: the
body does not start while something else holds it. To keep a proxy in front of
the door, use an HTTPS origin, which is read as before.

**With a downstream over HTTP that has `headers`,** pinned or not, run `verax
doctor --env-file <verax.env>` of 0.14.0 while the older body still runs. 0.13.1
sent such a child one request without its credential, the `initialize`. When
that is refused, 0.14.0 also sends a `tools/list` and a `tools/call`. An
installed body does not start unless all three are answered with 401 or 403, or
the entry says `"unauthenticated": "acknowledged"`. Where doctor reports
`downstream-http-credential-undecided` or `downstream-http-credential-required`,
change the child, or the proxy before it, first.

**With an issuer that sends `tenant` or `org` as something else than text,** a number
for example: such a token gets 401 `tenant-claim-not-text` or `org-claim-not-text`, and
the body says the same word on stderr. 0.13.1 left the claim out in silence. Customers
of that issuer with the same `sub` then had one memory, one inbox and one set of `_ref`
names, and could read each other's items. Have the issuer send the value as text before
you upgrade. Each customer then has a directory of its own, empty unless one was there
under that name. What they shared stays under the older key, `{ iss, sub }`, or with
`org` where the token had one that is text, and the body does not know whose it was.
`null` and an empty text name no customer, as before. An `org` of another kind changes
nothing beside a `tenant` that is text and not empty; beside an empty one, or none, the
token is refused.

**Keys that do not belong together.** A body or a witness whose private and public
file are of two different keys no longer starts (`effect-public-key-mismatch`,
`witness-public-key-mismatch`, `witness-extract-public-key-mismatch`). 0.13.1 refused
only for the record key. With such an effect key it signed rows that nobody could
verify; with such a witness key the body refused the witness's answers and signed the
effect rows itself.

**With `VERAX_OPERATOR_PANEL_PORT` set,** the first passkey enrolled at the
panel is the body's first registered operator, as one enrolled at the door is.
From then on `POST /api/approve` and `POST /api/resume` on the main listener ask
for a passkey where they took an unsigned request before, and a panel passkey is
not one they take. Approve at the panel or with `verax approve`, or enrol a
passkey without `--panel` for the main listener, which needs `VERAX_RP_ID` and
`VERAX_RP_ORIGINS` for it.

**Without a separate witness** there is no order to follow. Stop the body,
install 0.14.0, start the body. The repeated-member rules below still apply.

**With a witness,** upgrade the body and the witness in one stop: stop calls,
stop the body, stop the witness, note the time, install 0.14.0, start the
witness, copy `keys/witness-extract.public.pem` to where you keep the public
keys you verify with, start the body. If they cannot stop together, upgrade the
body first. Measured with both versions on one machine:

| Witness | Body | Effect rows | Checkpoints |
| --- | --- | --- | --- |
| 0.13.1 | 0.14.0 | `same-org` | signed, epoch 0 |
| 0.14.0 | 0.13.1 | `self`: the older body refuses the new key as `witness-key-mismatch` | signed |

**Verifying a ledger that spans the upgrade.** The 0.13.1 witness signed effect
rows and checkpoints with one key. The 0.14.0 witness keeps that key for
checkpoints and signs effect rows with `keys/witness-extract.private.pem`,
which it makes on its first start. A `keys` directory the witness can only read has
to hold that Ed25519 pair, `witness-extract.private.pem` and
`witness-extract.public.pem`, before the upgrade: a pair of its own, not the
checkpoint key and not a key of the body. Two things follow for `verax verify` and
`verax report`:

- Rows under both keys. If you pin keys, give both, the old one twice:
  `--witness-key <old> --witness-key <new> --checkpoint-key <old>`, and
  `--effect-key` when the ledger also holds `self` rows. If you pin none, both
  are taken from the files only once a checkpoint has verified. A 0.13.1 witness
  signs its first checkpoint when the first piece closes, at 50,000 decisions
  or 200 MiB, so a smaller ledger fails after the upgrade with
  `effect attestation does not cover the row` until you give both keys.
- Two or more checkpoints from versions up to 0.13.1. Each of them has epoch 0,
  so the ledger fails with `checkpoint-epoch-gap` and
  `checkpoint-epoch-equivocation: epoch 0`. `--legacy-epochs-until <endMs>`,
  with the time you noted, is your statement that the older witness wrote
  them. The verdict is then conditional. The last line names only the first
  condition; `legacy-checkpoint-epochs` is on the guarantee line and in
  `conditions` of `verify`, and `report --json` says
  `verification.options.legacyEpochsApplied`.

The files are as sound as they were under 0.13.1; the reader now asks for what
it cannot see in them.

**Repeated member names.** A JSON object that names one member twice was read
with its last value. It is now refused, or left out and counted. Verax does not
write such lines, so this concerns files that were edited by hand, written by
another program or damaged:

- the ledger manifest, the index, the decisions or effects of the active piece,
  `approvals.jsonl` or the memory log: the body does not start, and the error
  names the file, with the line for a line file;
- `revoked-jti.jsonl`: a protected request with an otherwise valid bearer
  token is refused with `401 revocation-unreadable` until the line is repaired.
  Since 0.14.0 a line that is JSON and names no token, such as `{"jit":"…"}`,
  is one of these. It used to be passed over, and the token stayed valid;
- a queued approval command: it is moved to `approval-commands.poison.jsonl`
  and not applied.

A body that opens does not show that every closed piece passes: run
`verax verify`.

**Scripts that read the output.** `verify` adds lines for extract roots, the
guarantee and the index cross-check, and the last line can end in
`conditional: …)`. `--json` adds `extractRoots`, `conditions`,
`guarantee` and `completeness`. A condition changes the exit code only with
`--require-unconditional`. `explain`, `reconcile` and `policy rehearse` exit 1
and print how many lines they left out when a line they read names a member
twice. `policy rehearse` reads the decisions and the inputs, not the effects.
An ordinary effect row whose class is not the one its decision allowed is now
`effect-class-mismatch`.

**Programs that use `@verax-ai/proxy` directly.** The record key goes to the
ledger (`recordSigner` or `loadRecordSigner` of `FileLedger`), no longer to
`createProxy` or `approvePending`. `appendDecision` is gone;
`appendDecisionChained` takes `(profile, entry, build)`. `FileLedger.close()`,
`loadDecisionRequestHashesFromDir` and `loadSignedForwardedHashesFromDir` now
return promises; await `close()` before the directory is opened again. A
`Ledger` of your own needs `signingProfile()` and the new
`appendDecisionChained`, and `createProxy` no longer takes queued approval
commands for it: that needs a `FileLedger`. An `inputsLog` of your own is
written inside the ledger's queue turn and must not wait for another turn of the
same ledger.

**Where one of these is yours,** look at it too:

- A disk that was full under 0.13.1. It could leave half a line in the middle of
  `effects.jsonl`. The body that runs does not notice, and the next start, of either
  version, can fail on it. Run `verax verify` of 0.14.0 on the state directory before
  you stop the older body. 0.14.0 does not write such a line.
- A body that keeps its keys outside `<stateDir>/keys`. It does not start without its
  `VERAX_KEYS_DIR` once its directory holds signed records, and `verax approve` needs the
  same setting while the body is stopped
  ([A state directory whose keys are gone](#a-state-directory-whose-keys-are-gone--since-0140)).
- A body that runs as root in a directory of another account, as in some containers. Set
  `VERAX_ROOT_BODY=1` for the commands you type as root there
  ([Commands typed as root](#commands-typed-as-root-beside-a-service--since-0140)).
- A service file of your own, or a link, where the one of Verax goes, on Linux or macOS.
  An install does not start while it stands there; 0.13.1 wrote over the file, and
  through the link. Move it away. Where your link led to a service file of Verax, an
  upgrade leaves a plain file in its place.
- A call that waits for an approval across the upgrade. When its arguments are nested more
  than 256 levels deep, it is refused when it is sent again. One that was started once on
  its approval, and whose end is not on record, is answered `outcome-unknown` and not
  started again: look at what the first run did, and ask for a new approval. In 0.13.1
  `memory.put`, and a tool of your own with the name `duplicate-effect`, could run a second
  time on one approval.
- A program that reads `message.read`. A line of the inbox that is not JSON comes back in
  its place as `{"error":"unreadable-line","line":3}`. Up to 0.13.1 one such line failed
  the call.

**Going back to 0.13.1.** It opens the directory. It verifies with one witness
key, so it cannot verify a ledger with rows under both; its witness writes
epoch 0 again; and it does not pick up an `approval-commands.drain-*` file that
an interrupted run of this version left. It does not know a memory object that
still has the name `<revision>.json.tmp`, and a `memory.get` of that item halts
it with `memory-integrity-missing`: put the item once more under this version, or
rename the file to `<revision>.json`. Restoring the copy from before the
upgrade loses every record written since.

0.13.1 does not read the `for` mark on a panel pairing code or a panel passkey,
and takes both as its own. Before going back, end a pairing code that is still
good (`verax operator enroll --state <dir>` without `--panel` replaces it), and if anything on
0.13.1 will sign in at `localhost` with this state directory (a door, a main
listener with `VERAX_RP_ID=localhost`, the development issuer), take the panel
passkeys out of use with `verax operator remove --state <dir> --id <id>`.
`verax operator list --state <dir>` marks them `panel`. Unsigned approvals and resumes
over HTTP do not come back with that, on 0.13.1 either.

### Upgrading from 0.14.0

No record, setting or rule changes its form. What changes is the way of an installed
service on Windows: the upgrade and the uninstall of a running service need a restart of
Windows in the middle, and a script that calls them has to know the codes 3010 and 75. Plan the time
in which the service is off, and read
[the steps](#upgrading-an-installed-service) before you begin. An install in a person's
own account, Linux and macOS have no such restart.

On Windows the account of the service can read `install.json` and no longer write it, once
0.14.1 has installed. Lines that Verax prints for PowerShell, and those that it runs
itself, also hold for a path with one of the marks ‘ ’ ‚ ‛, which PowerShell takes for the
end of a quoted text. Control characters other than line breaks in what a system tool reports
are written out in the output of both commands. When the new service does not answer in time,
the output on Windows names `body.log` and no longer prints its last lines: the service can
write that file.

## When an approval is used — since 0.14.0

An operator's approval signs an allow, and the held call runs when its
caller sends it again before the deadline and the policy is still the same. Up to 0.13.1 the ledger did not say whether that had
happened. An approval nobody came back for looked like a call whose effect
row had been taken out, and `verax verify` named it
`decision-without-effect` once the ledger held a record more than five minutes
younger.

The allow now says that its use is recorded (`approver.takeUp` is
`recorded` in its inputs). When the caller comes back, the proxy signs one
more decision record before the tool starts: subject `verax.approval`,
effect class `verax.control`, a deny with the reason `approval-taken-up`
and no effect. Its `requestHash` is the digest of the refs of the allow and
of the held call, `{"allow":…,"hold":…}`, and its inputs name both refs, the
caller and, when the tool reads untrusted content, the caller's session. It is
a deny so that an earlier verifier reads it as a decision
that expects no effect. It refuses nothing, and the panel, `verax report`,
`/api/agents` and a policy rehearsal do not count it as a refusal.

- No record and no effect row: nobody used the approval, and the tool never
  started. `verax verify` lists the ref in `approvalsUnused` of `--json`,
  prints how many there are, and has no problem with it, however old it is.
- A record and no effect row: the approval was used, and nothing says what
  became of the call. `verify` holds the allow to an effect row from the time of the
  record on. A retry while the call still runs waits for it and gets its
  answer. Any other is `outcome-unknown`, also after the deadline, and the
  tool does not run.
- An effect row that says the tool ran, and no record:
  `effect-without-take-up <ref>`.
- Two records for one approval: `approval-taken-up-twice <ref>`.

One approval runs one call because the ledger says that it was used. A start
mark that is lost, or a ledger with no directory, does not let a second run
through. In 0.13.1 the mark alone said it, and the mark was not synced: after a
power cut an approved call could run a second time. When the record cannot be
written, the tool does not run and the
approval can still be used. When the record is safe and what goes with it
(its line in `evidence-copy/`, the heartbeat) cannot be written, also not at a
second try right before the tool would start, the tool does not run either, and
the signed row `<tool>:halted` says so as soon as it can be written.

Nobody comes back for a payment. The effect row of a `spend` is written with
its allow, so that allow says nothing about a later use. When the disk takes
the allow and refuses the row in `approvals.jsonl`, the payment is not
authorized: the approval fails, and the signed row `spend:halted` closes the
allow.

What it does not show. Someone who can write the ledger files can cut off
the end of the chain from the record of the use on, and take the effect row
and the index lines out with it. A chain that is cut off at a record still
links, so what is left looks like an approval nobody used. A checkpoint that
covers the record and is held elsewhere shows it. An allow that an earlier version
signed does not say that its use is recorded. Without such a record it is held to its
own time, as before, so one that nobody used is still named. When its call is started
under this version, the record is written, and `verify` counts from that.

`verax verify` 0.13.1 reads the record as an ordinary deny, and names an
unused approval as it always did. A 0.13.1 body that is started again on such a
ledger writes no such record: an approval that 0.14.0 signed and 0.13.1 runs
is `effect-without-take-up`.

Guards: `approval-taken-up`, `approval-used-readers`.

## Extract roots, the guarantee and effect completeness — since 0.14.0

`verax verify` lists every key that answered for an effect row: `extractRoots`
in `--json` and the `extract roots` line, each with its witness class, rows,
windows, key source and any decider key it shares. Only `--json` identifies the
key, by its `spkiSha256`. It also says what the result
rests on that the files cannot show: `conditions`, `guarantee` and the
`guarantee` line. Decision profile -04 MUST-DP-9 asks a verifier to state the
extract root and to downgrade the guarantee when that root is the Decider or
shares its key; it does not ask for independence. The conditions:

- `extract-root-is-decider`: a row signed under the body's own effect key
  (`self`), including `duplicate-effect` rows and rows written while the witness
  did not answer.
- `extract-root-same-operator`: a `same-org` row. The witness runs under the
  same operator.
- `extract-root-shares-decider-key`: an extract key equal to the record key or
  the checkpoint key, compared as SPKI DER. Until the witness held a separate
  extract key it signed checkpoints and effect rows with one key, so every
  `same-org` row of a v1 vector and of a ledger written before that change
  carries this one. Rows written after it are signed under
  `keys/witness-extract.*.pem` and do not; they still carry
  `extract-root-same-operator`. The checkpoint key must be known for the
  comparison: a checkpoint row that carries it, or `--checkpoint-key`.
- `extract-independence-unstated`: a third-party row verified under a
  `--third-party-key` for which no `--independence <file>` says
  `"independent": true` and names a party. The file is JSON with
  `publicKeyPem`, `party` and `independent`. A statement that says
  `independent: false`, gives a blank `party`, or disagrees with another
  statement for the same key leaves the condition in place; it is not a
  refusal. A file without one of the three members is refused.
- `unauthenticated-extract`: an extract key taken from the files, not pinned.
- `single-row-extracts-only` (MUST-DP-12): Verax signs one Effect Extract per
  effect row, with the window `[timestampMs, timestampMs + 1)`: single-row
  extracts (decision profile -04 section 6.1). Under -04 a reader learns which
  allows should have a row from window extracts, and Verax writes none. So
  nothing signed says which allows should have a row: Verax holds every attested
  allow to a row by a rule of its own, the allowance after the newest record
  (an approval nobody used and a record about a result are not held to one),
  and the unsigned `index.jsonl` is not that statement. Raised only when the
  ledger holds an attested allow; the `effect completeness` line and the
  `completeness` member in `--json` say the same. The line that compares
  `index.jsonl` with the bound rows is now printed as `index cross-check`; the
  `effectCompleteness` member keeps its values. A stated `--window` does not
  retire this condition: five 1 ms rows inside a 126 ms period still do not
  cover that period.
- `unstated-audit-scope`: `--decider` or `--channel` was not given, and the
  ledger has an attested allow that expects a row or an extract was presented.
  One condition covers whichever of the two was left out. Neither flag defaults
  to the writer's `verax-proxy` or `verax-body`.
- `unstated-audit-window`: `--window <startMs>/<endMs>` was not given on the
  same ledgers. A per-row extract is in scope when its own window lies inside
  the stated one. A mismatch is the problem `extract-scope-mismatch: line N`,
  not a condition.

A condition never changes `ok`, `problems` or the exit code. Every `VERIFIED`
line names it, after what the run did not check:
`VERIFIED (internal consistency only; conditional: extract-root-same-operator and 4 more)`.
Every `VERIFIED` line names something that was not checked. When every key was
pinned, the newest checkpoint covers the newest record and its receipt
verifies, that is the rollback: `verify` does not ask the anchor service for a
newer checkpoint. Up to 0.13.1 such a run ended in a bare `VERIFIED`, also for
files set back to an older anchored checkpoint. The records are chained, so the
newest checkpoint covers every record up to the one that it names last, and the
records after that one are the tail (`tail.checkpoint.covers` with `--json`). Up
to 0.13.1 only the records of its own window were counted, and for a ledger of
several pieces `tail:` named records that a checkpoint covers. `verax report`
carries the same verdict. `--require-unconditional` turns a conditional
guarantee into the problem `guarantee-conditional: <codes>`, so the run fails.
Three refusals are new: `third-party key equals checkpoint key; not accepted
for third-party rows`; `independence-statement-unreadable: <file>` for a file
that cannot be read, is not JSON, has a member of the wrong type or names a key
that does not parse; and `independence-statement-key-not-third-party: <SPKI
SHA-256>` for a statement naming a key that is not an accepted
`--third-party-key`, which takes in every record, effect, witness and
checkpoint key.

**A ledger across the separate extract key.** A ledger the witness wrote
before and after it held `keys/witness-extract.*.pem` holds `same-org` rows
under the old shared key, then rows under the extract key. `--witness-key` is
repeatable, and each `same-org` row must verify under one of the pinned keys;
the key that verified a row is the one its extract root names, so the old rows
keep `extract-root-shares-decider-key` and the new ones do not. Every rule that
used the one witness key uses each pinned key: the third-party key refusal, the
`--effect-key` / `--witness-key` pairing, the Ed25519 check, `witnessTrust`
and the extract roots. With no `--witness-key`, at most two keys are taken from
the `same-org` rows, and two only when the rows under the first all come before
the rows under the second, the first is the key of a checkpoint that verified,
and the second is none of the record, effect and checkpoint keys. The witness
line then says `two keys taken from the rows, switching at row N; the first is
the checkpoint key; agreement is not trust`, where N counts the effect rows in
ledger order from 1. Otherwise one key is taken, as before, a row under another
key is `effect attestation does not cover the row`, and the line says why the
second key was not taken and to pin both keys with `--witness-key`. A
one-switch order alone is not evidence of the change; nothing the witness says
about itself and no unsigned marker on a row is read as one. In `--json`,
`witnessTrust.publicKeyPem` stays the first key, and `witnessTrust.keys` is
added when more than one witness key was pinned or taken: each key with
`rows`, the count of `same-org` rows that verified under it, and `refs`, the
ref of each such row in ledger order (a `duplicate-effect` row repeats its
call's ref). With one key the member is absent and the JSON is as before. Keys
taken from the rows keep `source: "in-ledger"` and `unauthenticated-extract`:
internal consistency, not a statement that the keys are trusted.

What stays unproven: no ledger Verax writes today that holds an attested allow
with an effect row to expect reaches an unconditional guarantee, since its
extracts are single-row. An
independence statement is the reader's own file: the profile can name it but
not prove it, and Verax does not check who wrote it.

## Consecutive checkpoint epochs — since 0.14.0

Decision profile -04 section 4.4 takes checkpoint epochs to be consecutive by
construction, and two verified checkpoints for one epoch with different hashes
are equivocation. Until this change every piece close sent `epoch: 0`, the
witness signed what it was sent, and `verify` did not read the epoch, so a
ledger with two pieces held two epoch-0 checkpoints.

The witness now sets the epoch itself, from the same read of
`checkpoints.jsonl` that gives `prevCheckpointHash`: the last row's epoch plus
one, or 0 when there is no file or an empty one. It ignores the `epoch` a caller sends and
accepts a request without one. A last row whose epoch is not a safe
non-negative integer is `checkpoint-unreadable`, as an unreadable file is. So is a
file that is missing or empty although `witness-status.jsonl` names a checkpoint that
was signed before, or cannot be read. The witness names the `file` it was about and `why`
in its answer, in the `checkpoint-refused` line of `witness-status.jsonl` and on stderr:
`gone` when `checkpoints.jsonl` is missing or empty, `last-row` when its last row is no
checkpoint, and otherwise the code of the read that failed, such as `EACCES`. Put a file
that is gone or damaged back from a copy. After a read that failed there is nothing to put
back: the piece that was closing stays without a checkpoint, and the next one asks again.
The same is so when no witness answers at that moment, or when the body ends between the
close of a piece and its request: nothing asks for that piece later. Its records are
covered by the next checkpoint, through the chain.
Up to 0.13.1 the witness began a second chain where the file was gone. To begin a new chain on
purpose, stop the body and the witness and move `checkpoints.jsonl`,
`checkpoint-anchors.jsonl` and `witness-status.jsonl` out of the state directory
together.
Rows already in the file are not rewritten, re-signed or renumbered: after a
run of epoch-0 rows the next checkpoint is epoch 1.

Upgrade the witness and the body in one stop, or the body first
([Upgrading from 0.13.1](#upgrading-from-0131)): a body up to 0.13.1 refuses the
effect signature of a newer witness and signs the row itself. The body still
sends `epoch: 0`, so a new body keeps getting checkpoints from an older
witness, which refuses a request without the field (`400 window-invalid`, and
the piece then closes without a checkpoint). An older witness still writes epoch
0 on every row, so each piece closed before the witness is upgraded adds another
epoch-0 checkpoint.

`verax verify` reads the epochs of the checkpoints that verified, in chain
order, with two checks that both always run:

- `checkpoint-epoch-gap: checkpoint N`: the first epoch must be 0 and each next
  one the previous one plus one; N counts the checkpoint rows from 0.
- `checkpoint-epoch-equivocation: epoch E`: two verified checkpoints under the
  checkpoint key carry epoch E with different hashes (Cedulon
  `findEquivocation`).
- `--legacy-epochs-until <endMs>` is the reader's statement that a leading run
  of two or more linked epoch-0 checkpoints, each with `endMs` at most that
  bound, was written before the witness counted epochs; the run is then the
  condition `legacy-checkpoint-epochs`, both checks start at its last zero,
  and a later 0 is still caught. Since 0.14.0 `verax report` takes the same
  option. When `verax verify` is run without the bound, the problems after
  approval, control and start checks are only `checkpoint-epoch-gap` and
  `checkpoint-epoch-equivocation: epoch 0`, and a second run with the other
  options unchanged verifies under the largest possible bound, the text
  output adds a note before the verdict: the same problems can also mean
  that checkpoints were replaced or removed, and the bound is the reader's
  statement, not proof. `--json`, the problem list, the verdict
  line and the exit code stay as they were.
- `legacy-checkpoint-epochs` gives how many checkpoints carry the repeated 0
  and the stated bound, and like every condition it enters `problems` only
  through `--require-unconditional`.

This acceptance is a compatibility exception, not -04 §4.4 compliance: `endMs`
does not prove the writer's version, the reader vouches for it. Without the
flag, or when a zero in the run ends after the bound, the run is one or more
gaps and `checkpoint-epoch-equivocation: epoch 0`. Both new problems are the
`checkpoint-signature` stage of the test vectors; every vector holds one
checkpoint at epoch 0, and none of their results changes.

What stays unproven: comparing the presented checkpoints with an independent
witness's own copies (MUST-T11-3) is a separate requirement; this change only
makes the epochs consecutive, so a reader holding one linear chain still learns
nothing about a branch shown to another reader. A piece that closed while the
witness was down has no checkpoint, and that window is not named on its own:
the tail is still computed from the newest checkpoint.

## A body whose port is taken — since 0.14.0

A body that finds its port taken says so in one line and ends with code 1, so
that a service manager starts it again. Up to 0.13.1 it ended with a stack
trace and the same code.

A body that finds no space on a disk at the start says that in one line too, and
ends with code 1. It starts again when there is space. Up to 0.13.1 a file that
such a start had left half written (the lock, the policy snapshot, the copy of a
downstream manifest, a key in a directory of its own) kept it from starting until
a person took the file away, and a start row that was cut short made `verify`
fail; it goes to `starts.jsonl.torn` at the next start. A manifest that
`verax downstream pin` could write only half of is written again by the next one, which
ended with `downstream-manifest-conflict` up to 0.13.1. The files of
a new set of keys are written before the first one gets its name. Where a name needs
space too, or a file system has no hard links, a full disk or a stop at that moment
can still leave a key file that is missing or cut short. The next start finishes the
body's own `keys` directory while its state directory holds no ledger yet and the
files that are there are whole. Any other such set is refused, a witness's and one in
`VERAX_KEYS_DIR` included: as `keys-partial`, `witness-keys-partial` or
`witness-extract-keys-partial`, as a public key that `is not ed25519`, or as
`effect-public-key-mismatch` and its two witness forms. If nothing was ever signed
with these keys, take their files away and start again; otherwise put them back from
a copy.

A body under `verax serve` that is told to stop while it is still starting
finishes the start and closes what it opened. Up to 0.13.1 it could end with its lock file in place,
and the next start asked for `verax unlock`.

## Ledger lines with a repeated member name — since 0.14.0

`verax verify` refuses a JSON line that repeats a member name, as
`json-duplicate-key`. A reporting reader (`verax explain`) leaves that line
out, counts it, and does not pass. `audit.explain` and the operator contest
stop on a checkpoint line that repeats a member name, before findings are
built. The error is `checkpoint-line-repeated-member:<file>:<line>`. The tool
returns that error, and the effect row signs it. The contest answers 409
with the same error.

The tenant gate on `audit.explain` is the exception. A left-out inputs
line that the gate reads before the call is written makes the owner
unnameable, and the call is a signed deny, `tenant-mismatch`. The caller
is answered `not-found`. That deny is deliberate. A left-out line that
only the tool's later ownership check reads is answered `not-found`
after the call's `allow` is written.

A left-out revocation line still refuses every token, before any record is
written. The refusal is named `revocation-unreadable`. A call that had passed
that check and was waiting its turn gets a signed deny with the same name.

## Calls that wait while a token or the disk goes — since 0.14.0

The body decides one call at a time, so the calls of a batch, or of many requests sent
at once, wait for each other. Up to 0.13.1 the token was looked at for the HTTP
request as a whole and the free space once for each call before it waited. After a revocation, or
after the token ran out, calls that were already waiting still ran, for as long as the
queue took; and calls that had passed the look at the disk went on while it was full.

Both are now looked at again when a call's turn comes, where the halt switch already
was. A call that is refused there does not run and leaves a signed deny: `bearer-revoked`,
`bearer-expired`, `revocation-unreadable` when the revocation list cannot be read, or
`ledger-disk-low`. When that deny cannot be written because the disk is full, the answer is
HTTP 507 as before, and for a batch it is the one answer to all of its calls.

The items of one tenant are read and written one at a time, so an allowed `memory.put` or
`memory.get` can wait once more. The token and the halt switch are looked at again there: the
call does not run, its answer names the reason, and its allow is closed with a
`memory.put:halted` or `memory.get:halted` row. That row is the same for each reason, and a
retry with the same `_ref` is answered `not-run-halted`. When the row cannot be written, a
later retry is answered `outcome-unknown`, or `not-run-halted` if the row could be written
after all. A tool that is already at work, a downstream server's
too, is not interrupted.

Guard: `queued-calls`.

## Approving while the body is stopped — since 0.14.0

`verax approve` also works while the body is not running. Up to 0.13.1 it then
signed the allow with the record key, but did not give the ledger the key for effect
rows. The effect row of an approved `spend` had no signature, and from then on
`verax verify` answered `NOT VERIFIED` for that ledger. The effect row is now signed
too. Verax does not repair an unsigned effect row that is already there: that ledger
stays `NOT VERIFIED`. The allow of that spend is signed and can still be verified with
the record key that signed it.

With the body stopped, `verax approve` now also stops, and approves nothing, when:

- there is no record key where it looks (`record-key-missing`). When none of the four
  key files was there, it used to make new ones and sign with them. If the body keeps
  its keys outside `<stateDir>/keys`, set `VERAX_KEYS_DIR` to the same directory for
  the command;
- the two record key files are of different keys (`record-public-key-mismatch`);
- the record key did not sign the hold, or another line under its ref
  (`approve-record-key-mismatch`);
- the hold's line in `index.jsonl` does not say what the signed hold says
  (`approve-index-mismatch`).

A held `spend` whose row names the rule of another tool is refused as `rule-missing`,
with the body running or not: the daily cap is that of the rule for `spend`.

Verax has no command that changes the record key. When all four key files are replaced
and the body goes on writing in the same state directory, `verax verify` answers
`NOT VERIFIED` with the old keys and with the new ones. By default neither the start nor
`verax doctor` looks at whether the record key is still the one that signed the earlier
records. To use new keys, start a new state directory and keep the old one with its
public keys.

## A state directory whose keys are gone — since 0.14.0

No body and no command makes a new record key while the state directory has a
`decisions.jsonl`, `effects.jsonl`, `starts.jsonl` or `memory-commits.jsonl`, or a
`pieces` or `model-incidents` directory; that it is there is enough, also when it is
empty. The body stops with code 78 and `record-key-missing`, and `verax memory rehead`,
`verax memory reattest` and `verax canary plant memory` stop with the same name. If the
keys are in another directory, set `VERAX_KEYS_DIR` to it; otherwise put them back from a
copy. `verax witness` stops with `witness-key-missing` when its directory holds
`checkpoints.jsonl` and neither file of the checkpoint key.

Up to 0.13.1 a body that was started without its `VERAX_KEYS_DIR`, or whose key files were
gone, made new keys in the place it looked and wrote on. Such a ledger stays
`NOT VERIFIED`. The rule sees keys that are missing, not keys that were exchanged.

`verax canary plant memory` now reads `VERAX_KEYS_DIR` and `VERAX_MEMORY_HEAD_DIR` as the
body does. It used to look in `<stateDir>/keys` alone and made keys there. Beside a body
that keeps its keys elsewhere and has notes, it planted nothing.

## Calls and answers that no signed record can cover — since 0.14.0

A record covers what a call asked, and what it returned, by a digest over its canonical
JSON. (A receipt that a downstream server signed itself does not cover the digest of what
it returned.) Some values have none: a string cut in the middle of a character, a number past the
range of a double such as `1e400`, and a value nested so deep that going down into it ends
in an error. Up to 0.13.1 the body put no limit on the nesting. In a range of depths that
differs between systems, somewhere from 1,500 to 2,600 levels in our runs, any agent with a valid
token got a signed allow for a call that then threw: the tool did not run and no effect was
written. Once the ledger held a record more than 300 seconds newer, `verax verify` answered
`NOT VERIFIED` for it. The same happened after a tool had run, when its answer or its error
held such a value. A call with a value of the other kinds was refused with an error and left
no record.

- Arguments nested more than 256 levels deep are refused as `arguments-too-deep`. Under a
  policy with `dataClasses` the limit is 64 and the word `data-class-unscanned`, as before.
  This holds for a call that waited for an approval across the upgrade too: nested deeper
  than that, it is refused when it is sent again and does not run.
- Arguments or a tool name with no canonical form are refused as `call-unrecordable`.
- Both refusals are signed. In place of the call's own digest their `requestHash` is that of
  `{"name":<tool>,"tooDeep":true}` or `{"name":<tool>,"unrecordable":true}`, so the record
  does not say what the arguments were. A name with no canonical form is `call-unrecordable`
  there too.
- An answer with no canonical form is repaired before it is signed and given to the agent:
  half a character becomes U+FFFD and a number past the range `null`. One that cannot be
  repaired, or has no `content`, is withheld as `result-unrecordable:<ref>`. The effect says
  in each case that the tool ran, and its `resultHash` covers the repaired or withheld
  answer. Where a policy for results then changes that answer and its record is written,
  `returnedHash` covers what the agent got.
- An error a tool throws is repaired for the record alone. The caller gets it as it was,
  unless a policy for results changes it. Of an error of the system the caller gets the
  code only, `storage-fault:EIO`.

While a canary is active, one call with a value nested 80,000 levels deep, about 160 KB, also
kept the body from answering anyone for 41 seconds, because the search for the canary copied
the path at each level. On the same machine it now takes 0.08 seconds at 500,000 levels,
about the largest body the door takes. A canary found past 32 levels is recorded as
`arguments` without the path.

A claim of the token itself with half a character in it still leaves no record; the call does
not run. A ledger that already holds such an allow without its effect, more than 300 seconds
older than its newest record, stays `NOT VERIFIED`.

Guards: `unrecordable`, `canary-depth`.

## Commands typed as root beside a service — since 0.14.0

`verax halt`, `resume`, `unlock`, `approve`, `taint clear`, `canary`, `memory rehead` and
`memory reattest`, and the halt that `verax watch` makes, write as the account that owns
the state directory, with the groups that account has. Root becomes that account before the
command writes. Where a command's record names who typed it, that is the account it was
started as, which is `root` under `sudo`; a halt by `verax watch` names `verax-watch`. `verax operator` already did.
Root stays root in a directory of its own. A body that runs as root in a directory of another account, as in a
container with a directory of the host, needs `VERAX_ROOT_BODY=1` before these commands;
without it they stop with `EACCES` at the body's files, and `halt` stops the body and says
that its line could not be written. Set it only where the body itself runs as root: with it
a link in that directory takes root's write to the file it leads to. Where root may not
change its account, `halt` and `watch` write as root and say so, and the other commands
stop. On
Windows the file `verax canary add` writes in the state directory of an installed service
keeps the access of the service's account; in any other directory it is for you,
Administrators and SYSTEM alone, and a body that runs as another account refuses every
call until you give it access. When Windows does not say which of the two it is, `canary add`
and `canary remove` change nothing and end with 1.

Up to 0.13.1 these files were root's and the service could not read them. After
`sudo verax canary add` or `memory rehead` it refused every call; after `taint clear`,
every call the taint check looks at; after `unlock` it did not start again over a stale
lock; after `halt` the stop held, but the signed record of it and of later stops was
missing. `verax canary add` as an administrator on Windows did the same. A link that the
service's account had put at such a name also took root's write to the file it led to. An
upgrade with `verax install` gives the files back to the service. In a directory you set
up yourself, give them back with `sudo chown -R <account> <stateDir>`.

`verax halt` now says `halted, but halt-history.jsonl may have no line for it` with exit 1
when the stop holds and only its line could not be written or made safe, for example on a
full disk.

## Files of the state directory that nothing signs

`verax verify` reads the signed records. It does not answer `NOT VERIFIED` because of a
change to one of these files, which someone who can write the state directory can make:

- `approvals.jsonl`: the daily cap of `spend` is summed from its rows (one that still says
  `pending` counts when the ledger holds the allow for it), so rows that are taken away, or a file that is removed, count for nothing from the next start on. The
  approvals themselves stay in the signed records.
- `canaries.json`: a file that is removed is a body without canaries. One that cannot be
  read refuses every call (`canary-unreadable`).
- a tenant's `outbox.jsonl`: the text of a message that waits there can be changed. The
  effect row of the call holds the hash of the tool name and the arguments the message
  was made from.

## The length of a tool name — since 0.14.0

A signed record holds the name of the tool twice, and whoever reads the record takes at
most 16,384 bytes of it. Up to 0.13.1 the body put no limit on the name. A caller with a
valid token who called a tool by a name of about 8,000 bytes or more was refused, and the
record of that refusal could not be read again: from then on `verax verify` answered
`NOT VERIFIED` for that ledger. No tool ran, no other record was changed, and each of the
others still verifies.

A name of more than 1,024 bytes in UTF-8 is now refused as `tool-name-too-long`, unless
something that is looked at earlier, such as the halt switch, has already refused the call
under its own word. The record says `tool-name-too-long` in place of the name, or `tool`
if the name held a canary, and its `requestHash` still covers the name. Before a signed decision record
is written, the body also checks that its own reader can decode it, and does not write one
it cannot: such a call does not run and gets an error.

A ledger that already holds such a record stays `NOT VERIFIED`; no version repairs it,
because that would mean writing a signed row again. `verax verify` now says beside that
record that it is too large to be read back. Keep that directory as it is, and start a new
state directory if you need a ledger that verifies.

Guard: `tool-name-length`.

## A message with very many parts — since 0.14.0

The MCP library that the body uses goes through every part of a message that
it knows, and has a text for each one that is wrong. Up to 0.13.1 a message
inside every bound on bytes could hold the body, and every other agent with
it, for seconds. With a library older than 1.32.3 one from a child could take
all the memory of the process and end it. No call passed without a signed
decision.

The body now asks for 1.32.3 of `@modelcontextprotocol/sdk`, the first that
stops at ten wrong entries of a list. That release still has a text for every
name at the top of a message that it does not know, and it takes all the
messages of a list in one go. The body counts both by itself while the
message of an HTTP child arrives. More than 1,000 names at the top of one
message, or of all the messages of a list together, are treated like a
message over 10 MiB (see "One message from a child is bounded"): the call
answers `downstream-message-too-large`, and the child is detached. The top of
a message from a stdio child is not counted: such a child runs as the same
user as the body.

An event stream may hold any number of messages. The body takes it as the
connection gives it, and between two pieces everybody else has a turn. An
answer in good order is not counted either: one of 10 MiB with a very wide
`structuredContent` can still hold the body for about two seconds.

Guard: `wide-messages`.

## The receipt of a tool server — since 0.14.0

A tool server with a pinned key (`effectKeyPem`) signs the effect rows of its own
calls. Of what it sends, the ledger now keeps the signed body, the signature and
the pinned key, and nothing else. A receipt whose signed body is over 4,096 bytes
is refused like one whose signature does not hold: the body writes the row itself,
signed as any other, and a line on stderr gives the reason. Up to 0.13.1 anything the
server put beside these three went into the row. When that could not be written
(a value nested thousands of levels deep, text with half of a character), the
allow was left without an effect row, and `verax verify` answered `NOT VERIFIED`.

Guard: `third-party-effect`.

## Closing the ledger and stopping the body — since 0.14.0

`FileLedger.close()` in `@verax-ai/proxy` used to remove its lock at once,
while writes it had accepted could still be in its queue, so a second
`FileLedger` could take the directory before they had landed. It returned
`void`; it now returns `Promise<void>`. It stops taking new decision, effect,
approval and inputs writes, waits until the work queued when it starts
draining has settled (decision and effect rows, approval writes, inputs logs,
and, in the body, a memory put already inside its lock), and then removes the
lock if it can read that this ledger still holds it; a lock it no longer
holds, or whose holder it cannot read, is left in place. A write that fails
still fails for its own caller (a memory put can answer `ok: false` instead
of rejecting); close does not report it.

Work the ledger accepted before close (an `exclusive()` call or an
`approvePending()` call made before it, even one whose turn starts later, and
async work started inside them) can still write; a new decision, effect,
approval or inputs write from anywhere else fails with `ledger-closed`, and so
does a new `approvePending()`
call, and a new `exclusive()` call from outside that work. Close first waits
for the approval queue, the inputs logs and the memory writes, then for the
decision and effect queue as it stands at that moment, and then once more for
inputs writes started meanwhile. A write that such work starts through a turn's
`writer` is waited for, also when the work does not await it. It does not wait
for a decision or effect write that such work queues after that moment, nor for
an approval append the work starts without awaiting it: that write's lock check
refuses it with `ledger-lost-lock` when the check comes after the lock is gone,
and the write can still land when the check came first. A `writer` kept from an earlier turn is refused with
`ledger-turn-over` once that turn has ended, before close and after it.

A decision, effect, inputs or approval line that does not reach the disk
(a disk that is full, a write or an `fsync` that fails) fails its call, and the
ledger cuts what there is of the line off the file again. 0.13.1 left it there:
the next line then stood behind half a line, and the counts did not know of a
whole one. When the
cut fails too, the ledger takes no new call until the body is started again.
A new call is refused with `ledger-unsettled`, no tool runs, not for a call
that was approved before either, and that line is on no page and in no answer.
(A line of `approvals.jsonl` can already stand in the list of what waits.)
The panel says so. `/api/health` answers its signed-in operator 503 with
`ok: false` and `ledgerUnsettled: true`, and so does `/healthz` for a token
with `verax:audit` when the issuer is remote. In local mode `/healthz` says
only that the body is alive.

An effect row tells of a call that ran, or of one that was allowed and did not,
and that cannot be called back. When its line does not reach the disk, the
ledger keeps it and writes it before the next decision and before a tool
starts. While that fails, no new call is recorded and no tool runs. A call whose
tool returned is answered `effect-unrecorded:<ref>`, without its result. One whose
tool threw fails with the fault of the disk in place of the tool's error, and one
that was stopped before its tool began keeps its refusal. Made again with the same
`_ref` the call does not run a second time, and is answered once the row is there: a
payment that was approved is then allowed and is not to be authorized again. A
body that ends before the row is written loses it, and `verax verify` names the
allow. A body that is stopped names these calls on stderr. Up to 0.13.1 one such
failure was enough for that.

A call that fails on a system error is answered with the code alone, as
`storage-fault:EIO`, and stderr has the whole text. Up to 0.13.1 the agent got
that text, which names the file by its full path.

On Windows a program that opens a file and does not share it for writing keeps
all others from writing to it. `copy`, a zip of the state directory and .NET's
`File.ReadAllText` read files that way. A write waits about two seconds for a
file that is held like this (the witness's own status line half a second), and
only then does it fail. For a file that nobody
else may read, a read of the memory, the inbox, the revoked tokens, the passkeys
or the ledger's lock waits the same way. Some of these waits hold up every
other call. Those are not repeated for a file that stays blocked: each later try
fails at once, until one goes through. Where several files are blocked at the same
time, each wait that was for nothing halves the next one, until other calls had
their turn. In 0.13.1 a write failed at once, so
copying the state directory of a running body could leave a call that ran
without its effect row. `witness-status.jsonl` is a note for whoever watches the
witness. When it cannot be written, a line on stderr says so and the call goes
on; up to 0.13.1 that too cost the effect row.

The ledger reads its lock before each write. When the lock cannot be read, that
write fails and the lock is still held; `/healthz` answers `"lock":"unknown"`
meanwhile. A lock that is gone or names another ends the ledger with
`ledger-lost-lock` until the body is started again; up to 0.13.1 one that could
not be read did so too.

Three files close something by being there: the halt switch `halted`, the
revoked tokens in `revoked-jti.jsonl` and the passkeys in
`operator-credentials.json`. When the disk cannot say whether one of them is
there, the body now takes it to be: no tool runs, no token is accepted
(`revocation-unreadable`), and nothing is approved or resumed over HTTP without a
passkey. For the switch, stderr names the file, and `GET /api/halt` answers
`{"halted":true,"switch":"unreadable"}`. A resume that cannot see the switch
resumes nothing: `verax resume` says `resume-failed: switch-unreadable` and exits
with 1, and `POST /api/resume` answers 500 with that reason. No halt and no resume
is signed for a switch that nobody could see. Up to 0.13.1 the body took the file
to be absent, and signed a `via: "file"` resume when it had been halted. The signed
record follows the switch both ways: one that is there while the last control
record in the ledger is a resume, or there is none, is signed as a `via: "file"` halt.
Up to 0.13.1 a switch that came back after a resume stopped every call, and the
ledger went on saying that the body runs. An
enrolment that cannot read the passkeys of before fails and leaves the file as it
was. Up to 0.13.1 it wrote the file with the new passkey alone, and with the
others went the keys that approvals in the ledger were signed by.

Nor is a file written anew, or a call run again, because the disk could not say
that there was one before. Up to 0.13.1 each of these was taken to be absent as
well. When the first piece of a ledger closes, a file of it that cannot be looked
at keeps its rows; it was emptied. The start mark of a call counts, and the call is
`outcome-unknown`. A memory head that is there and cannot be read leaves memory
closed; with the commits gone too, a head for an empty memory was signed in its
place. Commits that cannot be looked at leave it closed as well, and `verax memory
rehead` ends with `memory-rehead-invalid`; it signed a head for an empty memory. A
pairing code is spent before the passkey that it lets in is saved, and
when it cannot be spent, nothing is enrolled; it stayed good until it expired.
`verax init --local` and `verax install` end with an error when they cannot look at
`policy.json`, and leave a link there that leads nowhere at the moment; they put
the policy that Verax ships in its place. An upgrade that fails and is taken back
leaves the state directory it found; one that the disk could not look at for a
moment went with what the upgrade had made, the ledger and the keys in it.

A `verax init --local --force` that fails puts back what it had written over: the keys,
the key set, the token and the settings. A `verax install` that fails puts back the
settings and `install.json`; on Windows, since 0.14.1, only while it has not begun to enable
the account of the service. What this section says about taking an install back holds there
up to that moment ([the steps](#upgrading-an-installed-service)). (What stays when its service or its account does not go is
said below.) What comes back is what stood there right before the step that took its
place. What either command wrote where there was nothing goes again: settings that
stayed would hand the flags of that install to the next one as yours. Only a policy that
an install put into a state directory from before stays there. A file that somebody
changed since is left as it is, and stderr names it.

Run one such command at a time, and save nothing in these files while it runs, for
nothing locks them. Each file is looked at right before the one step that takes its
place, on the way there and on the way back. What another program saves between that
look and that step is lost, whether the command fails or not. So is what it writes
through a handle that it opened before that step, and what it saves in a state directory
that is being taken away. A file with the same bytes as the command wrote is taken for
the command's own: a second setup of the same directory that wrote the same settings, or
kept the policy that the first one had put there, loses them when the first one fails.

The directories that such a command made go again too, once nothing is left in them;
`verax init` names on stderr one that stays. An empty one that somebody put in the place
of one of them goes as well. The directory of the code goes with everything in it, on
Linux `install.json` as well. An install that made the state directory takes it away.
Settings that it finds in there and did not write are set beside the directories it
made, and stderr says where. A service file that somebody changed while the install ran
stays beside its place, under its name and eight more characters, and nothing starts it
there.

What every install makes anew for the service it sets up is not put back: the keys and
the key set of the local issuer, the agent token, the key of the panel and the nonce of
the health check. The service they belonged to is gone by then, and the next install
makes its own. A file comes back with its bytes and its permission bits; an owner or an
access list that you gave it by hand may not. A link comes back as the link it was, and
nothing is read through it. What cannot be read, or is neither a file nor a link, is not
written over, for nobody could put it back, and the command ends with that error. A
directory that has the name of a file which an install or an uninstall takes away stays
as well, and the command ends there; 0.13.1 took it away with everything in it. Only one
in the place of the mark that an earlier `uninstall --keep-state` left beside the state
directory does not end an install: that mark goes last, when the service answers, and
stderr names what stays. What did not come back is named on stderr.

An install does not start while anything stands where the service file goes, on Linux
`/etc/systemd/system/verax.service` and on macOS
`/Library/LaunchDaemons/com.verax-ai.body.plist`: a file, a directory or a link.
`verax uninstall --keep-state` takes a file away that reads as Verax 0.8.1 or later wrote
it. Any other file is yours, or you changed it: it is moved beside its place, under its
name and eight more characters, and stderr names it. On Linux a link there that leads
nowhere ends the command, for systemd does not disable it: remove it yourself. A file that
appears while an install runs ends the install when it comes to that place, and stays.
0.13.1 wrote over such a file, and through a link. On Linux an
install does not start either while systemd has a unit `verax` of another program, whose
place it would take, or while systemd does not answer whether it has one.

On Linux and macOS an install that fails after it told the system to start the service takes
the service away as an `uninstall` does, also when that start was the step that failed. When the
service does not go, or its file does not, the other files of the install stay,
`install.json` among them, for the service can run from them. stderr then names the
command that goes on from there, `verax uninstall --keep-state`; it leaves the state
directory, also one that this install made. The settings from before come back all the
same. A state directory that stays is given back to root before the account that this
install made is deleted, for it would be that of the next account with that number. When
that fails the account stays as well, and stderr names both commands. Out of a state
directory that goes, settings that somebody changed meanwhile are moved into a directory
beside it, which on Linux and macOS only root can open; stderr names the place. An account
that cannot be deleted stays, and the rest goes: stderr names the command that deletes it,
and until that is done the next install refuses.

An `uninstall` asks what runs the service, and does not go by its file: systemd with
`systemctl show`, launchd with `launchctl print`, and the Windows scheduler for the task
and what it runs. It stops the service and asks again, for up to 30 seconds, before it
takes anything away. Then the service file goes, or the task, and on Linux and macOS it
asks once more, for somebody can have started the service meanwhile; it is stopped again
then. When the service still runs, or nothing answers, stderr says so and names the
command that failed, if one did. The exit code is not 0 then, and the code, the state and
the account stay: run the command again. The service file can be gone by that time, and
the task disabled. On Windows, since 0.14.1, do not enable that task by hand, for its account
can be disabled and have another password: go on with the command that stderr names. A service whose file is gone is stopped too. On Linux a unit
`verax` that systemd took from another file is another program's: it is left alone, and so
is a link to it in `/etc/systemd/system`. The names `com.verax-ai.body` on macOS and
`Verax Body` on Windows are taken for Verax's own, whatever stands behind them. An account
that could not be deleted is named, and the next run deletes it. On Linux `useradd` makes
the account and a group of the same name, and makes neither when that group is there
already: an install says so before it changes anything, and names the command for a group
that a stopped install or uninstall has left. Where systemd does not run the machine, as
in most containers, there is no service to stop.

A service goes on when somebody deletes its files, and holds its port. An install then
says that the service, its file or the scheduled task is there already, and names
`verax uninstall --keep-state`, which stops it and takes it away. Up to 0.13.1 it said
`port-busy` or, on Windows, that `verax install` had not made that task. What you changed
in the task `Verax Body` goes with it.

`install.json`, the mark beside the state directory and `panel.json` are Verax's when they
read as its records. What has one of these names and does not is never written over or
deleted outside the directory of the code: it stays, or it is moved beside its place and
stderr says where. A full `verax uninstall` takes the directory of the code and that of
the state away with everything in them, files of your own as well. Directories elsewhere
that `VERAX_KEYS_DIR` or `VERAX_MEMORY_HEAD_DIR` names stay, and nothing names them then. On
Linux and macOS give them to root before: the account goes, and one that is made later can
get its number.

Another program can have a directory or a service named `verax`. Where nothing shows an
install of Verax (its record, its packages or the list of its files, its settings, its
service), an uninstall leaves the directories and the service file where they are, and
stderr names them. An install ends at such a directory of the code. An empty directory
goes all the same. So does what an install that was stopped leaves in `/Library/Verax`
on macOS: its working directory (`.install-tmp-` and 32 hex digits) and a record that it
did not finish (`install.json.` with a process number, 16 hex digits and `.tmp`). A
record alone can be of an install that is gone. So the directory of the code goes only
when those packages or that list are in it, and that of the state only when one of them,
the service file or `verax.env` in the state shows an install too: what you put there
after an uninstall stays when you type `verax uninstall` again. So does a state that
`verax uninstall --keep-state` left, and that has lost its `verax.env` since. Where
something shows an install, a service file that is not of Verax is moved beside its
place, as above, and its service is stopped. Up to 0.13.1 a full uninstall deleted both
directories, whoever had made them.

On Windows an uninstall does not go through a link to another directory, a junction or a
symbolic link. It looks at the directories that it takes away, at what is in them, and at
those above them, before it removes anything. Since 0.14.1 it looks into the state directory
only after the restart, so the service can be off by then. Where one of these is a link it ends with exit 78, names
the link and has removed nothing: move the link, then type the command again. Up to 0.13.1 it
ended there half way, with the service gone. A link beside your agent token stays, as any
file of yours there does. So does one in the place of a `node_modules` directory that an
install had made above that of the code; up to 0.13.1 it was deleted.

On Linux and macOS a full uninstall takes such a link away where it stands in the place of
the directory of the code or of the state, for example because you moved it to another disk.
What it leads to stays there, the keys and the records with it, and stderr names the place.
Up to 0.13.1 it said `removed` and no more. An install does not go on with a link there.

Where a disk is mounted at a directory that an uninstall takes away, or below it, what is on
that disk is deleted too, and the command ends with exit 1: the directory cannot go while the
disk is on it, and stderr says so. The account and the record stay until then. Take the disk
off (`umount`), then type the same command again.
Up to 0.13.1 Node 22 left what was on the disk, Node 24 deleted it, and stderr did not say
what to do.

On Linux and macOS a full uninstall gives every directory of the state to root alone before
it goes through it, and so does an install that takes back the state that it made. A program
that the service started, and that outlives it, could otherwise put a link in the place of a
directory meanwhile and lead root out of the state. Where a directory cannot be had, on a
disk that is mounted read-only for example, nothing of the state is deleted: the exit code is
1, and stderr names the directory. Up to 0.13.1 root went through it as it was.

On Windows an install and an uninstall do not end such a program. Since 0.14.1 they go
through the state only after a restart of Windows, with the account disabled before it. The
pairing code that follows an install is the exception: [the steps](#upgrading-an-installed-service).

On Linux and macOS the account of the service stays as long as a state that stays belongs to
it, or anything in that state does, and with the account the link that leads there, for the
next account with that number could read the keys. Both stay where such a link leads to
nothing as well: the disk may only be not mounted. The exit code is not 0, and stderr says
what to do. Delete the directory and the link, or give the directory to root with everything
in it (stderr has the command), then type `verax uninstall` again. Up to 0.13.1 the account
went.

On Linux and macOS the record of an install says which account is its own. On Windows, since
0.14.1, it is the description that Verax gave the account, or its SID in the registry key of
the stopped service, and `install.json` is not asked. Where neither shows it, or on Linux and
macOS the record is gone or is not whole, the account stays, for it can be another program's, and a full uninstall names it on
stderr. It also says so when it could not be read whether the account is there. Up to 0.13.1
it was not named, and an uninstall that ended at a state directory which could not go had
deleted the record by then.

An install asks the system for the account and its group before its first step. Where it gets
no answer it ends there with exit code 78 and says so, and nothing has changed: type the same
command again. Up to 0.13.1 no answer was taken for no account. Does not: on Linux `getent`
answers alike for an account that is not there and for one of a directory service that cannot
be reached, and the install makes one of its own then. On macOS an account `_verax` that comes
from a directory service is refused with exit code 78.

An install takes an account only when a record of an install matches it, and on Linux and macOS
only together with its group. Of any other on this machine it says which command deletes it,
and changes nothing. On macOS up to 0.13.1 a group that was gone was made anew with the first free number.

A file or a directory that the disk cannot look at for a moment is not taken for one
that is gone. An install ends there and takes back what it made; an `uninstall` ends
there, and goes on from there when you type it again. On macOS it takes from
`/Library/Verax` what Verax put there, and the directory when nothing else is in it. Up
to 0.13.1 the command took words such as `not found` in an error for a service or an
account that is gone, a service without its file for none, and a file that the disk
could not look at for one that is not there. It could remove the program of a service
that ran, and leave the account, and on macOS it deleted `/Library/Verax` with
everything in it.

Up to 0.13.1 only files that were new went away again. A `verax init --local --force`
that stopped halfway could leave a new key beside the old key set, and a failed install
its own service file in place of the one before.

A file that is replaced or is new is on the disk before it gets its name, and so is the name
before the command or the body goes on: the keys of a first start, the passkeys, the mark of
one that was taken out of use, the pairing code, the settings, the list of canaries, a halt.
The same holds for the names of the directories that such a file stands in, also of those that
were there before. They are those of the path as it is written: behind a symbolic link in it,
the names on the way to the place the link leads to are not asked for, and `..` takes back the
name before it, whatever a link there leads to. When the name of one of those cannot be brought to the disk, stderr says
once `verax: the name of <directory> may not be on the disk: <error>`, the work goes on, and
the next file tries it again. Each process asks for a directory once: one that you put in the
place of another while a body runs is not asked for. A new directory whose own name cannot be
brought to the disk goes again, with those that were made for it, and the work that needed it
fails; stderr names one that stays. A halt writes its switch first and does
not wait for that. A power cut right behind a resume can bring the halt back, and the body then
stays stopped. Windows and some file systems cannot sync a directory, and an account cannot
sync one that it may not open: there a name that is seconds old can still be lost, and nothing
says so. Up to 0.13.1 none of these files was synced. A power cut within seconds could leave
one of them empty, bring back a passkey that had just been removed or a code that had just been
spent, or keep the rows of a first start and lose the keys that had signed them.

The other files in the state directory that grow by a line are written in one
way. A line begins on a line of its own, also behind one that was cut short, and is
handed to the system whole. Up to 0.13.1 the next line went right behind a part, and
neither could be read. When the disk takes only a part of a line, the call fails.

Half a line does harm among the checkpoints, the anchors, the starts and the messages of
an outbox. There, what the disk took of a line that was not written, or not made safe, is
overwritten with line ends: empty lines, which every reader passes over. It is not cut
off, since another process may have added its own line behind it by then. That is done only
when the file grew by these bytes and by no others. When it grew by more, another process
wrote at the same moment: the call fails, nothing is overwritten, and what the disk took of
the line stays, which can be all of it. A disk that refuses the line ends too keeps what
it took.

In the histories of halts and of alarms, the unlocks, the approval commands, the cleared
taints, the findings on a model and the status of the witness, nothing is changed again
once it stands there. A line that could not be made safe can stand whole although the
call failed, and it counts for its readers. On Linux and macOS the library below Node
sends the rest of a line that the disk took a part of, and does not say so; the line of
another process can stand between the two. When another process wrote at the same moment,
the call fails unless its line is found whole. Two processes that add the very same line at
the same moment can leave one for both; these lines have a time or an id of their own.

A witness that starts moves a last line of `checkpoints.jsonl` or `checkpoint-anchors.jsonl`
that was never finished to `<file>.torn`. Up to 0.13.1 it signed no checkpoint, or
anchored none, after such a line until the file was repaired by hand. When that
line was the first checkpoint, nothing is left in `checkpoints.jsonl`, and the
witness begins its chain there. It does not when `witness-status.jsonl` names a
checkpoint that was signed before, or cannot be read: a file that somebody emptied
or took away is `checkpoint-unreadable`. A checkpoint is on the disk before the witness
answers with it.
`message.read` answers a line of the inbox that is not JSON with
`{"error":"unreadable-line","line":<n>}` in its place and reads the others; up to
0.13.1 one such line failed the call.

A call that carries a canary is refused also when the finding cannot be
recorded. It fails with `canary-unrecorded` then, and stderr says what could not
be written.

What the ledger writes after a row that is safe is a row's line in
`evidence-copy/`, the heartbeat, its index line and the close of a full piece.
The row is recorded whatever becomes of these, so an append does not fail for
them. What could not be written is tried again, in order, before the next
decision and before a tool starts. When the disk took a part of a line of the
copy or the index, the rest is added then. A copy or an index that does not end as the
ledger left it, before a line or after it, was changed by another program. It gets no more
lines until the next start, and stderr says so. That start makes the index again, and adds
what the copy lacks when each row of the copy stands in its file, in the same order. The
two copies of the open piece are then compared with their files byte for byte, and one that
is not the same, or cannot be read, gets no line. `verax doctor` names a copy that does not
say what its file says, and an index that lacks a decision.
While a write fails, no new call is recorded and
no tool runs, and a call whose allow was recorded by then gets the signed row
that says it did not run (`<tool>:halted`), if the disk takes that one. In 0.13.1
one such write that failed left the allow without an effect row, that of a call or
of a halt, and `verax verify` named it for good once the ledger held a record
more than five minutes younger.

A full piece closes behind everything else that is owed: each of its rows has its
line in the copy by then, and no row goes into it later. A copy that somebody changed
or took away meanwhile does not keep the piece open: `verax doctor` names it. The
piece's files and its copy are synced first, then the names of the next piece's files, then the manifest and its
name, and only then does a row go into the next piece. Up to 0.13.1 the manifest was
not synced. A power cut soon after a piece had closed could leave an empty
`ledger-manifest.json`, and the ledger did not open again. On a file system that keeps
a name only once its directory is synced, it could bring back the manifest before, and
the rows of the new piece were in no piece then. The lock is synced too: one that a
power cut had emptied went only with `verax unlock --force`.

A start, also the one after a crash or a power cut, looks at the end of these
files first. A last line that was never finished goes to `<file>.torn` beside
the file and is cut off, and one line on stderr says so. Nobody was told that
such a line is safe. The line is on the disk in `<file>.torn` before it is cut
off. Windows and some file systems cannot sync a directory: there a power cut
in that moment can still lose a `.torn` file that was new. A last line that is
whole and lacks only its newline gets it. After such a
crash 0.13.1 did not start when the line was an effect, and
wrote the next record behind it when it was a decision or an inputs row.
An unfinished line of `index.jsonl` is cut off without a `.torn` file: a start
makes an index that falls short again from the records.

The same holds for `memory-commits.jsonl`, when the signed memory head confirms
every line before the last one. Up to 0.13.1 a line that was cut there closed
memory until the file was repaired by hand, and a line that lacked only its
newline got the next commit behind it, which closed memory at the start after.

An item is in memory once its signed commit is on the disk. Its object is
written before that, as `<revision>.json.tmp`, a name that memory does not take
for an object, and gets its own name after it; it is read under either, and only
the object that its commit names is taken. A body that ends in between leaves
nothing that looks planted. Up to 0.13.1 it left an object without a commit there,
and the next `memory.get` of that id halted the
body with `memory-integrity-unattested`. A put that fails before its commit is
safe changes nothing, and memory stays open. When only the signed head cannot be
written, the put is done, stderr says so, and no further item is put before the
head is written, so the head is one commit behind at most. Up to 0.13.1 such a
failure closed memory, and the next `memory.get` halted the body with
`memory-integrity-history-unavailable`. A commit that the disk refused and that
cannot be taken off the file again stops every further put with
`ledger-unsettled` until the body is started again; what is in memory is still
read.

Both rows of a halt and of a resume are written by the gate itself. When a body
ends between the two, the next start writes the second one, as it would have
been, before it serves a call. When it cannot be written then, stderr says
`control sync failed`, and each later call tries again. Up to 0.13.1 that allow
stayed without an effect row. No other allow is closed like this. A body that ends while a tool runs
leaves the allow of that call without its row: whether the tool did its work is
not known. One that ends between the approval of a payment and its row leaves
the payment unauthorized, and one that ends between the two rows of a cleared
taint leaves the session tainted until the operator clears it again. `verax
verify` names such an allow as `decision-without-effect` once the newest record
is more than five minutes younger, and goes on naming it.

A held call has a signed decision and a row in `approvals.jsonl`, and the
decision is written first. When the disk takes the decision and not the row,
the call fails. Made again with the same `_ref` before the deadline and under
the same policy it is held again, and the row
is written then, with the deadline the hold was given; 0.13.1 answered
`deferred` and left no row an operator could approve. When the disk takes the
operator's signed answer and not the row that says so, the panel, the phone
page and `/api/agents` go by the signed answer, and a call that comes back
after the deadline keeps the approval on the row; before 0.14.0 the row said
`expired` then. A payment is not authorized without that row, and its allow is
closed with the signed row `spend:halted`. A held call with no row that a signed record has closed is not
shown as waiting in the panel. A command that reads the files of a stopped
body has the row alone, until the call is made again.

`pending` in `GET /api/agents` counts the calls an operator can still answer.
Up to 0.13.1 it also counted those whose deadline had passed and whose agent
had not asked again.

A manifest that names no open piece stops the open with
`ledger-manifest-invalid`. A rotation closes a piece and names the next one in
one write, so such a list is damaged. 0.13.1 opened it and wrote the next rows
into the last closed piece.

`verax reconcile` reads the effects of every piece. Up to 0.13.1 it read those
of the first piece alone, so once a ledger had rotated, a call that did run
could be reported as `ghost`. Half a row at the end of the open piece is one
that is being written, and is passed over. A closed piece has none: there it
is damage, and the command stops. A statement with no rows is compared with
the effects of the window that is named, wider by the tolerance on both sides. Up to 0.13.1 the window was dropped
then, and every effect of the ledger was listed as unpaid or unsent. With no
rows and no window every effect is still listed.

A `quiesce.drain()` that a caller sets and that throws or rejects ends the
wait early: with writes queued, close then releases the lock without waiting
for the rest of the queue, and rejects; with nothing queued, a throw comes out
of the call and the lock stays. The body's memory drain does neither. When
nothing is queued the lock is dealt with before the call returns: once it is
removed, a caller can open the directory again on the next line; a lock left
in place still holds the directory. An error removing the lock is thrown by
the call, as before; when writes were queued, that error rejects the promise.
A lock file that is already gone is not an error. A second call waits for the
first. In the body, a memory put through a store in the same process on that
state directory path (as resolved, so a symbolic link is a different path)
fails with `ledger-closed` until the memory writes that close waits for have
finished, which can be before the rest of the close is done; a store opened
there after that can write again, and the closed store cannot. Decision and
effect appends, and approval and inputs appends made through a `FileLedger`,
check that this ledger still holds the lock before they open the file to
write.

Stopping the body (`server.close(callback)` on the main listener) also closes
the operator door's listener and the panel's. Once the sockets of all of them
have closed, it waits for every request handler they started, including one a kept-alive
connection started while the close was running, then closes the downstream
sessions, stops the alarms and closes the ledger, and only then calls the
callback. A failure in that cleanup is caught (the ledger's is written to
stderr) and is not passed to the callback, so the callback does not say that
the cleanup succeeded. The server's `close` event can come before that
cleanup; wait for the callback. Node stops its header and request timeouts
once `close()` has started, so the connections still open 5 seconds later are
closed (`CLOSE_GRACE_MS`); handlers already running still finish. During the
close the main listener's loopback Host check compares against the port it was
given, because `server.address()` is `null` by then. The operator door's Host
check still reads `server.address()`, so a request that reaches the door's
request handler after its listener has started closing is answered 400
`bad-request` (a request with an unsupported `Expect` header gets 417 from a
separate handler); the door used to close only when the main listener's
`close` event came. A start that fails after the door or the panel's listener
opened closes them with the same grace and handler wait. With two `close()` calls running at
once, each runs these steps on its own, and either callback can come before
every downstream session has finished closing. `SIGINT` and `SIGTERM` stop the
body through `server.close()`; a body started by the unreleased desktop
launcher still exits at once, without this wait, when its parent process goes
away.

On the main listener, a request's body is parsed only after its bearer has
passed the checks. The body of a request refused by those checks before the
read (a bearer that is missing, does not verify, has no `jti`, is revoked or
is already stale, or a revocation list with a line left out), for an unknown
path, or for an operator scope in local mode is never parsed: at most 256 KiB
of it, plus what Node has already buffered, is read and thrown away, for at
most 2 seconds, and then the refusal is sent with `Connection: close`, so that
the status can reach a client that is still sending. A body larger than that,
or one still arriving after those 2 seconds, is not read further, and the
socket is destroyed when the response has finished, or 2 seconds after the
read stopped if it has not. Past the budget the status is best effort: a
client that has already filled the socket can see a reset first. A revocation
file that cannot be read or parsed is a 401 `revocation-unreadable`, with the
same discard; `/healthz` answers 200 then, as before. A bearer that is revoked or goes stale while an accepted body is
being read is refused after that read, which takes in up to the 1 MiB body
limit (with no declared length, the chunk that crosses it too), on `/mcp` and
on the operator routes. `POST /api/approve` asks once more after it has read
the ledger, right before it checks the signature. The host and origin refusals, and the 413 for a POST
whose declared length is over the limit, come before these checks and still
call `req.resume()`, with no byte budget on what they read; the server's
30-second request timeout applies until a close starts. Outside a close, the
operator door's refusals for those body-read checks are not changed. A
`POST /api/approve` whose `approvals.jsonl` repeats a member name answers
409 (section *Approvals log, the command queue and the open-time stop*).

The body's calls to the witness now keep their time budget, 800 ms for
`/checkpoint` and 400 ms for `/sign`, until a successful answer's body has
been read. The timer used to stop when the headers arrived, so a 200 answer
whose body never ended held the call. An answer that is not a success returns
without its body being read, as before.

`@verax-ai/proxy` also exports `ledgerOpen`, an object whose `open` is the
file open that `appendDurable` and `readLedgerTail` use, for the reason it
exports `diskProbe`: a caller that drives the body through the package can
replace it in the instance the proxy uses.

## Signing coverage matrix — since 0.14.0

`verax crypto` prints a signing coverage matrix beside the inventory rows.
Each row is one record type Verax signs. The row names the observed
direct signing call sites as `path:line:column` plus the enclosing
function, the product functions that successfully verified that record
type, the algorithm in use today, a status, and the policy or flag that
controls the signature. `--json` carries the same matrix on
`signingCoverage`. `--probe-tls` keeps the matrix on the rebuilt report.
The JSON field `verifiers[]` is new in 0.14.0; `schemaVersion` stays 1.

Status is `classic only` for Ed25519 and ES256 record signatures,
`hybrid required` for a record type with both Ed25519 and ML-DSA-87
observed as separate algorithms and a named refusal of a classic-only
record in `HYBRID_REQUIRED_REFUSAL` (`anchor-receipt-sha512`),
`PQ-only probe` for the ML-DSA-87 self-test signature, and `not covered`
with a reason for the development-issuer JWTs from `verax init --local`
and `verax demo`. No row is `hybrid optional` in this tree.

A SHA-512 Merkle tree (`MerkleLog("sha512")`), a SHA-512 store
(`openStoreSha512`, `v: 2` lines), a paired-receipt issuer
(`issueReceiptPair`), a paired-receipt reader
(`verifySha512ReceiptPair`), a SHA-512 anchor entry hash
(`anchorEntryHashSha512`), the `v: 3` anchor row types and the SHA-512
signed-statement writer (`checkpointStatementSha512`,
`HASH_SHA512 = -44`) exist in `@verax-ai/anchor-service` and `@verax-ai/proxy`.
The reader of a `v: 3` row and the reader of a `-44` statement are internal to
`@verax-ai/proxy` and not exported by it. `@verax-ai/anchor-service` serves
`POST /register-sha512` over a `v: 2` SHA-512 store when
`VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87` is set (one log per instance; VDS
`-70512` is this project's own value and not registered), and
`packages/body/src/anchor-cli.ts` carries the client functions
`registerCheckpointSha512` and `registerStatementSha512` (not exported from
`@verax-ai/body`). When `verax verify` reaches the anchor check, it reports
each well-formed `v: 3` row as `anchor-regime-mismatch` and the ledger fails;
a directory with no records ends before that check. `readAnchors` keeps its
classic behaviour: such a row is not an anchor row to it. No command (`verax
anchor` or `verax witness`) calls the two new client functions yet, nothing in
the CLI writes a `v: 3` row or a `-44` statement yet, and no ledger has a
SHA-512 checkpoint yet.

The committed matrix is the Node 24 observation. The unit runner
preloads `tests/signing-observe-preload.mjs` in every test process and
passes that preload to child processes through `NODE_OPTIONS`. The
preload wraps `node:crypto` `sign` and `verify`, `Sign.prototype.sign`,
`Verify.prototype.verify`, and `crypto.subtle.sign` / `verify`. Each
call that returns records the algorithm, SHA-256 digests of the bytes and the
signature, and the product stack, with `dist` frames mapped back to
`packages/*/src`. jose signs through `crypto.subtle` after an await, so
the preload records the repository call into jose with
`AsyncLocalStorage` at the jose entry, and that record names the owner
after the await. The owner frame is the innermost repository frame
(`packages/*/src`, tests, scripts). A signature is a product signature
when that owner is product source; for `sealDecision` one of the product's own
decision writers must have built the claims as well. A product owner must sit inside the
span of a scanned direct call.

The record type comes from the bytes that were signed: COSE in CBOR,
COSE over JSON, COSE carrying a raw hash, canonical JSON, JSON with the
`verax-start-v2\n` prefix, the JWT signing input, and the fixed ML-DSA
self-test message. A `verax-proxy` decision is inventory, result, a
control family, or a tool decision only when every signed field that
family's writing site fixes matches. An absent field, `null`, and a
value of the wrong type are three different readings: `effectClass`
may be `null` only on the inventory record. A tool name is free text,
so a call named `verax.halt` is a tool decision when `effectClass`
equals the tool name. Result decisions are told apart by `reasonCode`
because `resultOf` is not in the signed DecisionRecord. A reason that
starts with `result-class` is never a tool decision. That covers
`result-classes`, `result-class-error`, and `result-class-block:`
followed by anything, including a line break (`\n`, `\r`, `\r\n`,
U+2028, U+2029). Such a record is a result decision only in one of
the exact result combinations; otherwise it is unclassified. The
result family accepts `result-class-block:<class>` only when `<class>`
is one of `SPAN_CLASSES`. The same rule holds for a reason that starts
with `halt-history-mismatch`: it is never a tool decision, it is
control only in the exact control combination, and otherwise
unclassified.
A programmatic `Policy.evaluate` that returns a result or control
reason makes a tool decision indistinguishable only when every other
fixed field also matches that family. Measured examples: a tool named
`tool` with `deny` and `result-class-error` classifies as a result
decision; `tool` with `deny` and `halt-history-mismatch` is
unclassified; a tool named `verax.control` with `deny` and
`halt-history-mismatch` classifies as halt-resume control. Every
decision record is signed at one site, `sealDecision` in
`signing-profile.ts`, so the site does not tell the kinds apart. The run
also records which writer asked for the signature and whether that
record's inputs carry `resultOf`, and fails when they do not belong to
the kind the fields give (`tests/signing-observe-writers.ts`). A new
kind of decision from the proxy's own writer, with the tool family's
fields and no `resultOf`, still cannot be told apart. A one-effect
window of 1 ms can match a single receipt; that case uses the observed
writer (`signedEffectFields` or `signWindow`). Inventory self-test rows
use the `crypto-inventory.ts` site. A product signature the classifier
cannot place fails the check.

The unit runner writes observations only to the directory named by
`VERAX_SIGNING_OBSERVE_DIR`. A capture test may point that variable at
a directory of its own; product records from that test are also written
to `VERAX_SIGNING_OBSERVE_RUN_DIR`, the unit run's directory. A process
that loads the preload without `VERAX_SIGNING_OBSERVE_DIR` stops. If
product code later clears `VERAX_*` from the process environment, the
preload keeps the directory it was started with.

The verifier list names every product function that successfully
verified those bytes, matched by message and signature digests. When
one digest belongs to two or more record types, the type is taken from
the verification's own classified bytes, not from the signer's frames
and not from a type copied off the matching signatures. The
real start-row call is inside `signedVerifies` in `heartbeat.ts`.
Five rows keep an `N/A` verifier reason:
`inventory-synthetic-checkpoint`, `inventory-synthetic-decision`, and
`inventory-synthetic-outcome-attestation`
(`inventory-reads-cose-header-algorithm-only`), `pq-mldsa-self-test`
(`ephemeral-probe-signature-is-not-kept`), and `window-extract`
(`exported-window-extract-not-verified-in-product`).
`approval-model-refusal` and `taint-clear-decision` are verified by
`verifyLedgerUnchecked` in `tests/signing-observe-verify-e2e.test.ts`.

The static scanner in `tests/signing-coverage-scan.ts` still lists
direct signing sites, and its 17-form fixtures still run. Every scanned
direct site must be observed in the unit run, or appear in
`tests/signing-observe-unreached.ts` with the reason no test reaches it.
Transitive CLI callers (`main`, `runCli`, `dispatchCli`) are not producing sites.
`packages/body/src/desktop.ts` removes `NODE_OPTIONS` from desktop
children on purpose, so the observation preload does not run there.
`static-site-unobserved` catches a new signing site that the static
scan knows and that runs nowhere else. It does not catch further runs
of an already observed site inside a desktop child, and it does not
catch a signing call that the static scan does not know and that runs
only in a process without the preload.

After a run of all the unit files, `tests/signing-observe-final.ts` compares the
matrix with the observations both ways. A run of named files leaves that out.
Node 22 stops the ML-DSA probe at key generation, so `probeSign` in
`crypto-inventory.ts` is not observed there, and Node 22 does not name the
ML-DSA-87 key type, so `issueReceiptPair` refuses before signing and
`anchor-receipt-sha512` is not observed there either; both differences are
listed in `tests/signing-observe-runtime.ts`. On an elevated runner the CLI
refuses this checkout's code, so the tests that reach the `witness-checkpoint`
and `init-local-agent-jwt` verifiers skip; that difference is listed in
`tests/signing-observe-environment.ts`. Any other difference fails. `hybrid
required` requires both Ed25519 and ML-DSA-87 observed as separate algorithms
and a named refusal of a classic-only record (`verifySha512ReceiptPair` for
`anchor-receipt-sha512`).

The separate proxy run in `tests/signing-observe-proxy-policy.test.ts`
writes its observations to a child directory and checks them there for
count, owner, signing path, signed fields and classification; those
observations stay outside the main unit run directory that
`tests/signing-observe-final.ts` reads for the final check.

A second test reads each installed `@cedulon/*` export table with the
TypeScript checker and compares it with the reviewed inventory in
`tests/signing-coverage-cedulon-inventory.ts`, pinned to Cedulon 0.24.0.
It takes for a signer what an entry point exports under a name that starts with
`sign` or `issue`, or with a `sign` member. A new or unclassified one, or a
version change, fails until that inventory is updated; a signer under another
name is not found this way. A moved call changes its line or column, so the
matrix in `packages/body/src/signing-coverage.ts` is updated in the same
change.

A site includes its line and column, so a change that moves a signing
call fails the final check until the matrix is rewritten. Rewrite it
from a full Node 24 run that is not elevated, with `VERAX_SIGNING_OBSERVE_KEEP=1`, then
`node --experimental-strip-types tests/signing-observe-write-matrix.ts`
with `VERAX_SIGNING_OBSERVE_DIR` set to the kept directory. For a change
that only moves calls, the diff should show only positions; a new record
type adds its own rows. An elevated run misses the
`witness-checkpoint` and `init-local-agent-jwt` verifiers and would
write them out of the matrix.

| Record type | Algorithm | Status | Policy |
| --- | --- | --- | --- |
| tool-decision | Ed25519 | classic only | record-key-always-on |
| result-decision | Ed25519 | classic only | result-classes |
| approval-expired-deny | Ed25519 | classic only | operator-approval |
| approval-model-refusal | Ed25519 | classic only | operator-approval |
| approval-taken-up | Ed25519 | classic only | operator-approval |
| approval-allow | Ed25519 | classic only | operator-approval |
| halt-resume-control | Ed25519 | classic only | halt-resume-control-sync |
| revoke-control | Ed25519 | classic only | revoke-jti-sync |
| taint-clear-decision | Ed25519 | classic only | session-taint-clear |
| operator-removal-decision | Ed25519 | classic only | operator-passkey-removal |
| effect-extract-receipt | Ed25519 | classic only | effect-signer-or-witness-extract-key |
| outcome-attestation | Ed25519 | classic only | effect-signer-or-witness-extract-key |
| window-extract | Ed25519 | classic only | ledger-export-extract |
| witness-checkpoint | Ed25519 | classic only | witness-process |
| memory-chain-head | Ed25519 | classic only | memory-store-record-key |
| memory-commit | Ed25519 | classic only | memory-store-record-key |
| start-row | Ed25519 | classic only | signed-starts-when-record-key-present |
| memory-integrity-incident | Ed25519 | classic only | memory-integrity-halt |
| model-incident | Ed25519 | classic only | model-pin |
| scitt-signed-statement | Ed25519 | classic only | scrapi-issuer-chain |
| anchor-receipt | Ed25519 | classic only | anchor-service-or-scrapi |
| anchor-receipt-sha512 | Ed25519+ML-DSA-87 | hybrid required | anchor-service-sha512-pair |
| panel-identity | Ed25519 | classic only | panel-identity |
| inventory-synthetic-decision | Ed25519 | classic only | inventory-self-test |
| inventory-synthetic-checkpoint | Ed25519 | classic only | inventory-self-test |
| inventory-synthetic-effect-extract | Ed25519 | classic only | inventory-self-test |
| inventory-synthetic-outcome-attestation | Ed25519 | classic only | inventory-self-test |
| init-local-agent-jwt | ES256 | not covered | init-local-issuer |
| demo-agent-jwt | ES256 | not covered | demo-issuer |
| pq-mldsa-self-test | ML-DSA-87 | PQ-only probe | crypto-runtime-probe |

Guards: `crypto-inventory`, `crypto-tls`, `signing-coverage`.

## Approvals log, the command queue and the open-time stop — since 0.14.0

A JSON line in `approvals.jsonl` that repeats a member name stops the
open. `FileApprovalsLog` and `loadApprovalsFromDir` throw
`approvals-line-repeated-member:approvals.jsonl:<line>` before a caller
gets a value. The body start reads that file through `createProxy`, and
the open throws that name. When its cleanup succeeds, the refused open
releases `ledger.lock` and stops alarm delivery, and the same directory
opens again after the line is fixed. If removing `ledger.lock` fails,
for example with `EBUSY`, the lock stays, alarm delivery still stops,
and stderr names the lock. A clean file still parses. A repeated name that
is escaped (`\u0072ef`) or nested is the same stop.

In the approval command queue the drain renames
`approval-commands.jsonl` and then reads the lines. A command line that
repeats a member name is written to `approval-commands.poison.jsonl`
with the error
`approval-commands-line-repeated-member:approval-commands.jsonl:<line>`
and is not applied. When that poison write succeeds, the next valid
command is applied. When writing the poison file fails, the drain stops.
The bad line and the commands after it stay in the work file; those
commands are not applied and are not written to the poison file
(`drainApprovalCommands`).

Two commands that are the first in a new queue both stand in it. When the body takes the
queue while `verax approve` writes, it may have read the queue before the command came, so
the command is written once more. The body knows a command by its id and its ref together.
One that comes twice has one answer, the first, also when that was a refusal or a failure;
stderr says `verax-drain: <ref> came again; its first answer stands`. One that failed is asked
again once its line is taken out of `approval-commands.poison.jsonl` and it is queued again,
also while the body runs. While the answers
given so far cannot be read, the queue waits, and stderr says why. A queue that is taken each time
ends the command as `approve-failed`, and so does any other fault that keeps it from being
queued. When the queue was open by then, the answer says that the command may have been
written, and be applied. Up to 0.13.1 a command could be lost in either way after
`approve-queued`.

When another program has the queue open, its name may not be free to take. The drain ends
then, stderr says `verax-drain: rename-busy`, and the next drain tries again. Reading a queue
that was taken is tried for up to two seconds. One that still cannot be read is kept as
`approval-commands.unreadable-*`, which stderr names, and the first drain after a start
tries it again. Up to 0.13.1 nothing read it again.

A command that fails in any other way goes to that file too, and stderr says
`verax-drain: <ref> failed and is kept in approval-commands.poison.jsonl: <error>`.
An approval that is signed stands, also when `approvals.jsonl` cannot say so: stderr says
`verax: <ref> is approved, but approvals.jsonl does not say so yet: <error>`, the command
counts as applied, and the row is written when the call is made again or the approval is
given again. A payment is not authorized without that row, and its command is among the
failed ones. It counts in that day's sum all the same, by its signed allow, so the limit can
stop another payment earlier. A command that was applied, and whose line in
`approval-commands.applied.jsonl` could not be written, does not. Stderr says
`verax-drain: <ref> is done, but approval-commands.applied.jsonl could not be
written: <error>`.

`verax approve` exits 1. On the first read it prints
`approve-failed:approvals-line-repeated-member:approvals.jsonl:<line>`
on stderr and writes nothing on stdout. The same exit holds when the
line appears between the command's two reads of the file. On the main listener and on the operator door,
`POST /api/approve` answers 409 with
`{"error":"approvals-line-repeated-member:approvals.jsonl:<line>"}`.
Nothing is approved.

`verax explain` leaves that approval line out, prints `unread-lines: <n>`
and exits 1. It does not print the `approvals-line-repeated-member`
name. While the body is already running, the operator door's waiting
list, `/api/ledger` and the agents window still leave that line out and
count it, and so does `verax reconcile --channel card`; reconcile reads
the approvals file only for that channel.

When an open or a ledger load stops and a cleanup step then fails, the
error that stopped the open is the one thrown. Stderr names the cleanup
failure as `verax: cleanup failed <what>: <text>`. This holds on
`finishLoad` (closing the ledger lock), on the memory integrity check
(closing the ledger lock), and on the `createProxy` stop (`stopAlarms`,
then closing the ledger lock). A cleanup throw and a rejected cleanup
promise are both caught. If `stopAlarms` fails, `ledger.close` still
runs. A stop whose cleanup succeeds writes nothing extra to stderr. A
stderr write that throws still yields the open error. A stderr error
that arrives after `write` returns does not replace the open error and
does not end the process; that late failure is shown on `finishLoad`
and on the `createProxy` stop.

What this change does not cover yet: `halt-history.jsonl`,
`alarm-history.jsonl` and `taint-clear.jsonl` are covered in the later
section for those state logs. The ledger lock document, the canary store
and lock, the `message.read` inbox, and the syncs that stop at an
inputs-log error are named there as well. The approval path's loaders
in `reconcile.ts` are covered in the later section for the approval
path.

## Inputs log and the window readers — since 0.14.0

A JSON line in an inputs file that repeats a member name stops
`FileInputsLog.get`, `FileInputsLog.getMatching` and
`FileInputsLog.readIndex`. They throw
`inputs-line-repeated-member:<file>:<line>` before a caller gets a
value. A clean file still reads as today. A repeated name that is
escaped (`\u0072ef`) or nested is the same stop. The report reader
`CheckedInputsLog` still leaves that line out and counts it.

After the ownership checks, `audit.explain` answers that name as a
tool error and the proxy signs it as the ordinary effect. Findings
are not built. `POST /api/contest/{ref}` answers 409 with
`{"error":"inputs-line-repeated-member:<file>:<line>"}`.
When `verax approve` opens the ledger itself, an inputs line that
repeats a member name makes it exit 1 and print
`approve-failed:inputs-line-repeated-member:<file>:<line>` on stderr;
with `--from-script` it writes nothing on stdout. When the ledger is
locked, a command that passes the row and confirmation checks is
queued, prints `approve-queued` and exits 0. The queue then writes a
command that stops on that name to `approval-commands.poison.jsonl`.

The first ownership check of `audit.explain` reads the inputs files
before the call is written. A left-out line makes the owner unnameable.
When a decision for that ref is already in the ledger, the call is a
signed deny, `tenant-mismatch`, and the caller is answered `not-found`.
That answer does not carry the `inputs-line-repeated-member` name. The
tool's later ownership check also answers `not-found` when it reads a
left-out line. That later check runs after the call's `allow` is
written.

`verax explain` leaves that inputs line out, prints `unread-lines: <n>`
and exits 1. It does not print the `inputs-line-repeated-member` name.

In the approval command queue, an inputs read that stops on a repeated
member name writes the command to `approval-commands.poison.jsonl`
with that error and does not apply it. When that poison write succeeds,
a later call still runs. When writing the poison file fails, the drain
stops. The bad line and the commands after it stay in the work file;
those commands are not applied and are not written to the poison file
(`drainApprovalCommands`).

`FileLedger.decisionsWindow` and `FileLedger.effectsWindow` leave a
decision or effect line that repeats a member name out of the window.
They keep their return shape: a decision window still answers
`{ rows, more, piecesTouched }`, and an effect window still answers an
array. `decisionsWindowUnread` and `effectsWindowUnread` return the
same rows with `unread`. A window that seeks by timestamp passes over
such a line. A clean ledger still answers as the earlier window
readers did.

`GET /api/ledger` answers 200. When the window left a line out it sets
`ledgerUnreadLines` to the decision count plus the effect count.
`GET /api/agents` sets `ledgerUnreadLines` to the decision count only.
The field is absent when that count is zero. `unreadLines` stays the
approval count and is separate from `ledgerUnreadLines`.

`GET /api/agents` answers `totals` from 0.14.0: `allowed`, `denied` and
`deferred`, over every decision of the window that was read, also one whose
agent cannot be told, which is on no agent's row. The record that an approval was
taken up decides about no call and is in none of the three.

Each row in `approvals` of the answer to `GET /api/ledger` carries `bound` and, from 0.14.0,
`principalBound`, both set by the body over whatever the row on disk says.
`bound: false` is a row that does not match its signed decision. With
`bound: true` the tool and the arguments match; `principalBound: true` adds
that the agent's name is the one the decision signed, and `false` that the
decision signed no name to hold it to. The answer itself carries
`principalChecked: true`. Without it the body is an older one, which does
not check the name and passes a `principalBound` in the row on as it found
it: do not read the member there. The panel gives such a row no approve
button. `readAtMs`, also from 0.14.0, is the body's clock just before it read
the held rows: `expiresAtMs` is on that clock, not on the reader's. The panel
does not read an answer without it and says that the answer could not be read.

What this change does not cover yet: `halt-history.jsonl`,
`alarm-history.jsonl` and `taint-clear.jsonl` are covered in the next
section. `loadSignedForwardedHashesFromDir`, `loadDecisionRefsFromDir`,
`loadDecisionRequestHashesFromDir` and `loadEffectsFromDir` leave a line
that repeats a member name out.
`loadReconcileLedgerFromDir` already leaves such a line out and counts
it. `approvalDiskBinding` runs separately and throws on such a line in
a decision or inputs file. It does not read
`effects.jsonl`, so a line there that repeats a member name is only
left out.

## Halt history, the revocation list, the taint-clear file and the alarm files — since 0.14.0

A JSON line in `halt-history.jsonl` that repeats a member name is not
copied into a signed control record. The control sync writes
`verax-proxy: halt-history skipped halt-history.jsonl:<line>` on stderr
once for that line. A later clean halt or resume is still copied.
The last control record in the ledger decides whether the switch needs one of
its own: a switch that is still present writes no `via: "file"` halt while that
record is a halt. The body's `lastHalt` passes over that line as well:
`GET /api/halt` still answers `halted` from the switch file, and also for a halt
that this body could not write yet and for a switch that cannot be read. With the
switch in its place, `since` names the newest clean halt line when no clean resume
comes after it; otherwise it is left out.
`historyTail` still hashes the raw newest line, so a signed halt or resume
written right after a left-out line binds that line, which has no
control record; `verax verify` counts that signature as `signed-failed`.
When the sync takes the history-mismatch path first and sets its cursor
to the end of the history, it still writes
`verax-proxy: halt-history skipped halt-history.jsonl:<line>` once for
each left-out line (`syncHaltControl`).

A JSON line in `revoked-jti.jsonl` that repeats a member name, or since
0.14.0 one that has no `jti` with a text in it, is left out of the revoke
sync. The sync writes
`verax-proxy: revoke skipped revoked-jti.jsonl:<line>` on stderr once
for that line. A jti named only on a clean line is still recorded as
`token-revoked`. While any line is left out, the sync writes no
`unrevoke`. The body already refuses every token while such a line is in
the file: a token that verifies gets 401 `revocation-unreadable`, and `/healthz`
answers it as it answers a caller without a token. The
development issuer's `POST /revoke` answers 401 to every bearer with a
non-empty string jti. An escaped repeated `jti` is left out the same
way. After the left-out line is gone, a jti that is no longer in the
file is recorded as `unrevoke`.

An id of more than 256 characters, counted as UTF-16 code units, is refused by the body like any other, but no
`token-revoked` record is written for it. The sync says so once on stderr:
`verax-proxy: revoke not recorded revoked-jti.jsonl:<line>: the id is longer than 256 characters`.

A JSON line in `taint-clear.jsonl` that repeats a member name clears
nothing. The clear sync writes
`verax-proxy: taint-clear skipped taint-clear.jsonl:<line>` on stderr
once for that line. A later clean line still clears the session it
names: by its key, or by a `jti` that one tainted session alone has.

A JSON line in `alarm-history.jsonl` that repeats a member name is not
a delivery. With a webhook configured, the alarm it names is sent again if a
readable envelope for it is still in the outbox or is written again, unless a
readable delivery line names the same `eventId`. Without one nothing is sent,
and the envelope stays in the outbox. An envelope whose document repeats a member name
reads as unreadable and is not sent from that file. With a webhook
configured, `raiseMemoryIntegrityIncident` and `finishClosedPending` can
write a fresh envelope for that `eventId`; `closeIncidentsOnResume` can
write one without a webhook when the keys are present. The sender POSTs
a readable fresh envelope. No test covers these paths for an envelope
that repeats a member name.

What this change does not cover yet: the ledger lock document is still
read with `JSON.parse` in `readLock`. The canary store is still read
with `JSON.parse` in `parseFile`, and the canary lock in `readCanaryLock`.
The `message.read` inbox still parses each line with `JSON.parse`. The
halt sync's `readRecorded`, the revoke sync's `replay`, the operator
removal sync's `replay`, and the session taint rebuild
`loadTaintFromLedger` still read the inputs log through `FileInputsLog`,
which stops at a repeated member name. Stored incident records are still
parsed with `JSON.parse` in `parseStoredIncident`, and model incident
files in `readModelIncidents`. The approval path's loaders
`loadSignedForwardedHashesFromDir`, `loadDecisionRefsFromDir`,
`loadDecisionRequestHashesFromDir` and `loadEffectsFromDir` leave a line
that repeats a member name out. `approvalDiskBinding` runs separately
and throws on such a line in a decision or inputs file. It does not
read `effects.jsonl`.

## Approval path binding, the command drain and queued command ids — since 0.14.0

A decision or inputs line that repeats a member name stops approving. On a
ledger with a state directory, `approvePending` runs that named-error check and
the disk binding on every approval path, including `--from-script`, a queued
command and a direct `approvePending` call. `approvalDiskBinding` reads each
decision file and each inputs file once. Each of those reads is one
`fs.promises.readFile`. The lines of the returned text are walked in batches of
256 KiB of UTF-8, counting the bytes of the text walked, line ends and empty
lines included, and the walk returns to the event loop between batches. A line
longer than a batch is still walked in one step. The processor cost of that walk
still grows with the ledger. A repeated member name anywhere in those files
throws `ledger-line-repeated-member:<file>:<line>` or
`inputs-line-repeated-member:<file>:<line>`. `boundOnDisk` and `heldOnDisk` read
each decision file once and, when a decision names inputs, each inputs file
once, through `signedHoldsFromDir`, which leaves such a line out. So do
`loadDecisionRequestHashesFromDir` and `loadSignedForwardedHashesFromDir`, which
the body no longer calls, and `loadDecisionRefsFromDir` and
`loadEffectsFromDir`, which read synchronously. A list that rests on these
readers still answers. The operator door's waiting list leaves a row unbound by
that left-out line out. `/api/ledger` still lists the approval row and marks it
unbound. The HTTP approval pre-check and `verax approve` at a prompt await
`assertApprovalBindingLines` and `boundOnDisk`. With `--from-script` the command
looks at neither; what applies the approval, the body or the command itself,
checks the files then. After the binding returns, `approvePending` checks halt,
the row and a resolution again. The last check that the row is still pending,
not resolved and not halted, the inputs append and the decision append run
together in one turn of the ledger queue. The allow write reads the deadline
again before it signs. The expired write and the model refusal write do not read
the deadline again: `approvalWriteBlocked` checks halt, the row and a
resolution. A retry that writes `deny`/`expired` looks the hold up again in that
same turn before it appends. When that lookup returns an expired record, the
retry appends no inputs row and no decision record. It still marks a pending
approval row `expired`, and it answers with the bound ref after that update; an
update that fails fails the call. `MemoryLedger` and `FileLedger` have both
`lookupResolvedBy` and `noteResolution`. On a ledger object of another class the
lookup can miss a bound expired record, and a second one is written. That
happens without `lookupResolvedBy` when the two sides use different inputs logs
or when the approver's ref equals the held ref, and with `lookupResolvedBy` but
no `noteResolution` (`lookupHoldResolution`). An allow bound in between does not
stop that expired write. A ledger with no `exclusive` method uses one serial
queue kept per ledger object for those writes (`withResolutionWrite`).

The approval cost was measured on this change as it stood before its
last round, which reorders the ledger's in-memory updates after a
durable write and was not measured again. The measurement used
`packages/proxy/perf/measure.ts` (`VERAX_PROXY_PERF_FILL` 600 and 4800,
default 300 timed rounds and 30 warm-up rounds). The same session
alternated `6449347`, an earlier commit of this change, and the
measured tree, two runs each. `6449347` was measured with the measured
tree's `measure.ts` overlaid. Approve user CPU is the printed `value`, wall median is
`medianMs`, and the largest event loop delay is `eventLoopDelayMaxMs`,
for `memory.put` and the spend approval. Repeat a run by setting
`VERAX_PROXY_PERF_FILL` to 600 or 4800 and running
`node --experimental-strip-types packages/proxy/perf/measure.ts`.
At fill 4800 the largest event loop delay on the measured tree ranged from
18.137 ms to 31.474 ms. Three of those four samples were above 20 ms,
so the 20 ms target is not met. Approve user CPU at fill 4800 was
0.812 times `6449347` for `memory.put` (means 88515 and 108983.5 µs;
two runs per tree: 126353 and 50677 µs on the measured tree, 154530 and
63437 µs on `6449347`) and 0.896 times `6449347` for the spend approval
(means 111458 and 124453 µs; two runs per tree: 121143 and 101773 µs on
the measured tree, 147603 and 101303 µs on `6449347`). Both ratios are
at most 1.1, so that target held on the means of those two runs per tree in one
session, with that spread between runs. The
event-loop test does not measure elapsed time: it asserts that the event
loop turns between two consecutive batches of one binding walk
(`tests/approval-event-loop.test.ts`). The 20 ms figure is
the measured target above, not that assertion.

Before an approval is signed, the decisions and the inputs of every piece of the ledger are
read, as far as these files are there, for a repeated member name anywhere in them stops it.
So it takes longer the more decisions there are. On one Windows machine with Node 24 the
median was 17 ms behind 600 decisions, 98 ms behind 10,000 and 367 ms behind 40,000, and
other calls waited for up to 67 ms meanwhile. A call that is made again after it was
approved and ran reads all effects and all inputs: 125 ms behind 10,000 decisions.

Synchronous work still on the approval path: `FileInputsLog.get`,
`getMatching` and `readIndex` walk the inputs text after `readFile`;
`FileLedger.decisions` walks every decision line after `readFile`;
`FileApprovalsLog.read`, `loadApprovalsFromDir` and
`loadApprovalLinesFromDir` read `approvals.jsonl` with `readFileSync`;
`readDecisionLines` uses `readFileSync`; `loadDecisionRefsFromDir`,
`loadEffectsFromDir` and `loadReconcileLedgerFromDir` still read
synchronously; the binding counts the whole returned text in UTF-8
before the batches; `loadReconcileLedgerFromDir` walks the inputs text a
second time.

The command drain runs only while this `FileLedger` holds the ledger
lock. It claims a work file under a name that carries a digest of the
ledger lock token (`lockOwnerDigest`). A drain file of an earlier
lock holder is taken back. A drain file of this process that is not
being drained is taken back. A drain file in the earlier
`approval-commands.drain-<pid>-<suffix>` form is taken back only when
that process is gone. While it runs, the file is left and
`verax-drain: left <name>` is written on stderr once. Only names the code creates are work
files. A lost lock stops the drain without consuming a command.
Put-back names carry 64 random bits. Before each rename the drain
checks that the target does not exist and draws a new name if it does.
When no free name turns up after repeated draws it stops with
`drain-name-exhausted` (`unusedPath`). Right before the
rename it checks once more. A target that appears between the two
checks stops that rename with `drain-name-exists`. When that happens
on a put-back, the work file keeps its drain name and
`verax-drain: put-back failed <file>: drain-name-exists` is written on
stderr. The code does not use an atomic
no-replace rename. Only the process that holds the ledger lock writes
these names.

`enqueueApprovalCommand` adds an `id` of 32 lowercase hex characters to
a command that has no `id` member. It writes an `id` the caller gives
unchanged. The drain gives a new id of
that form to a queued line that has no `id` member. A present but
invalid id stops the command with `command-id-invalid`. The decision
ref of a queued approval is derived from the id. A command whose id and ref had
their answer is not applied again. When the derived ref is already on record, the
command takes over that record's outcome if its signed inputs resolve the same
pending ref for the same subject and request; otherwise `command-ref-conflict`
stops it. In neither case is there a second record.

When the body has read a queued command and refuses it, stderr says
`verax-drain: <ref> <result>`: `hash-mismatch`, `unknown-ref`, `expired`,
`already-resolved`, `budget-exceeded`, `rule-missing`, `halted` or any other.
The command stands with that result in `approval-commands.applied.jsonl` as
well, unless that file cannot be written, which stderr says too. A command that
fails instead goes to `approval-commands.poison.jsonl`, as above. Up to 0.13.1
nothing said that the approval was not given.

The single read per file covers the disk binding. A command for an
already resolved ref can return before that check. A queued command whose derived ref already
names a record can also return before that check. The drain checks the
lock again after `apply` returns. When that check finds the lock lost,
the drain stops. The command is not written to
`approval-commands.applied.jsonl`. The work file still holds that
command and the commands after it. A later drain that holds the lock
takes the file back. A second application of that queued approval
writes no second record when the record's signed inputs resolve the
same pending ref for the same subject and request.

What this change does not cover yet: the ledger lock document is still
read with `JSON.parse` in `readLock`. The canary store is still read
with `JSON.parse` in `parseFile`, and the canary lock in `readCanaryLock`.
The `message.read` inbox still parses each line with `JSON.parse`. The
halt sync's `readRecorded`, the revoke sync's `replay`, the operator
removal sync's `replay`, and the session taint rebuild
`loadTaintFromLedger` still read the inputs log through `FileInputsLog`,
which stops at a repeated member name. Stored incident records are still
parsed with `JSON.parse` in `parseStoredIncident`, and model incident
files in `readModelIncidents`.

## Update notice — since 0.14.0

A request can leave only with `VERAX_UPDATE_CHECK=1`. The operator door
page asks `GET /api/update` once after sign-in. The panel asks once each time it
opens in a session that is not the demo, so whoever signs out and in again on the
same page asks again. Asks that arrive while a
check is running share its one registry request. Any caller with access
to `GET /api/update` on either listener can ask. Each ask sends a
registry request only when the cache is empty or stale (24 hours after
an answer, 1 hour after a failure), and the first ask after a restart
sends one. The door page names the newer version as text; the panel
links its release notes. Nothing is asked at start or on a timer by the
body. The request carries no token, cookie or install id. Without the
setting the update check makes no request.

The notice is seen on the operator door page (published since 0.6.0;
installs started with `--operator-door`) and on the panel status tab
(in `@verax-ai/body` from 0.14.0, at the panel's own listener). An
install with neither sees no notice. Nothing is installed.

## Explain classic key roles — since 0.14.0

When a usable record key set is resolved and the ledger holds at least
one checkpoint, `explain` checks classic key roles by signature before
calling Cedulon's `audit`: every decision record must verify under a
record key and every checkpoint must verify under the checkpoint key
(`ExplainOpts.checkpointPublicKeyPem` when supplied, otherwise the key
of the first checkpoint row whose carried `publicKeyPem` holds the text
`BEGIN PUBLIC KEY`, usable only when it parses as an Ed25519 public
key). Before verifying any signature in the role check, `explain`
checks `@cedulon/audit`'s bounds (`AUDIT_MAX_RECEIPTS` = 4096 records,
`AUDIT_MAX_SETTLEMENTS` = 4096 effect rows in the ledger list or a
presented extract, `AUDIT_MAX_CHECKPOINTS` = 256 checkpoints): above
any bound it skips the role check (zero role-check signature
verifications) and calls `audit` with the record keys alone so `audit`
answers with `audit-too-large`. The role check is skipped the same way
when the extract carries `effects` that are neither a list nor `null`;
`audit` then checks no signature either (see the audit context below).
Only when every role check passes and
every non-empty line of `checkpoints.jsonl` gave a checkpoint (on both
the signed path and `reportLeftOut`) does `audit` receive the combined
key set in `issuerTrust`; otherwise `audit` receives the record keys
alone, as before. A non-empty checkpoint line that gave no checkpoint
stops the wider set, while the roles of the checkpoints that were read
are still checked and named. It does not change `unreadLines` or the CLI
exit code, unless it repeats a member name: such a line counts in
`unreadLines`, `verax explain` exits 1, and `audit.explain` and the
operator contest stop at it (section *Ledger lines with a repeated member
name*). An object that fails its role and verifies under a
key of the other role produces `classic-key-role-mismatch` (`id`: the
record's nonce or `epoch-<n>`), which makes every ref fail and sets
`trustRoot.issuerMatches` to `false`.

`ExplainTrustRoot` adds `checkpointSource` (`"pinned"`, `"in-ledger"`,
or `"none"`). It states where the checkpoint key was taken from, not
whether the checkpoints agreed or verified under it (it is
`"in-ledger"` also when the key is unusable or a later checkpoint fails
under that key). With `"in-ledger"`, `explain` adds
`checkpoint key taken from the ledger` to the conditions, so the
guarantee is `conditional`; only when the role check passed does that
show the checkpoints agree with each other, and even then nothing shows
who signed them (a writer who can edit the state directory can replace
`checkpoints.jsonl` under a key of their own, as they can already
delete it). With no usable record key set, no checkpoint read, or, when
no checkpoint key is pinned, no carried key holding `BEGIN PUBLIC KEY`,
`checkpointSource` is `"none"` and the call to `audit` is unchanged.

The body's `audit.explain` tool answer includes `trustRoot`, `finding`,
`guarantee` and `warnings` (not `balanced`), and its text is hashed
into that call's `resultHash`. New `audit.explain` answers therefore
differ from earlier ones, including on ledgers with no checkpoint
because `trustRoot` carries `checkpointSource`. Records already written
are untouched.

`explain` attributes each raw finding and warning of Cedulon's `audit`
(and `classic-key-role-mismatch` from the role check) to the explained
ref by classifying its readings from the accepted decision records, all
decision records, the reconciled rows (the presented extract's rows
when an extract is presented, otherwise the ledger's rows) and the
count of findings, rather than matching `id === ref`:

- **By ref or by row:** `duplicate-ref`, `effect-mismatch`,
  `effect-class-mismatch`, `effect-without-decision` and
  `effect-against-refusal` read `id` as the ref: by ref with the
  accepted `allow` records of that ref when at least one exists, else
  by row with no record (`deny` and `defer` records are never counted
  as `allow` records). `extract-scope-mismatch` is read by row for `id`
  when a row of the presented extract carries that ref (also when the
  extract is refused afterwards), and with no ref otherwise.
  `boundary-deferred` with `needs.evidence === "receipts"` reads the
  row's ref the same way; otherwise it is read by nonce over the
  accepted `allow` records with nonce `id` and ref `needs.ref`.
- **By ref or by nonce (`decision-without-effect`):** when the ref `id`
  has more accepted `allow` records than reconciled rows and at least
  one row (`k > m > 0`), one finding with that `id` is read by ref over
  those accepted `allow` records. Any remaining findings with that `id`
  are read by nonce over the accepted `allow` records with nonce `id`
  whose ref has no reconciled row (and when none matches, fail closed
  as the ref `id` and every record with that nonce). Accepted records
  are the records verifying under the pinned record keys (reusing what
  the role check already verified, or verifying once lazily only when a
  finding needs accepted records) and, with no issuer pin, every record
  `coseDecodeRefusalHex` does not refuse.
- **Never about a record:** `checkpoint-total-mismatch`,
  `checkpoint-head-mismatch`, `checkpoint-totals-redacted`,
  `equivocation`, `malformed-prev-checkpoint-hash`,
  `malformed-chain-head-hash`, `retention-before-window-end`,
  `retention-short` and `extract-settlement-mismatch` always receive one
  non-record reading (`ref: null`), whatever records exist, so a record
  whose nonce equals `epoch-0-count` or `extract` is not charged with
  them. Codes that can apply to either a record or a checkpoint
  (`window-coverage`, `issuer-key-mismatch`, `carried-key-mismatch`,
  `classic-key-role-mismatch`) keep their nonce reading. When `audit`
  could not read its input, `explain` gives its finding the same
  non-record reading: it is about the input, also where a record's nonce
  equals its `id` (`input`).
- **By nonce:** every other finding code (`window-coverage`,
  `receipt-chain-break`, `issuer-key-mismatch`, `carried-key-mismatch`,
  `classic-key-role-mismatch`, `duplicate-nonce` and the rest) is read
  by nonce over every decision record carrying nonce `id`, accepted or
  not and of any decision (`deny` and `defer` included); an `id` naming
  no record yields no ref.

`balanced` stays a statement about the explained ref (its record, chain
prefix, bound effect, inputs and issuer trust), not a verdict about the
whole ledger; `verax verify` is the check of the ledger. A checkpoint
that no longer matches the ledger (for example after a decision is
removed, or after a record is appended with a timestamp inside the
checkpoint's window) does not make a ref unbalanced: `verify` allows a
late record appended inside a checkpoint's window, and Cedulon reports
the same checkpoint findings for both cases, so they cannot be told
apart from those findings alone. Instead, `finding.auditContext`
(`{ findings, warnings }`, each entry `{ code, id }` in audit order with
repeats and no `detail`) lists the applicable findings and warnings
whose classifier readings all carry `ref: null`, leaving out the finding
that decides the answer (through `issuerFinding`, or because the audit
could not run, see below), warnings already in `warnings` (`issuer`, `extract`),
and raw `extract-settlement-mismatch`. Findings about another ref's
record are not listed; asking for that ref shows them. No ref can be
asked for a record that carries none, so its findings are listed, with
the fixed id `unnamed-record` in place of the record's nonce. So is any
other finding whose id is not text or names a record of the ledger; the
codes that are never about a record keep the id `audit` gave them. When
both lists are empty `auditContext` is absent. On a balanced answer
with a non-empty `auditContext.findings`, the summary appends
`; N more finding(s) about the ledger`; `auditContext.warnings` (such as
`checkpoint-totals-redacted`) does not add to that count.

Because Cedulon compares a presented extract against every row of the
ledger (so a one-row stored receipt differs from a multi-row ledger by
construction), raw `extract-settlement-mismatch` is neither charged to
the ref nor listed in `auditContext`. In its place `explain` compares
the presented extract against the ledger row(s) of the explained effect
(`x = resultOf ?? ref`) using `DECISION_PROFILE.rowKey`. It reports a
mismatch when: (a) the presented extract is the effect's stored receipt
and none of its rows equals that effect's ledger row (including a
receipt for another ref, a receipt with no rows, or unreadable
non-array `effects`), or (b) the presented extract is the caller's,
carries one or more rows with ref `x`, and a ledger row with ref `x` has
no equal among them, or the ledger holds no row for `x`. The row of a
refused duplicate (`effectClass` `duplicate-effect` with the fixed
refusal hash `verify` asks for) is left out on both sides; the row of a
tool that has that name is not. A caller's extract carrying no row for `x` is not a mismatch here,
and rows for other refs are not judged. A mismatch sets `balanced` to `false`, sets
`finding.code` to `extract-settlement-mismatch` after every existing
code, names `x` in `finding.detail`, and adds one to the finding count.
`audit` still receives all ledger rows in `settlements`, so more than
4096 rows still throw `audit-too-large`.

When `audit` cannot read its input (for example an extract, stored or
presented by the caller, with a row that is `null` or with `effects` that
are neither a list nor `null`, whatever `length` they claim), it checks
no record and no signature. `explain` then never answers `balanced`: `finding.code`
is `presented-object-malformed` and `finding.detail` says that no report
could be computed, unless an earlier code decides (then the detail is
that code's and `auditContext` lists this finding), the finding count
grows by one, and `trustRoot.issuerMatches` is `null` where a pinned
issuer would otherwise read as matching. When `audit` runs but refuses
the extract's body (for example one whose `effects` are missing or
`null`), it compares no row with any record. That is not `balanced` either: `finding.code` is
`settlement-comparison-skipped` unless an earlier code decides, and the
finding count grows by one. The signatures were checked, so
`issuerMatches` keeps its meaning.

For a valid result record, `explain` drops `decision-without-effect`
for the explained ref only when the inputs log it reads (the caller's
`inputsLog`, else the ledger's own) has the document named by the
record's signed `inputsHash` (not a fallback row for the ref) and that
document carries `resultOf`, `resultRecordIsMismatch` is false for the
effect the answer shows, no other row of the call has another result
hash or class (a refused duplicate's row aside, which keeps the hash of
its own attempt), the finding's reading for the explained ref is
`by: "nonce"` for that record (an aggregate finding is never dropped), no other decision
record of any decision carries that nonce, the named call has a row
among the reconciled rows that is not a refused duplicate's, every
decision record of the ledger
verifies under the key it carries and links to the one before it, and
the inputs document of every other record that signs one can be read (a
second record for the same call cannot be ruled out otherwise; a record
that signs one and has no ref counts as unread). One inputs row is
enough here for records that sign the same ref and hash, since the
document is then known; `verify` wants a row for each. A second
record that signs the explained record's own `inputsHash` names the same
call, with or without a row of its own, and the answer is
`result-record-mismatch`. When Cedulon raises no
`decision-without-effect` for the result record (it is a refusal, or
the extract's window leaves it out), there is nothing to exempt, and
another record's missing inputs document does not count against it
here; `verify` reports the missing row. This holds whether the extract is the
stored one or one the caller presents. The earlier unused filter on
`receipt-without-settlement` is removed. `verify` exempts result
records by ref without requiring a unique nonce; `explain` requires a
unique nonce on purpose because a finding keyed only by nonce cannot
tell two records sharing that nonce apart. A finding that fits records
of more than one ref counts against each of them, and its detail adds
that more than one record carries the id.

The allow of an approval nobody used is exempt in the same way: its inputs
document says that its use is recorded, the ledger has no effect row under
its ref, every decision record of the ledger verifies and links to the one
before it, and none of them is the record of that use (section *When an
approval is used*). The rule about the nonce is the same.

When the answer would otherwise be `balanced`, `explain` also checks
the ledger's own effect rows for `x = resultOf ?? ref` (leaving out a
refused duplicate's row, told by its fixed refusal hash), whatever
extract the caller presented:

- **One row:** more than one ledger row for `x` (equal or not) sets
  `balanced` to `false` with `effect-mismatch` and count 1.
- **Bound:** the single row must bind to one `allow` decision for `x`
  whose signature verifies (under a pinned record key, or with no
  readable pin under the key the record carries) via the shared `verifyLedger` predicates (`effectClassBinds`,
  `haltedBindsToSameAllow`, `isThrownEffectClass`,
  `thrownEffectClassBinds`): a non-`third-party` `:threw` row matches
  an `allow` for `x` with non-empty `effectClass` + `:threw` (hash not
  compared); a non-`third-party` `:halted` row matches one `allow` for
  `x` with the row's `effectHash` and non-empty `effectClass` +
  `:halted`; every other row, and every `third-party` row whatever its
  class ends with, matches one `allow` for `x` with both `effectHash`
  and exact `effectClass`. Non-text hash or class never binds, and a
  `deny` never binds. No row for `x` is not a problem here.
- **Stored receipt:** when the row carries a truthy stored receipt,
  `explain` runs the same `DECISION_PROFILE.rowKey` check against it
  even when the caller presented another extract; a mismatch sets
  `balanced` to `false` with `extract-settlement-mismatch` and count 1.

These checks replace a warning code (such as `boundary-deferred`) when
they fire, leave already failing answers unchanged, and add nothing to
`auditContext`. A falsy caller `extract` (`""`, `0`, `false`) is
treated as presented instead of falling back to the stored receipt:
the classic key-role check is skipped (zero role-check verifications)
and `audit` receives an unreadable extract so the answer fails with
`presented-object-malformed` (`issuerMatches: null`, counted once,
unless an earlier code decides first). `undefined` and `null` keep
falling back to the stored receipt, and a falsy stored receipt still
reads as no receipt. `verify` reads every row of class
`duplicate-effect` as a refusal, while `explain` tells a refused
duplicate by the fixed refusal hash; `FileLedger` still keys duplicate
refusal on class name alone, so a real tool named `duplicate-effect`
can accumulate two rows for one allow. Guards: `explain-key-roles`,
`explain-finding-readings`, `explain-audit-context`.

## One signing seam for decision writers — since 0.14.0

Every decision writer — the proxy, operator approvals (allow, model
refusal and expiry), halt/resume control sync, operator passkey removal
sync, revocation sync and session taint clear — now signs decision
records through one seam on the ledger (`signingProfile()` and
`appendDecisionChained`), backed by `sealDecision`. The ledger holds
the record key (`recordSigner`, or `loadRecordSigner` read only after
the ledger lock is taken and the ledger is loaded), and no decision
writer holds that key or calls `inputsLog.append` or
`signDecisionRecord`. Inside the ledger's queue turn, the inputs row is
written in the same turn as its decision record, after the profile,
key, claims and inputs checks pass; an append one of those checks
refuses writes nothing durable. A failure or a crash after the inputs
row can leave a row no record names, which `verify` does not count as a
fault. Inside one `exclusive` turn one append runs at a time: a second begun
before the first has ended, or after the turn is over, is refused and
writes nothing. A host that gives the proxy its own `inputsLog`
answers for keeping the row: `verify` reports a record without one. The
ledger stays classic (Ed25519 and SHA-256) and the files
and line formats on disk do not change.

A program that calls the package directly has to change. `createProxy`
and `approvePending` no longer take `recordSigner`: the ledger takes it
when it is constructed, and `FileLedger` takes `loadRecordSigner`
instead (both together are refused). A ledger without a key opens and
refuses to append a decision. `effectSigner` stays on `createProxy`.

`appendDecision` is gone. `appendDecisionChained` takes the profile
that `signingProfile()` answers, an entry (`ref`, `inputs`,
`inputsHash` and optionally the `inputsLog` to write to) and a
function that is given `prevRecordHash`, `profile` and `notBeforeMs`
and returns unsigned claims. It answers the ref, the record hash and the
profile. `inputsHash` is `profile.digest(inputs)`. The claims carry the
entry's `ref` and `inputsHash`, a `requestHash` and a `policyHash` in
the profile's form, and an `effectHash` in that form or null; anything
else is refused. The ledger sets `prevRecordHash` itself.

A program with its own `Ledger` has to add `signingProfile()` and this
`appendDecisionChained`: refuse a profile that is no longer the
ledger's, sign the record, write its inputs row and then the record. If
it has `exclusive`, the writer it hands out needs both methods. A
host's own `inputsLog.append` now runs inside the ledger's queue turn
and is given the inputs hash as a third argument. Waiting there for
another turn of the same ledger never ends, and an append through the
writer of the current turn is refused. `verify` reads the inputs files
in the ledger's directory, so a host's own log has to put the rows
there. `FileLedger.noteInputs` takes the inputs hash as a third
argument. Guard:
`signing-seam`, `ledger-close`, `approve-cli`, `signing-coverage`.

## Memory commit and head hash schema — since 0.14.0

The memory store reader accepts `v: 2` commits and heads carrying `hashSchema`
`2` (SHA-256) or `3` (SHA-512), alongside `v: 1` payloads (which mean schema
`2`). Each commit links to the previous payload under its own signed schema.
When an indexed object is read, its version hash is verified under the schema
of its commit. A verified head names its commit under the head's own schema,
and `memoryHead()` returns that signed `lastHash`. `v: 2` commit lines and
heads with a repeated member name are refused by the same open-time check as
`v: 1` files.

No released writer produces `v: 2` commits or heads: `memory.put`, catch-up
heads, and `verax memory rehead` continue to write `v: 1` payloads using
SHA-256. Guard: `memory-hash-schema`.

## Historical record

The entries below are dated and kept as written. "this commit" in a
heading means the commit that added that phase. Where an entry
contradicts the matrix above, the matrix is the current statement.

## Phase 0 — workspace skeleton

The tree carries a workspace skeleton: three package stubs
(`@verax-ai/proxy`, `@verax-ai/body`, `@verax-ai/panel`), CRLF and claim
guards, typecheck, and CI workflows that run `npm test` as a non-root
user on Ubuntu and as a smaller claim on Windows.

Nothing in those packages runs. There is no proxy, no MCP listener, no
panel, no signed record, and no ledger. Unproven until a later commit
adds a call path and a test that exercises it.

Known gap: the skeleton cannot refuse a tool call, because no gate
exists yet.

## Phase 1 — proxy (this commit)

The tree carries `@verax-ai/proxy`: a fail-closed policy, a signed
decision record on every call, an effect row on allow (including a
throw), and a file/memory ledger. `defer` is a Cedulon decision kind
and is never produced; there is no approval queue.

Known gaps:

- all witnesses are self in phase 1; reconciliation is conditional by
  construction
- explain does not call `signCheckpoint` itself. `verax witness`
  writes a durable signed checkpoint to `checkpoints.jsonl`. Without
  that file, window-coverage stays notApplicable and balanced ignores
  that code. With a covering checkpoint the finding is evaluated.
- a successful allow hashes what the proxy dispatched
  (`{ tool, arguments }`); whether the tool did that is the witness's
  job (phase 4), not the tool's self-report. The ToolResult hash lives
  as `resultHash` on the Verax ledger line, not on Cedulon's EffectRow
- an allow whose inner throws still writes a row (`<tool>:threw`); the
  effect hash is `sha256({ tool, arguments, threw: true })`, so
  `effect-mismatch` is intentional, not silent
- ledger backends: file (phase 1); obsigna daemon planned, not wired.
  One FileLedger per directory: a second instance throws
  `ledger-locked:<pid>` (dead holder: `ledger-locked-stale:<pid>`).
  The directory lock is not a distributed lock: a lock is never taken
  over automatically; an operator removes a dead lock with
  `verax unlock`. A multi-process ledger belongs to the phase 4
  witness process. Operator unlock is recorded in unlocks.jsonl, not signed.
  Token checks on append/close are best effort; single writer by construction.
  `close()` drops the lock; the body calls it on SIGINT/SIGTERM.
  The `unlink-failed` unlocks.jsonl row is written when unlinkSync
  throws.
- record and effect keys live in the same process; independence is a
  declaration, not a separate witness
- downstream third-party effect rows bind by a reader-pinned signature and
  matching decision ref/effectHash; the receipt covers the exact effect row,
  not resultHash. Party independence remains an explicit deployment statement.
  A one-row receipt states no audit window or path, so it cannot show that
  no call is missing; `explain` stays conditional and names both.
- duplicate-effect retry and late-event semantics are not designed
- reconciliation has no time limit: `verax reconcile` takes the window it is given, and nothing marks a decision as overdue when no effect row has arrived
- no-bypass: export map only in this commit; CI scan + runtime
  registry land with the body; compiled-JS and foreign-binding paths
  are not covered
- payload encryption not designed; ledger-piece and evidence-copy
  keep/move/drop designed in `docs/design/ledger-rotation.md`, not
  implemented
- `spend` / `pay` are denied as `spend-not-wired`

## Phase 1 — body (this commit)

The tree carries `@verax-ai/body`: Streamable HTTP on Node `http`, a
resource-server Bearer check (`jose`, ES256/EdDSA), four tools, and
`verax doctor`. A missing issuer/jwks/audience pair exits 78 without
`listen`. Unauthenticated calls increment `metrics.json` and do not
write a decision record.

Known gaps:

- field names not yet aligned with Tugra
- no-bypass: CI scan + runtime registry; compiled-JS and foreign-binding
  paths are not covered
- the development issuer is not a production authorization server. It
  now serves local `GET /authorize` (PKCE S256) and `POST /token`.
  `NODE_ENV=production` still exits. It listens on
  `VERAX_DEV_ISSUER_PORT` (default 8790)
- payload encryption not designed; ledger-piece and evidence-copy
  keep/move/drop designed in `docs/design/ledger-rotation.md`, not
  implemented
- memory items are not bound to the decision that read them (question 3
  is "not tracked yet")
- company effect is not connected (Talamus, question 4)
- GET /api/ledger and POST /api/contest/{ref} are HTTP, not MCP (they
  land with the panel)
- MCP is stateless (`sessionIdGenerator` unset). GET /mcp returns 405
  so the SDK client does not wait on a standalone SSE stream

## Phase 1 — panel (this commit)

The tree carries a 2D account-for rail: six golden actions, five
English questions, and a Contest button that re-runs `explain`. The
Vite proxy put `VERAX_DEV_TOKEN` onto `/api` then, so that the token did not
reach the browser; it no longer adds a token to any request.

Known gaps:

- questions 3 and 4 are explicit holes (`not tracked yet`, `not
  connected`); there is no invented green
- PKCE for the panel is not built
- GET /api/ledger and POST /api/contest/{ref} are HTTP, not MCP
- contest re-audits the whole ledger; no window bound (phase 4)
- the rail screenshot is a schematic PNG, not a live capture
- no React Three Fiber in the account-for rail commit

## Phase 2 — presence (removed)

Phase 2 added a textured full-body figure, a `Points` field on top of
it, an eight-state machine, adaptive draw-range quality, and a static
body-map page. None of it is in the tree any more: the figure, its
point cloud, the model scripts and the body-map page were removed, and
no screen draws a figure. The source GLB was never in git.

Known gaps that still apply:

- the panel has no frame-time gate since the galaxy was removed (16 Sep
  2026); `proxy-perf` times the body and, with no baseline recorded yet,
  prints its numbers without failing (`packages/proxy/perf/README.md`)
- without `verax witness`, or a tool whose result comes with a signed receipt,
  every effect is `self`; reconciliation stays conditional

## Galaxy (removed)

The panel drew a three.js galaxy from the ledger and the roster document:
planets for tenants, stars for records, agents on edges, a closed-sphere
opening, `?focus=` addresses into it, and a `panel-perf` workflow that
measured its frame times. On 16 September 2026 it was removed: `packages/galaxy`,
`apps/panel/src/galaxy`, `apps/panel/perf`, the workflow and their tests are
gone, and the panel carries no three.js. What the galaxy stated is still
stated in words: the roster's groups and agents are listed on the status
rail, and one sentence there counts how many roster agents have a decision in
the ledger. `@verax-ai/inventory` stays, because the body serves the roster.
The one threshold checker both perf jobs shared moved to
`packages/proxy/perf/check-baseline.mjs`.

## Evidence honesty (this commit)

Each line is what the tree carries, then what stays open.

- G1 — Panel: carries loading, error, empty, and stale as four states, a refresh control, a failed poll that keeps the last good rail, and `/healthz` counts that require `verax:audit`; unproven until a hosted panel is watched against a live body.
- G2 — Policy: carries a snapshot file per `policyHash` and the rail resolves the rule sentence from that hash; unproven until a second policy version is opened over an old decision in production.
- G3 — Explain: carries Cedulon `guarantee`, general `warnings`, and trust-root pin state (source `env` / `own-key` / none), and the summary never says `balanced` alone; pin defaults to the body's own record key; that proves the file, not an external root; unproven until a production pin (`VERAX_RECORD_PUBKEY_PIN`) is set and a foreign key is contested.
- G4 — Inputs: carries a `DecisionInputs` document (principal + declared memory versions) bound by `inputsHash`, including deny; unproven until brains declare `_inputs` on every call (optional unless `policy.requireInputs` is `true`).
- G5 — Effects: carries a one-row Cedulon `SignedEffectExtract` receipt at call time and a COSE Sign1 attestation over `{ ref, effectHash, witnessClass, resultHash }`; unproven until a witness other than `self` signs the row.
- G6 — Ledger I/O: carries a cached chain tail, an in-memory effect-ref index, and `fsync` after each append; unproven until a crash-restart drill on the production disk.
- G7 — Ledger rotation: carries a piece list, chain handoff across a close, a persistent ref index (appended without fsync, rebuilt from the pieces when it falls short), and lifetime `/healthz` counts (manifest + active). `loadCaches` parses the active piece plus `index.jsonl`. Measured 17 Sep 2026 on the `packages/body/perf` probe: boot 3.1 s / 629 MB on one 100k piece (2.8 s / 979 MB before), 1.9 s / 518 MB on two closed 100k pieces, 2.6 s with 50k rows open; the last-day window costs the day's rows across pieces. A window that starts inside a piece seeks its upper edge by timestamp instead of walking the piece from its end (a 24-hour window centred on the first close of a 200k ledger: 1.6 s before, 0.5 s for 5,000 rows after, the same as a last-day window of that size), and `/api/ledger` answers at most 5,000 rows (1,000 when no limit is asked). evidence-copy keep/move/drop stays designed in `docs/design/ledger-rotation.md` and is not applied. Unproven until a close happens on a live body and the witness checkpoint it requests is read back.
- G8 — Fleet view: designed in `docs/design/fleet.md`, not implemented. The panel reads one body. A central single ledger is out of scope. Operator decision taken 17 Sep 2026: the panel reads several bodies directly plus checkpoints collected at a place the operator holds; a read-only collector is not the default. Unproven until two live bodies are listed on one operator session.
- F2 — Explain: carries every general Cedulon warning as a named condition; unproven until a production deny is read and the summary is not `conditional: conditional`.
- F3 — Inputs: carries `inputs-document-missing` when `claims.inputsHash` is on the record and the document is not on disk; unproven until a crash leaves a decision without `inputs.jsonl`.
- F4 — Trust root: carries `source` (`env` / `own-key` / none) and names an own-key pin; unproven until an external pin is set in production.
- F6 — Explain: carries the call-time row receipt; no window extract is signed at audit time; unproven until a production contest is compared to the call-time receipt.
- F7 — Inputs I/O: carries `fsync` on the inputs document before the decision lands; unproven until the same crash-restart drill as G6.
- F8 — Healthz: carries `ok` only for an unauthenticated probe or a token without `verax:audit`; ledger counts require `verax:audit`; an audit token also names `heartbeat` (from `heartbeat.json`, or null) and `witness` (last `witness-status.jsonl` class, or null). Unproven until an unauthenticated probe is watched on a hosted body.
- P4 — Reconcile: carries a channel-export matcher (`reconcile`) that names ghost / unsent / outOfScope without calling Cedulon `audit()`. `outOfScope` is only rows outside an explicit `--window-start/--window-end`; without a window the scope is the channel min/max and unmatched in-window rows are ghost (`nearestEffectDtMs`). CLI writes `/reconcile-report.json`. Unproven until a live Sent export is compared to a production ledger.
- P1 — Observatory: carries four tabs (overview, records, black box, status; default overview; `?tab=` names one, and a name the panel no longer has opens the overview), a detail pane with evidence scope, a timeline, demo data keyed by `loadPolicy(document).hash` plus golden `inputs.jsonl` (no `.rule-missing` on the sample), receipt/attestation read from the effect, network error stays `error` (the sample has a page of its own and never takes the place of the records), TR/EN copy (`?lang=en`), and on the status rail the roster the body serves from `/api/inventory`: its groups and agents as declared, and one sentence counting how many roster agents have a decision in the ledger (the intersection of roster ids and the brains the ledger names; `stale` past 24 h; "not bound" when the body serves none, and the sample scenario says it shows no inventory rather than claiming that). The galaxy, its `?focus=` addresses and `panel-perf` were removed on 16 Sep 2026. Layout shots cover 4 viewports × 4 tabs. Unproven until a hosted panel is watched against a live body.
- P2 — Desktop: not released. `verax desktop` exits 64 with `desktop-not-released` and starts nothing; the launcher below stays under test (through `tests/desktop-entry.ts`) until it is released. The launcher runs (dev issuer → body → `vite preview` with token on env only → Edge/Chrome `--app=` with `--user-data-dir=<state>/browser-profile`, `--no-first-run`, `--no-default-browser-check`). A browser that exits within 3 s is `desktop-browser-exited-early` (exit 1). Window close kills the process tree (`taskkill /T` / POSIX group). When `<state>/ledger.lock` is held by a live process, the lock names `--body-port`, and that pid is the listener on 127.0.0.1 at that port, 0.4.0 does not join that body: exit 1, stderr `desktop-body-running:<bodyPort>`, and nothing is started. Use the panel of the desktop that started that body, or stop the body first. `verax unlock` is for a dead lock only. Any other live lock is `desktop-body-locked:<pid>:<port or unknown>` (exit 1) with nothing started; a lock with no port is that stop until the body is started again. A dead lock is left to `verax unlock`. `src/desktop.ts` is the only body file allowed to name `child_process`; it is still scanned for `import(`, `require(`, `eval`, and `tools/` imports. The CLI test builds `apps/panel/dist` when it is missing (D3). This machine (6 Sep 2026): Edge already open; `verax desktop` stayed up 20.0 s; ports closed 2.1 s after the isolated profile window closed. This machine (16 Sep 2026), before 0.4.0 stopped joining a running body: the logon body held the lock (pid 8748, 8787); `verax desktop` reported `attached=1` in 3 s, the panel on 5173 read 10 decisions from that ledger through the running issuer, and closing the window left the body answering. That join is not in 0.4.0. The browser is opened at `http://localhost:<panelPort>` and the issuer it is sent to is `http://localhost:<issuerPort>` (`VERAX_RP_ID=localhost`; the passkey ceremony runs on that issuer). Sockets, readiness lines, and `/healthz` stay on 127.0.0.1, and the panel proxy targets `http://127.0.0.1:<bodyPort>`. Still unproven on a host that has never run the profile path.

- S1 — Approvals: carries `defer` on `mode: "approve"`, `<stateDir>/approvals.jsonl` (rule sentence + inputs summary + amount/payee), `verax approve` (CLI only; queues when the ledger is locked; drain renames `approval-commands.jsonl` before apply), a panel pending list with no approve control, an explain `pair` (defer + resolution via `approver.resolves` / snapshot `allowRef`, not `prevRecordHash`), lazy `expired`, and `_ref` idempotency (`ref-reuse` / `ref-invalid` under a new nonce; retry uses that defer's resolution only). Approved `allow` uses `effectDescriptor` for `effectHash`. Carries an admission lock and an in-flight registry: one allow per limit window, one execution per ref, one approval per request, current policy re-evaluated on retry; an allow with no effect and no in-flight row is `deny outcome-unknown` rather than a second run. On the approved path an allow means the operator said yes, not that the tool ran, so the run is gated by a durable start mark instead; measured under a restart mid-run (`crash-between-allow-and-effect`).
- S2 — Spend: carries `spend` (cap / payee / daily / currency → always `defer`), authorize-once on retry (`spend-reauth-required`), card CSV reconcile (`matched` / `ghost` / `authorizedUnpaid`); the body does not move money. On 6 September 2026 a live card charge of 10.00 TRY, made by hand on an advertising platform after the rail deferred and an operator approved it, was reconciled against that ledger: one statement row, one spend effect, `matched 1 · ghost 0 · authorizedUnpaid 0 · mismatch 0`. Two limits of that run remain part of the claim, now narrowed only where the tree actually narrowed them. A card date with a time (`DD.MM.YYYY HH:MM` or `YYYY-MM-DD HH:MM`) uses a two-minute window and the report marks that row `datePrecision: "minute"` — but only when the run names the statement's UTC offset (`--tz-offset 180` for Istanbul), because a statement prints local wall-clock time and names no zone. Without that offset the printed time is not trusted: the row stays `datePrecision: "day"` on the three-day card window, as does a date-only row. The 6 September statement was date-only, so that run is still the wide window. When a spend rule carries optional `descriptors` and the statement has no `verax:` ref, a configured stamp must hit or the row is ghost `descriptor-mismatch`; stamps are not guessed. That 6 September row had no descriptors on the policy, so the weak amount/currency/class path still carried it. Still unproven for a statement holding several rows of the same amount, for a payee that carries the reference through, for a timed statement row in production, and for a settled rather than pending row. `spend-not-wired` remains for `pay` and for `spend` when no spend rule is present (policy fixtures replace the hard deny).
- S3 — Bounds: carries priced-row reconcile refuse (`amount-unknown` when one side is priced and the other is not), host allow-list egress (`egress-blocked` / `egress-host-missing`; `message.send` `to` must contain `@` or the host is missing), a no-network `message.send` outbox stub, rate/daily counters (only `allow` and `defer` increment; unreadable counts fail closed; taken under the admission lock so parallel calls see the updated count), `ledger-disk-low` (HTTP 507 when the deny cannot append, counted as `disk_deny_unrecorded` if that file can be written), `verax halt` (`deny halted`, still signed), and `jti` revoke (401, no decision record). A ledger with no `.dir` (MemoryLedger) leaves halt and disk limits inactive; `createProxy` writes a warning. The suite now also locks halt-before-disk when both fire. Spend approval re-checks `spend.dailyMaxMinor` against today's approved total (`budget-exceeded` keeps the snapshot pending). Carries an admission lock and an in-flight registry: one allow per limit window, one execution per ref, one approval per request, current policy re-evaluated on retry. Measured under a crash between the record and the effect: a body that restarts mid-run finds the durable start mark and answers `outcome-unknown` instead of running an approved call twice (`crash-between-allow-and-effect`). It cannot tell that run from one that crashed before the tool did anything, so an approved call can end up never running.
- S4 — Tenant: carries a tenant key of SHA-256(`{ iss, sub }` plus `tenant` / `org` when present; not `aud`), memory and inbox under `tenants/<tenantKey>/`, signed `deny tenant-mismatch` (no body) when `memory.get` names another tenant's id and this tenant has no file of its own, a `verax doctor` warning on legacy flat `memory/` (reads do not merge it), and a per-tenant `_ref` namespace so one tenant cannot close another's key. The ledger, the approvals snapshot and the resolution index key on `<tenantKey>:<_ref>`; the brain is answered with the raw `_ref` it sent, so its retry carries the same key back. `verax approve` accepts a raw `_ref` when exactly one pending row ends with `:<_ref>`; two hits list the candidates and exit `ambiguous-ref`. `audit.explain` (the brain tool only) denies another tenant's ref with a signed `tenant-mismatch` row and no record body; the operator `explain()` / panel contest path is unchanged. A missing memory id is still answered `not-found` over its allow row. Another tenant's id writes `deny tenant-mismatch` and is spoken as the `not-found` family (`spokenReason`, one table); the recorded code is never rewritten. The operator `explain()` / panel contest path still shows the full reason. The brain still owns both records and can tell them apart through `audit.explain`. Card reconcile reads descriptors from the newest `policies/<hash>.json` snapshot and names that hash on `report.scope.policyHash`. Two subjects on one issuer were driven over HTTP against one body: the second read the first's id and got a signed `deny tenant-mismatch` with no body. Unproven until two live customers share one body.
- S5 — Session: carries local PKCE and an operator scope on the audit doors: `GET /api/ledger` and `POST /api/contest/{ref}` hand out every tenant's decisions, the inputs documents that name their principals and the approval snapshots that carry spend arguments, so they now require `verax:audit`, which a brain token does not hold (the development issuer mints one token for both roles and does hold it). Unproven until a production authorization server is pinned in PRM. The panel holds the access token in memory (not `localStorage`, not the bundle) and refuses a code that comes back without the `state` that tab sent. A refresh runs `authorize` again. Vite adds no token to a request: one that arrives without an Authorization header leaves without it.
- S6 — Spoken reason: `spokenReason` maps `tenant-mismatch` to `not-found` on the brain-facing string only. `memory.get` and `audit.explain` therefore answer another tenant's id/ref and a missing id/ref with the same `not-found` family; the ledger row stays `deny`/`tenant-mismatch` vs `allow`. Operator `explain()` and `/api/*` are unmasked. A brain that explains the two records it owns can still tell them apart. `/healthz` counts now require `verax:audit` (a brain `verax:read` token is `{ ok: true }` only). The development issuer refuses an unlisted `redirect_uri` and caps `codes` at 100. Unproven until two live customers share one body.
- S7 — Inputs required: carries optional `policy.requireInputs` on the document root (`version: 1` stays). When it is `true`, a call with no `_inputs` key is a signed `deny inputs-required` (`effectHash: null`, no body). An empty array is a declaration and is not that deny. A broken declaration stays `input-invalid`. `inputs-required` is not masked. `DecisionInputRow` still names `validFromMs` / `validUntilMs`; optional `source` is additive. The panel reads `authorization_servers` from resource metadata before a session; an unreadable document is a visible rail error (last-resort issuer named, no silent redirect). `verax doctor` warns when the panel port is off the issuer redirect allow-list, when the panel last-resort issuer differs from `VERAX_ISSUER`, or when the development token scope lacks `verax:audit`. Doctor only reports. Unproven until brains declare `_inputs` on every production call.

## Phase 4 — independent witness (this commit)

`verax witness <stateDir>` is a second process. It holds
`keys/witness.private.pem`, which signs checkpoints, and (since 0.14.0,
decision profile -04 A.2) `keys/witness-extract.private.pem`, which signs
each effect row it answers over loopback HTTP; before that one key signed both.
The body never loads either file (`loadOrCreateSigners` still only has
record + effect). An answer that holds the receipt and the attestation, under the
key the witness announced, gives `witnessClass: "same-org"` and a
`witness-status.jsonl` `signed` row. An unreachable witness, or an answer without
them, leaves the class `self` and records `self-fallback` / `unreachable`; an
answer under another key records `self-fallback` / `witness-key-mismatch`. That is
not a third-party witness. The same process signs a durable checkpoint
onto `checkpoints.jsonl`; `explain` then evaluates window-coverage
instead of listing it as notApplicable. FileLedger also appends each
decision/effect line to `evidence-copy/` and writes `heartbeat.json`
(when, by which process, since when it runs, and the numbers of the last decision
and the last effect). `verax doctor` is the speaker: a stale
heartbeat is `heartbeat` / silent; a copy that is short, corrupt or, since
0.14.0, says something else is `evidence-copy`. Doctor reads the pieces before the copy
and the index and once more after them. When it finds a fault while a body holds the lock
or has changed the files meanwhile, it looks again for up to two seconds. That
is enough for a row that is being written, which up to 0.13.1 it could name as a source
that is shorter than its copy, and for a body that starts or stops at that moment. A body
that stands still for longer between a row and its copy is named. Since 0.14.0 it
also names a closed piece that has not as many effects as the manifest says, and an index
that names decisions when the pieces hold none. The panel is a session UI and is not
watching this.
A body that ended between a row and its copy leaves the copy short. Since
0.14.0 the lines that a copy lacks are added when the ledger is opened again, and
stderr says so. Up to 0.13.1 the next rows went behind such a gap, and it stayed;
the first start of 0.14.0 fills it. Lines are added only when nothing that the
copy says is lost by that: each of its rows stands in the piece's file, in the same
order. For a closed piece that file must also have at least as many lines as the piece
was closed with, and the copy must still be there. One that is as long as its file is not
read: it was synced before the piece closed. Up to 0.13.1 it was not, and a power cut
could leave zeros in it, which `verax doctor` names. What stands in the copy and is no row,
such as a last line that was never finished, goes to `<file>.torn` beside it first. A copy
that cannot be read does not keep the body from starting, nor does one of a closed piece
that cannot be completed; stderr names it.
Any other copy gets no line, and `verax doctor` names it. One that is longer than
its source, or holds a line that the source does not, is evidence. Keep it: move it
away while the body is stopped, and the next start makes the copy of the open piece
again.
Seven pilot drills live in `tests/pilot-drills.test.ts` (stolen token,
hostile tool, cross-tenant record, repeated `_ref`, tampered memory,
full disk, silenced copy). They are tests, not a live body.

Remaining gaps, still open:

- `_inputs` is optional unless `policy.requireInputs` is `true`; without that flag a call with no declaration still stores `inputs: []`. The flag is off on the default policy. Production brains have not been required to declare yet.
- ledger rotation carries pieces and a ref index (`docs/design/ledger-rotation.md`); `/api/ledger` gives at most 5,000 decisions a request, with their effects and the held approvals beside them, so a reader that wants more pages back with `before`; `inputs.jsonl` rows carry no stamp, so the inputs of a past window are still read from the end of the piece. A multi-body panel stays designed (`docs/design/fleet.md`) and is not implemented
- a FileLedger effect is `same-org` only when `verax witness` signed it
  in another process, and `third-party` only when the tool's result came with
  a receipt for that effect, which is stored as it came: its signature is held
  to a key when `verax verify` gets `--third-party-key`. Without either the class
  is `self`, and `witness-status.jsonl` records the fallback; when that note
  cannot be written, stderr says so. MemoryLedger tests and the body effect key
  remain `self`. `verax witness` is not a third-party witness.
- Cedulon's `EffectRow` still cannot hold `resultHash`; the attestation does
- a brain can still tell a cross-tenant miss from a missing id by explaining the two records it owns (`deny`/`tenant-mismatch` vs `allow`). The spoken answers on those two calls are now the same `not-found` family; that hop is the accepted remaining limit, not a claim that the oracle is closed
- the development issuer is still not a production authorization server; `NODE_ENV=production` still exits. `/authorize` now refuses a `redirect_uri` outside `VERAX_DEV_REDIRECT_URIS` (default `http://127.0.0.1:5173/` and `http://127.0.0.1:4173/`) with `400 invalid_request`, and the in-memory `codes` map is capped at 100 (expired rows drop first, then the oldest)
- the development panel reads `authorization_servers` from `/.well-known/oauth-protected-resource` before it starts a session; the panel that the body itself serves signs in with a passkey and reads no such document. When the development panel cannot read it, its session does not redirect: the rail shows `resource metadata unreachable` and names the last-resort issuer (`VITE_VERAX_ISSUER`, else `http://127.0.0.1:8790`). Vite proxies `/.well-known`. The desktop launcher (not released) opens `http://localhost:<panelPort>`, names the issuer `http://localhost:<issuerPort>`, and passes that panel origin on the issuer allow-list when it starts the issuer. 0.4.0 does not join a running body (`desktop-body-running:<bodyPort>`). `verax doctor` still names a panel origin that is off the issuer allow-list
- a JWT-less fixture principal keeps the raw `_ref` as `claims.ref` so S1 tests stay pinned; production tokens always carry `iss` and are prefixed

## Downstream MCP on the served path (0.1.3)

`VERAX_DOWNSTREAM` is a path to a JSON document: one stdio child server, or
an array of them, each `{ prefix, command, args?, cwd?, env?, timeoutMs? }`.
It is a path and not the JSON itself because the document may name a key in
`env`, and that key belongs in a file the operator controls rather than in
the environment of the body. Unset means no downstream and the door is
exactly what it was: the six built-in tools.

`listen()` attaches every named child before it binds, passes their tools to
`createBodyServices({ extraTools })` so the names enter the private registry
Map, publishes them on HTTP `tools/list` as `prefix.childName` with the
child's own description and input schema, and closes the children when the
server closes. A child the document names but cannot open throws
`downstream-attach-failed:<prefix>:<detail>` and the body does not come up:
a body serving six tools while its operator wrote seven is answering for a
gate it does not have.

A forwarded call is an ordinary call. It passes the same policy gate under
the prefixed name — an exact rule, no wildcard — leaves the same signed
decision, and on allow writes the same effect row with `effectClass` set to
that name and `resultHash` over the child's answer. Without a rule it is
`denied:no-rule:<ref>` and the child is never called. The default policy is
unchanged, so a fresh body forwards nothing until the operator writes the
rule. The panel is unchanged.

The attach starts the child through the SDK stdio transport; that source
does not write the `child_process` name, so the no-bypass scan names the SDK
stdio client transport instead, and only `src/downstream.ts` may import it
(`src/desktop.ts` remains the file that may name `child_process`). Operator
decisions of 17 Sep 2026 are on the design note (connection document,
exact-match namespace, `resultHash` only).

**Driven against a live Conarium (19 September 2026).** A body was started
with `{ "prefix": "conarium", "url": "<Conarium's public demo /mcp>" }` and
answered `tools/list` with ten tools: its own six plus `conarium.list_tables`,
`conarium.describe_table`, `conarium.query` and `conarium.search`. A policy
naming only `conarium.list_tables` was written. That call returned Conarium's
own answer and left `allow conarium.list_tables` on the ledger with an effect
row whose `resultHash` covers it; `conarium.query`, which the policy does not
name, was refused `denied:no-rule:<ref>` and the child was never called. No
Conarium code is in this repository and Conarium kept its own server.

**Not done.** The child's tool list is read once, at attach: a child that
gains or loses a tool while the body runs is not noticed, and a child cannot
be attached after start. The stdio path cannot reach the local Conarium,
which holds a single-writer audit lock a spawned copy would collide with —
that is why the HTTP transport, not the stdio one, carried the first real
attach. Nothing here has run against a live Tugra.
