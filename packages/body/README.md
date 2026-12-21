# @verax-ai/body

The body an agent asks before it acts. An MCP server that puts every tool
call through a policy gate, writes a signed decision record before anything
runs, and keeps that ledger on the machine it runs on. A refusal is recorded
the same way as an approval.

Part of [Verax](https://github.com/verax-ai/verax) by
[VERAX Teknoloji](https://verax-ai.com). What the code carries and what stays
unproven is stated in
[`docs/STATUS.md`](https://github.com/verax-ai/verax/blob/main/docs/STATUS.md);
nothing here is a claim beyond that file.

## Install

```sh
npm install -g @verax-ai/body
verax --help
```

Node 22.6 or newer. `@verax-ai/proxy` and `@verax-ai/inventory` install with it.

## Configure

The body opens only when its authorization is configured; there is no default
token. It speaks MCP over Streamable HTTP at `/mcp` and refuses a call whose
Bearer token the configured issuer did not sign.

| Variable | Required | Meaning |
| --- | --- | --- |
| `VERAX_ISSUER` | yes | Issuer the agent's token must carry. |
| `VERAX_JWKS_URL` | one of | Where the body fetches the keys that verify that token. Set this or `VERAX_JWKS_FILE`, not both. |
| `VERAX_JWKS_FILE` | one of | Path to a JWKS JSON file read once at start, instead of fetching `VERAX_JWKS_URL`. Accepted only with a loopback bind. |
| `VERAX_INSTALLED` | no | `1` when `verax install` wrote `verax.env`. A body without a JWKS file refuses the HTTP credential check; a body with a JWKS file refuses when this is `1`. Absent, a JWKS file is local mode and that check only warns. |
| `VERAX_AUDIENCE` | yes | Audience the token must name, so a token minted for something else is refused. Use the MCP URL, for example `https://verax.example/mcp`: a 401 then names the resource metadata a client reads to find the issuer. Any other string works for tokens, but the 401 carries a plain `Bearer` challenge and `verax doctor` warns. |
| `VERAX_STATE_DIR` | yes | Directory the ledger, keys and approvals live in. It stays on this machine. |
| `VERAX_POLICY_FILE` | yes | Policy the gate applies. `@verax-ai/proxy` ships `policy/default.json`, which denies what it does not name. |
| `VERAX_BIND` | no | `host:port` to listen on. Default `127.0.0.1:8787`; anything but loopback needs `VERAX_TLS_TERMINATED=1`. |
| `VERAX_INVENTORY_FILE` | no | Roster document the body serves. The format is `@verax-ai/inventory`. |
| `VERAX_UPDATE_CHECK` | no | `1` (spaces around it are allowed) turns the update check on. Any other value, or none, leaves it off. A request can leave only with `VERAX_UPDATE_CHECK=1`. The operator door page asks `GET /api/update` once after sign-in. The panel asks once per page load in a session that is not the demo. Asks that arrive while a check is running share its one registry request. Any caller with access to `GET /api/update` on either listener can ask: the main listener needs a session with `verax:audit`, and the operator door needs an enrolled operator's session. Each ask sends a registry request only when the cache is empty or stale (24 hours after an answer, 1 hour after a failure), and the first ask after a restart sends one. The request is `GET` of the registry dist-tags for `@verax-ai/body`, carries no token, cookie or install id, and follows no redirect. The door page names the newer version as text; the panel links its release notes. Nothing is asked at start or on a timer by the body. While the setting is off the update check makes no request. An install with neither the door page nor the panel sees no notice. Nothing is installed. |
| `VERAX_DOWNSTREAM` | no | Path to a JSON document naming MCP servers to put behind this gate: one `{ prefix, command?, args?, cwd?, env?, url?, headers?, timeoutMs?, trust?, unauthenticated? }` or an array of them. Each child names exactly one way in — `command` to spawn it over stdio, or `url` to reach one already running over Streamable HTTP. An HTTP child must require a credential that only the Verax service holds, set in `headers`. A body without a JWKS file, and a body with a JWKS file when `VERAX_INSTALLED=1` (`verax install` writes it into `verax.env`), refuses a child that has no such header, one that answers an initialize without those headers (`downstream-http-credential-required`), or one the probe cannot decide (`downstream-http-credential-undecided`). Only 401 and 403 count as the child refusing that initialize. `"unauthenticated": "acknowledged"` attaches it anyway. The probe sends the protocol version the real connection sends, reads the stream as it arrives, and counts only the message whose `id` is its request. A JSON-RPC `result` counts, `"error": null` included, and so does a 2xx that times out after the headers, passes 1 MiB, or does not parse. A JSON-RPC `error`, any other status, a connection error, or a timeout before the headers is undecided. The acknowledgement is part of the child's pin. `verax doctor --env-file <file>` loads that file the way `verax serve --env-file` does, fails when the probe sees a result or cannot decide, and warns for the acknowledgement. Doctor does not open `verax.env` unless the flag names it. `verax init --local` does not write `VERAX_INSTALLED` and only warns, including one line on stderr at attach. Verax can check that the downstream refuses an unauthenticated call; it cannot check where else the downstream's own credential is stored. A stdio child requires `"trust": "same-user"` (it runs as the same user as the body and can read the signing keys); an HTTP child does not ask for that field and must not carry it. This is a breaking change: existing stdio documents do not open until the field is added. A path and not the JSON itself, because the document may name a key in `env` or `headers`. Their tools are served as `prefix.childName` and need an exact policy rule under that name; a named child that cannot be opened stops the body. |

The agent's token is a JWT signed with ES256, EdDSA or RS256 by a key in that JWKS. An RSA key must be at least 2048 bits; HS256 and other shared-secret algorithms are refused.
It must carry `iss` (`VERAX_ISSUER`), `aud` (`VERAX_AUDIENCE`), `sub`, `iat`,
`exp` and `jti`; `scope` is a space-separated list the policy reads. A token
without `jti` is refused with 401, because a revocation names a token by its
`jti`. Check that your issuer sets it on the tokens it gives agents.

`verax doctor` names what is missing. `verax doctor --env-file verax.env` reads
the file an install wrote; without that flag a `VERAX_DOWNSTREAM` that lives
only there is not checked. A misconfigured body exits with code 78 before it
listens.

## Run

```sh
verax            # serve MCP at http://127.0.0.1:8787/mcp
verax doctor --env-file verax.env   # same check, after loading that file
```

Point an MCP client at `http://127.0.0.1:8787/mcp` with a Bearer token from
your issuer. The tools the body offers are `memory.get`, `memory.put`,
`audit.explain`, `message.read`, `message.send` and `spend`. The policy
decides which of them a token's scopes may call, and a call can be held
until an operator approves it, on this machine or, with the operator door
set up, from another device with a passkey. `verax approve <short-ref>`
refuses as `ambiguous-ref` when that short ref matches more than one
pending row, and approves nothing. A policy edit voids a pending approval
(`policy-changed`). A release whose caller is not the tenant on the held
inputs and on the operator's allow is `principal-mismatch`, and the tool
does not run. A rule may carry an `amount` block; a fixed-currency rule
refuses a call whose own `currency` differs, as `amount-currency`.

Other commands: `install`, `uninstall`, `approve`, `operator`, `downstream`,
`reconcile`, `witness`, `halt`, `unlock`, `desktop`, `crypto`. `verax crypto`
prints an inventory of algorithms this process can read from its
runtime, its code, and local files named with `--state` or `--env-file`.
From that state directory it also reads one decision header, one checkpoint
header, and one anchor receipt header. Those are samples of the stored bytes.
Text is the default and `--json` is the same report. `--format cbom` prints
CycloneDX 1.6 JSON on stdout; redirect that stream to keep a file:

```sh
verax crypto --format cbom > inventory.cdx.json
```

`--probe-tls` opens one direct TLS connection to each configured HTTPS target
and records the group, TLS version, cipher, and peer public-key type from that
handshake. It sends no application data. A hybrid group is the key exchange on
that connection. It does not describe the socket Verax uses for a request, and
it does not say that a service or the inbound listener is post-quantum. Without
the flag, the command opens no connection. It does not read a private key or
judge whether an installation is ready.

Two kinds of files. A key, a ledger piece, the manifest, or a stored-header
sample that the command finds under the selected state directory is confined.
That directory is resolved once with `realpath`. Every component below it must
be a plain directory or a regular file. A symbolic link, a junction, or any
other reparse point on that walk is refused, and the reason is `reparse-point`.
An ordinary directory is not refused. The reparse tag is not read, and `fsutil`
is not called. A junction above the selected directory is the operator's choice
of location, not an escape. On Windows the directory entry is compared with the
resolved path case-insensitively, which is the Windows default. A case-sensitive
NTFS directory is a known limit of that comparison: names that differ only in
case are the same path, and one entry of another case can decide the result.
Identity is the device and the inode from
`statSync(path, { bigint: true })`, compared with
`fstatSync(fd, { bigint: true })` on the opened handle. A mismatch is refused,
and device 0 or inode 0 is not an identity. When the manifest is present, it
is opened with the identity from that check, and the reader does not take a
second `lstat`. When that check finds the manifest missing, the decision row
reports it missing. `listPieceFiles` is not called, and there is no second
`lstat`. Replacing an intermediate directory between the walk and that stat
is still a race, and it needs write access to the state directory.

`--env-file`, `VERAX_JWKS_FILE`, a `VERAX_DOWNSTREAM` file, and `VERAX_KEYS_DIR`
are paths the operator names. They are read where they point. A final symlink
to a regular file is followed, and that file is what is read. The read stops
at its byte limit. The limit covers the whole `--env-file`, not one parsed
value. A directory, or a link that does not name a regular file, is refused.
Ancestors of those paths are not confined, and the reparse rule is not
applied to them.

On a TLS 1.3 handshake, an EC P-256 peer key is `ECDSA-P256`
(`primitive` `signature`, `cryptoFunctions` `verify`). RFC 8446 section 4.2.3
says that key signs CertificateVerify only with `ecdsa_secp256r1_sha256`.
P-384 maps to `ECDSA-P384` (`ecdsa_secp384r1_sha384`) and P-521 maps to
`ECDSA-P521` (`ecdsa_secp521r1_sha512`) on the same rule. Any other protocol
version keeps the bare curve, and the row reason is `protocol-not-tls13`.
The peers' list of signature algorithms is not an input. Key usage is not
reported. Node's `X509Certificate` does not expose the key-usage bits, and
the peer key is named by this TLS 1.3 rule.

A JWKS key with `alg` `Ed448` is that algorithm only when `kty` is `OKP` and
`crv` is `Ed448` (RFC 9864 section 4.1.1, RFC 8037 section 3.1). That
combination is checked before any other reason is assigned. Any other
combination is `jwks-alg-unexpected` and is not an Ed448 asset.

While a probe runs, the only warning swallowed is the forced-validation
warning, matched by the code `NODE_TLS_REJECT_UNAUTHORIZED` only. The filter
does not match warning text. Every other warning reaches the process as
before.

`verax install` and an elevated
`verax approve` need an administrator-owned copy of this program (Windows,
Administrator PowerShell: `npm install -g --prefix "$env:ProgramFiles\verax-cli" @verax-ai/body`;
Linux and macOS: `sudo npm install -g --prefix /opt/verax-cli @verax-ai/body`). That
install is the boundary against an agent that has a shell as your user;
`verax init --local` is not that boundary. `verax --help` lists them.

## License

Apache-2.0.
