# @verax-ai/anchor-service

A small Transparency Service that keeps one RFC 9162 log per instance. Without
`VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87`, it keeps a SHA-256 log and serves the
`POST /register` route `verax anchor` and `verax witness` already use. With
`VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87` set, it keeps a SHA-512 log and serves
`POST /register-sha512` only, returning a paired Ed25519 + ML-DSA-87 COSE
receipt. Callers present a bearer token; the service appends the checkpoint
entry hash to its log and returns the receipt. The receipt shows that this
checkpoint hash was registered by the time of the receipt. It does not show
that the ledger is complete, and the operator still chooses what to send.

Private workspace package. Not published.

## Deployment

Listen on loopback only, behind a TLS-terminating reverse proxy. The service
speaks plain HTTP and does not terminate TLS itself. The proxy must enforce
TLS to clients, limit request size and rate at the edge, and must not log the
`Authorization` header (or any bearer token). Run exactly one instance per
store on one host with one pid namespace and a local file system: the lock
file only distinguishes holders inside that deployment shape.

**One log per instance, and running both.** One process holds one log and
serves one route: a SHA-256 instance answers `POST /register` only and returns
404 for `/register-sha512`, and a SHA-512 instance answers `POST /register-sha512`
only and returns 404 for `/register`. When both logs are needed at the same
time, run two instances — each with its own port and its own store in a
directory of its own — and let the reverse proxy route by path (`/register`
to the SHA-256 instance, `/register-sha512` to the SHA-512 instance). To close
the SHA-256 log, stop its instance and keep its store file so earlier receipts
can still be checked against the kept record; any classic checkpoint that is
not anchored yet still needs the SHA-256 instance running until it is anchored.

**Deployment conditions the service cannot check:**
- Keep each instance's store in a directory of its own, outside the other
  instance's store, lock (`<store>.lock`) and takeover (`<store>.lock.takeover`)
  paths.
- Never let the two store paths name the same underlying file, including
  through a hard link or mount alias.
- Inspect the store path before changing an instance between SHA-256 and
  SHA-512: an empty or missing file does not record which kind of log it
  belonged to.
- Rate limits are counted per owner inside each instance; if an owner needs a
  single combined limit across both instances, enforce that combined limit at
  the reverse proxy.

## Run

```sh
verax-anchor-service
```

Or from the workspace: `node --experimental-strip-types packages/anchor-service/src/cli.ts`.

## Environment

| Variable | Required | Meaning |
| --- | --- | --- |
| `VERAX_ANCHOR_SVC_TOKENS` | yes | JSON file mapping SHA-256 hex of a token to an owner id. The service never stores a token itself. Regular file only; not a symlink. On POSIX, mode must not grant group/other read or write. On Windows, the operator must restrict the ACL to the service account before start; the service refuses symlinks and non-files. |
| `VERAX_ANCHOR_SVC_SIGNING_KEY` | yes | Ed25519 private key PEM file used to sign receipts. Same path rules as the token map. |
| `VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87` | no | Optional ML-DSA-87 private key PEM file under the same path rules as `VERAX_ANCHOR_SVC_SIGNING_KEY`. A blank value counts as not set. When set, the instance keeps a `v: 2` SHA-512 store, requires a Node runtime that supports ML-DSA-87 keys, checks that the two keys issue a verified receipt pair before taking the lock or touching the store, and serves `POST /register-sha512` only. |
| `VERAX_ANCHOR_SVC_STORE` | yes | Append-only JSONL path for log leaves. Each line is versioned with `index` and `prev` (`v: 1` with SHA-256 `prev` for a SHA-256 instance; `v: 2` with SHA-512 `prev` for a SHA-512 instance). Regular file only; not a symlink. One writer per store. |
| `VERAX_ANCHOR_SVC_PORT` | no | Listen port (default `8798`). Use `0` for an ephemeral port. |
| `VERAX_ANCHOR_SVC_HOST` | no | Listen host (default `127.0.0.1`). |
| `VERAX_ANCHOR_SVC_RATE` | no | Max authenticated registrations per owner per minute (default `60`). |
| `VERAX_ANCHOR_SVC_HEADERS_TIMEOUT_MS` | no | Max time to receive request headers (default `10000`). |
| `VERAX_ANCHOR_SVC_REQUEST_TIMEOUT_MS` | no | Max time for the whole request including body (default `30000`). |
| `VERAX_ANCHOR_SVC_KEEP_ALIVE_TIMEOUT_MS` | no | Idle keep-alive timeout (default `5000`). |
| `VERAX_ANCHOR_SVC_MAX_CONNECTIONS` | no | Max concurrent TCP connections (default `64`). |

Missing or unreadable required values exit 64 with one sentence on stderr. A
second start on a store that is already held also exits 64, naming the store.

Only one running service holds a given store (exclusive lock directory beside
the file for the process life). Under the one-host / one-pid-namespace /
local-filesystem deployment above, a quiet lock whose named process cannot
still be the writer is taken over by at most one waiter. The lock records pid,
start time, token and (on Linux) boot id; that is enough only inside that
deployment shape — a dead holder whose pid was reused in another pid namespace,
or a store on a volume shared across namespaces, is outside what the lock can
decide. A stale takeover uses a gate directory named
`<store>.lock.takeover`. If a process dies while holding that gate, later
starts refuse with a sentence that names the gate path. Before removing the
gate by hand, confirm no takeover is in progress (no other `verax-anchor-service`
on that store, and the gate's age is past any in-flight start). After a failed
store write, or after the process loses its lock, every later authenticated
`POST` to the route the instance serves (`/register`, or `/register-sha512` on
a SHA-512 instance) answers `503` `{"error":"store-unavailable"}` until the
process is restarted (unknown tokens still get `401`, unknown routes `404`).
On start, a torn last line (no terminating newline) is dropped and the file
truncated to the last full line, with one line on stderr. A blank line that is not that torn tail, a repeated
`(owner_id, leaf_hash)`, a broken prev-hash chain, an unsupported line version,
or an old unversioned store refuses to start. Setting
`VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87` on a store that already holds a complete
SHA-256 (`v: 1`) line refuses to start and leaves every complete line as it is
(and starting a SHA-256 instance on a store with a complete SHA-512 (`v: 2`)
line likewise refuses to start with every complete line left unchanged). An
empty store, or a file containing only a torn first line (which recovery
empties before lines are parsed), opens as either kind.

Durability: after each append the service `fsync`s the store file. After
creating a new store it also `fsync`s the file and, where the platform allows,
the parent directory. The service assumes a local file system that honors
`fsync` for durability of those writes; it does not claim durability on
network file systems or volumes that ignore flush.

Token file example:

```json
{
  "ab…64 hex digits…": "tenant-a"
}
```

where the key is `sha256(token)` as lowercase hex.

## Pinning the public key

Export the matching public key once and give it to callers:

```sh
# from the private key the service signs with
openssl pkey -in service.private.pem -pubout -out service.public.pem
```

For a SHA-256 instance, callers pass that file as
`verax anchor … --service-key service.public.pem` or
`VERAX_ANCHOR_SERVICE_KEY`, and readers use
`verax verify --anchor-key service.public.pem`. A receipt is only meaningful
under the key the reader holds; the receipt itself names no key.

A receipt pair of a SHA-512 instance is checked under two public keys, the
Ed25519 one and the ML-DSA-87 one, so export and hand out both. No `verax`
command takes the pair of keys yet.

## Routes

An instance without `VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87` serves
`POST /register` only (and returns `404` for `/register-sha512` before checking
the token). With `Content-Type: application/json` and
`Authorization: Bearer <token>`:

```json
{"capsule_id": "<64 lowercase hex>"}
```

Answer:

```json
{"receipt_b64":"…","entry_hash":"…","leaf_index":0,"tree_size":1}
```

An instance with `VERAX_ANCHOR_SVC_SIGNING_KEY_MLDSA87` serves
`POST /register-sha512` only (and returns `404` for `/register` before checking
the token). With `Content-Type: application/json` and
`Authorization: Bearer <token>`:

```json
{"capsule_id": "<128 lowercase hex>"}
```

Answer:

```json
{"receipt_b64":"…","pq_receipt_b64":"…","entry_hash":"…","leaf_index":0,"tree_size":1}
```

A receipt pair consists of two COSE Sign1 receipts over the same RFC 9162
SHA-512 inclusion proof and `iat`: `receipt_b64` signed with Ed25519 (`alg -8`)
and `pq_receipt_b64` signed with ML-DSA-87 (`alg -50`). Both carry VDS value
`-70512`, which is this project's own value and is not registered with IANA.
