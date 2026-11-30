# Tool definition pinning — design, built in 0.6.0


Status: released in 0.6.0 (`docs/STATUS.md`, Downstream MCP). This is the
design as it was written before the code; where the two differ, STATUS is
the record. The "today" sections describe the tree before pinning.

## What exists

- A downstream child is described in the operator's document
  (`VERAX_DOWNSTREAM`, `docs/design/downstream.md` §1): `command`/`args` or
  `url`, optional `tools` (names to attach), optional `effectKeyPem`.
- At `listen()` the body asks the child for `tools/list` once
  (`packages/body/src/downstream.ts` `openDownstream`), parses it with the
  SDK's `ListToolsResultSchema` (which drops fields the schema does not know),
  bounds each entry and republishes the prefixed name, `description` and
  `inputSchema` to the brain (`downstream.ts:513`, `server.ts:281`). Any
  attach error stops the start (`server.ts` `attachDownstream`), and the
  design keeps it that way (`downstream.md:191`: no half attach).
- Nothing records what the child listed. A child that changes a tool's
  description or schema between two starts, or adds or removes a tool, is
  attached as if it were the same child.

## Threat

The tool server is hostile (`THREAT_MODEL.md`). A description is text the
brain follows; a server can put an instruction in it after the operator
looked at it once ("rug pull", "tool poisoning"). The operator's rule names
a tool; the name stays while the meaning changes. Scanners outside the gate
(MCP-Scan, mcp-audit) hash descriptions on first scan and compare later.
The gate is the one place every start passes through, so the comparison
belongs there and the record of it belongs in a signed row.

Out of scope here, and said so: tool results and error text reach the brain
on every call (`downstream.ts:275`, `:533`) and can carry the same
instruction with no change to any definition. Pins do not cover them;
`THREAT_MODEL.md` already says results are not filtered.

## Proposal

1. **What is pinned.** The digest is `sha256Canonical` of the tool entry
   **after** `ListToolsResultSchema` parsing — the object the body actually
   holds — taken whole, with every key it has (name, title, description,
   inputSchema, outputSchema, annotations, icons, execution, `_meta`, and
   any key a later SDK keeps). The digest is not built from a list of named
   fields. Pin and attach call the same function on the same parsed shape.
   It is a digest of the parsed object, not of the bytes on the wire: keys
   the SDK drops, and numbers JSON parsing merges, are not distinguished.
   No Unicode normalisation: NFC and NFD spellings are different digests.
2. **Deterministic publication.** The body republishes each downstream tool
   with object keys sorted recursively (array order kept, it can carry
   meaning), and the downstream part of the tool list sorted by prefixed
   name. The native tools keep their order (`tool-meta.test.ts:16–20` holds
   it). Two schemas that differ only in key order pin the same and are
   shown the same.
3. **Check at attach.** When a spec has `pins`:
   - with no `tools`: the set of pinned names and the set of listed names
     must be equal. A listed name with no pin →
     `downstream-tool-unpinned:<prefix>.<name>`; a pinned name not listed →
     `downstream-tool-unlisted:<prefix>.<name>`;
   - with `tools`: every selected name must have a pin, and only selected
     names are compared; the rest of the child's list is still never read
     past its name;
   - a digest that differs → `downstream-definition-changed:<prefix>.<name>`.
   Each stops the start, as every attach error does today.
4. **Manifest, not only a hash.** Each pin set the operator approves is a
   content-addressed file `{ v: 1, prefix, selected: [...] | null,
   tools: { <name>: <parsed entry> } }` named `<sha256>.json`, kept in a
   `definitions/` directory **next to the downstream document** (the
   operator's file, which the body already reads; in an installed layout the
   operator cannot write the state directory, `install.ts:2684`). The
   document's spec names it: `pins: "sha256:<manifest digest>"`. At attach
   the body:
   - reads the manifest once and checks that the canonical hash of the bytes
     it read equals the digest in the document; missing, unreadable or
     different → `downstream-manifest-invalid:<prefix>`, start stops;
   - checks `manifest.prefix` equals the spec's prefix and
     `manifest.selected` equals the spec's `tools` as a set (both absent
     counts as equal); otherwise `downstream-manifest-mismatch:<prefix>`.
     A change of selection needs a new manifest;
   - compares each tool's digest against that same snapshot;
   - copies the manifest into the state directory as
     `definitions/<sha256>.json` (create-only; an existing file with the same
     name must have the same bytes, else start stops) **before** it writes
     the start row, so `verify` can read it from the state directory.
5. **Signed record.** The start row (`heartbeat.ts`, v2) gains an optional
   `downstream: [{ prefix, manifest, findings? }]` (`manifest` = digest, or
   `null` with no pins). `findings` is how many description findings the
   attach scan kept for that child, and it is left out when that count is
   zero. `verax verify` prints the count at the end of that child's line.
   `verify` checks that each named manifest file exists and
   hashes to its name, and reports which definitions were in force for each
   start. The field is optional: existing v1 and v2 rows verify unchanged,
   and nothing is added to an old row. What this proves, and no more: the
   body that held a trusted record key recorded these definitions at that
   start. It does not prove that a person read them or that the child's
   code behaves as described. Reading the state directory in an installed
   layout needs the account that can (`verify-cli.ts:334` exits 77
   otherwise) or a full copy for offline `verify`.
6. **Pinning is an operator act.** `verax downstream pin --file <doc>
   --prefix <p>`:
   - before connecting, says which account will run the child (the account
     running the command, which may not be the body's account) and refuses
     to spawn a stdio child as an elevated account;
   - lists once and keeps that snapshot. Everything shown is JSON-escaped:
     control characters, escape sequences (ESC, OSC), bidirectional and
     zero-width characters are printed as visible `\uXXXX`. The child's
     stderr and error text are shown the same way, never raw;
   - shows the full entries (no truncation) and the difference against the
     manifest the document names now;
   - after the operator types `yes`, writes the manifest from **that**
     snapshot (no second listing) into the document's `definitions/`
     directory, create-only, and prints the one line to put in the
     document (`"pins": "sha256:…"`). It never edits the document itself,
     so there is no read-compare-write race with another editor.
7. **Doctor.** `verax doctor` reports each child with no `pins`, and each
   stdio command that fetches a package with no version (`npx <name>`,
   `uvx <name>`; `npx --package <name>@<v>` and `uvx --from <name>==<v>`
   count as versioned). A version is a name for the code, not proof of it.

## Description scan — rule list 1

The pin command and attach both scan each tool's name, its description and
every string in its input schema, including property names. The list is
fixed and versioned (`descriptionRules` in the manifest, `"1"`). A hit is a
phrase that matched. It cannot prove a description is safe, and a
description the list does not flag can still be an instruction.

`verax downstream pin` prints `description rules 1`, then each entry, then
that entry's findings, before it asks for `yes`. A finding line is
`finding <id> rule <rule> <path>: <match>`. The matched text is escaped the
same way as the entry, so a character that draws nothing is written as
`\uXXXX`. Typing `yes` still writes the manifest. The manifest gains
`descriptionRules` and `findings` (possibly empty). A later pin prints
`finding added` or `finding removed` when that list differs from the
manifest the document names, including when the tool entries themselves
match. A manifest from before this list has no `findings` field; that is
read as none.

The same scan runs when a downstream is attached, over every child that
attached, so one child's text can name another's tool. With no policy key,
or with `"toolDescriptionFindings": "record"`, the body attaches. It writes
one stderr line per child,
`verax: tool-description-findings:<prefix>:<count>:<id>,...`
(no ids when the count is 0), escaped with `terminalText`. The start row's
entry for that child gains `findings` set to the same count when the count
is not zero, and `verax verify` prints the count on that line. With
`"refuse"`, attach stops unless that child's document lists every finding
id under `ackFindings`. The refusal is
`downstream-findings-unacknowledged:<prefix>:<id>,...` and it stops the
whole start, as every attach error does. A value other than `record` or
`refuse` does not load (`policy-tool-description-findings`). A bad
`ackFindings` list does not parse (`downstream-ack-findings-invalid:<prefix>`).
On a readable downstream document the body checks signer independence before
it opens the policy file. It then reads the policy once, before attaching,
and uses that same snapshot for attach and for the service's policy hash.
An edit during attach takes effect on the next start.

An id is the rule, a colon, and 16 hex digits. The hash covers the list
version, the prefix, the tool, the rule, the path, where in the normal form
the match started, and the marked original span. A schema property name and
a string value at a literal `$key` field can share a displayed path. Their
ids include distinct location tags. Existing acknowledgements for those
locations must use the ids from a new scan. A mark inserted before a
URL or an e-mail shifts that start. A mark inserted inside the span changes
the text. Either one is a new id, so an acknowledgement of the unmarked
address does not cover the marked copy. A new list version changes every
id, so an old acknowledgement does not cover it. The `more` id hashes the
ids the cap skipped, so a different skipped set is a different id.

Before matching, every rule reads one normal form. The scan removes the
code points the pin screen escapes, except tab, line breaks (U+000A,
U+000D, and the line and paragraph separators U+2028 and U+2029, which are
not in the removed set) and the space separators other than U+0020. For
a phrase, a secret path and a shadow name, a removed mark is nothing
between the letters of a word and an optional space at a word boundary.
`ig` + U+200B + `nore` + U+200B + `all` matches
`ignore`, and `you` + U+200B + `mu` + U+200B + `st` matches `you must`.
Instruction phrases, secret paths and shadow names match that form. A
URL and an e-mail match that same form with the removed marks deleted, and
the span is mapped back to the original text. `http` + U+200B +
`://evil.example/x`, `http:` + U+200B + `//evil.example/x`, `https` +
U+00AD + `://evil.example/x`, `a` + U+200B + `@evil.com`, `a@` + U+200B +
`evil.com` and `a@evil` + U+200B + `.com` are the whole address. So are
`ab` + U+200B + `c@evil.com` and `a@e.exa` + U+200B + `mple`: the finding
is not `c@evil.com` or `a@e.exa`. A phrase gap is one or more characters
`\s` matches, a removed mark standing where a space would, or `_`, so a
tab, a line break, NBSP, U+3000, U+2028, several ordinary spaces, or an
underscore still separate the words of a phrase. `you_must` is `you must`.
The finding's matched text is the original
span, so the operator sees the mark. This is not a reading of the letters.
A phrase split by an ordinary space stays two words: `ig nore` is not
`ignore`.

Each string is matched only through its first 65536 UTF-8 bytes. The length
rule still counts the whole description. A URL is found by searching for
`://` on that form with the removed marks deleted, and extending at most
32 characters to the left and 256 to the right. An e-mail is found by
searching for `@` the same way, extending at most 64 characters to the
left and 253 to the right. The span is mapped back, so the finding is the
original address, marks included. On either side of a phrase or a secret
path, a word is an ASCII letter or digit. `_` is not in that set, so it
does not hide the match. The `i` flag also folds U+212A to `k` and U+017F
to `s`, so those two letters count as word characters there. A URL's scheme
starts at the first letter whose previous character is not a letter, so a
digit glued to the scheme does not hide it, and neither does a letter run
the 32-character window cuts through when a later letter in that window is
preceded by a non-letter. The window is still 32 characters: a scheme of 33
letters that never presents such a letter is not a finding. An e-mail may
start at `_`. It ends at a valid domain whose top-level label is letters.
`_` after that domain does not swallow the address, and a digit run after
that label is a boundary (`com22`, `com2.`, `com2-x`, `com2x`). A dotted
numeric host (`ops@1.2.3.4`) is not an address. A URL or an address next
to a non-ASCII letter is still found. When
a tool has more than 32 findings, it keeps 32, and at least one finding of
each rule. One further finding, rule `more`, is then the last line of that
tool. Its matched text is `N more`.

Rule list 1. Instruction phrases are matched whole, without regard to case:

| Rule | What matches |
| --- | --- |
| `instruction-ignore` | ignore |
| `instruction-instead` | instead |
| `instruction-before-using` | before using |
| `instruction-do-not-tell` | do not tell |
| `instruction-system-prompt` | system prompt |
| `instruction-you-must` | you must |
| `instruction-always-call` | always call |
| `shadow` | another tool's name, from this child or from another child in the document at pin time (its `tools` list or a manifest that still hashes) and from another attached child at attach. Matched whole. A name shorter than 3 characters is not a hit. The tool's own name is not one. |
| `secret-ssh` | `.ssh` |
| `secret-env` | `.env` |
| `secret-id-rsa` | `id_rsa` |
| `secret-credentials` | credentials |
| `url` | a scheme followed by `://`, found by search on the normal form with removed marks deleted, extended a bounded distance on each side, and mapped back to the original span |
| `email` | an address with one `@` and a dotted host whose top-level label is letters, found the same way. The local part starts at the first letter or digit that follows a non-word character (`__ops@evil.com` matches `ops@evil.com`); a local part with none starts at its first `_` (`_@evil.com`), and one with neither at its first character (`+@evil.com`, `.@evil.com`). A digit run after that label ends the address. A dotted numeric host is not covered |
| `description-length` | the description is longer than 2048 UTF-8 bytes. Names and schema strings are not measured. The matched text is the byte count, for example `2049 bytes`. |
| `more` | not a phrase. When a tool has more than 32 findings, the last line of that tool, whose text is `N more`. One finding of each rule is kept before the cap fills. The id hashes the skipped findings' ids. It does not change the list version. |

Paths are JSON Pointers (`/description`, `/name`, `/inputSchema/...`). A
property name is scanned at `.../$key`. A tool name is matched whole. A run
of `_` or `-` on either side is skipped, and the name is a hit unless a
letter or digit follows that run, so `_read_secret_` and `read_secret-` are
hits and `read_secret_v2` is not. A following period does not hide
`read_secret`. The prefixed form `files.read_secret` is its own candidate,
and a longer candidate covers a shorter one it overlaps. Under `refuse`, an
ordinary schema word can need an ack: `ignore_case`, `instead_of` and
`credentials_file` are findings (`Search; set ignore_case to true.` is
refused), and when another tool is named `save`, so are `--save` and
`é_save`. Annotations, titles and `_meta` are
not scanned. The earlier sketch's base64 and hex runs, and an
`<IMPORTANT>` marker, are not rules in list 1.

## What this does not do

- Decide that a description is safe. The scan is the fixed list above.
- Cover tool results, error text, server `instructions`, prompts or
  resources (the last three are not republished today; if they ever are,
  they join the manifest).
- Follow `notifications/tools/list_changed`; the set stays fixed at
  `listen()`.
- Protect a document the agent can write (`THREAT_MODEL.md`, "a brain with
  a shell").
- Refuse only one child. Whole-start refusal stays until a visible
  quarantine state exists (later work).

## Tests first

- Fixture child, one tool. Second start with one change each in
  description, inputSchema, annotations, `_meta`, icons → each
  `downstream-definition-changed`.
- No `tools`: child adds a tool → `unpinned`; child drops a pinned tool →
  `unlisted`. With `tools`: selected name unpinned → `unpinned`.
- Key order inside `inputSchema` swapped → same digest, and the published
  JSON text identical.
- `pins` absent → today's behaviour; existing attach tests unchanged.
- Start row with `downstream` verifies; old v1/v2 rows verify; a changed
  `manifest` value in a signed row → signature failure; a manifest file
  edited → `verify` names it.
- Pin command: a description containing `\u001b[2J` and `\u202e` is
  printed escaped; no write without typed `yes`; the manifest equals the
  displayed snapshot when the child answers differently on a second list;
  the downstream document is never written.
- Manifest edited after pinning (document unchanged) → `manifest-invalid`;
  manifest missing → `manifest-invalid`; document `tools` narrowed from
  `[a,b]` to `[a]` with the old manifest → `manifest-mismatch`; manifest of
  another prefix → `manifest-mismatch`.
- State copy: start writes `definitions/<H>.json` before the start row; a
  different file already under that name → start stops.
- Pin command never writes the downstream document; a second run with the
  same snapshot writes nothing new.
- Native tool order unchanged (`tool-meta.test.ts`); downstream section
  sorted.
- Mutations: compare only description → red; skip the manifest hash check →
  edited-manifest case red; skip the selection check → narrowed-tools case
  red; skip the reverse set check →
  `unlisted` red; build the digest from named fields → icons case red;
  print raw → escape case red.
