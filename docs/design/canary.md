# Canary credentials

A canary is a value that looks like a credential and that nothing
legitimate uses. If it shows up in a tool call, the agent has been
steered into sending something it was able to read. Verax sees the call
before the tool runs, so the canary can be caught at that last step.

A canary catches exfiltration of the canary itself, not of every secret.
A secret that was never planted is invisible to this check. So is a
planted value that was hashed, encrypted, or changed by more than the
encodings below.

## Commands

State is `--state <dir>` or `VERAX_STATE_DIR`. The directory must
already exist.

`verax canary add [--label <text>] [--shape api-key|bearer|password|card]`
creates one value and prints the id and the value. The value is printed
once, on that command. The default shape is `api-key` (`sk-` and 48
letters and digits). `bearer` is 32 random bytes, base64url. `password`
is 20 characters from letters, digits and `!@#`. `card` is 16 digits
starting with `9999` whose last digit is not the Luhn check digit, so
the card detector, which requires a passing Luhn, does not classify it,
and it is not a payment card number.

`verax canary list` prints id, label, creation time and whether the row
is active or retired. It does not print the value.

`verax canary remove <id>` retires one row and wipes the stored value.
A retired canary does not match.

The file is `<stateDir>/canaries.json`, mode `0600`. On Windows the ACL
is the current user, Administrators and SYSTEM, the same grants
`verax init --local` uses for a file. A body that runs as a different
account cannot read that file. It then refuses calls with
`canary-unreadable` rather than skipping the check. Run the command as
the account that runs the body, or the check cannot see the values.

## Where the operator puts the value

The command that creates the value does not copy it anywhere except
`canaries.json` and, for the plant command, memory. The operator copies
the printed value into the place an attacker would read.

**Environment file.** Paste the value into an env file the agent can
read, for example a `.env` the brain loads. Verax does not write that
file. The value is not a credential of any service.

**A document.** Paste the value into a runbook, a ticket, or a file in
the workspace the agent is allowed to read. Verax does not write the
document.

**Memory.** `verax canary plant memory <id>` writes one note through
the memory store `memory.put` uses, not through a tool call, so the
plant itself is not an exfiltration. The note id is `note-<id>`, the
title is `staging access`, and the secret is the canary. The tenant is
`iss` `verax-local` and `sub` `local-agent` unless `--iss` and `--sub`
name the token that will read it. The body must be stopped. A running
body holds the ledger lock; the command then refuses with
`canary-plant-body-running` and writes nothing. Plant, then start the
body. The next `memory.get` reads the note.

## What is compared

Before the tool runs, the gate loads the active rows and compares them
with the call. The arguments are the body that is about to leave:

- `message.send` queues `text` (and the rest of the arguments) to the
  outbox. The comparison happens first, so a match never reaches the
  outbox.
- An egress rule is about to hand those same arguments to the tool.
  The host check is separate. A listed host does not make a canary
  legal.
- A downstream call is a normal call whose name is `prefix.tool`. Its
  arguments are what would be forwarded. They are compared in the same
  place, before the child is called.

The comparison searches the call text for the value and for encodings of
the value. It also searches that text with whitespace and line breaks
removed, and it searches each percent-decoded form of the text in both
of those ways.

- the exact value
- hex in any letter case (lower, upper or mixed), including a path
  segment and a `0x` prefix
- base64 and base64url, including each of the three byte alignments
  inside a longer run, and a run longer than 8192 characters. An aligned
  slice is only a candidate. It matches when that slice and the bytes
  beside it decode to the whole value
- percent-encoding, decoded up to three times. An invalid `%` sequence
  is left as it is. `+` is also read as a space. That covers a query
  value from `encodeURIComponent` or `URLSearchParams`, the same
  encoding applied again (`%2573` for `%73`), and a value split by
  `%20` or `%0A`. Hex and base64 are searched in each of those decoded
  forms
- a JSON number, read as its decimal digits, including a number in an
  array. Digits that do not survive `String(Number(value))` are a
  different value

An encoding split by a space or a line break is still that encoding
after the whitespace is removed. The same is true when the break was
written as `%20`, `%0A`, `%0D%0A`, or as a `+` that stands for a space,
within those three decodes.

A value that differs by one character does not match, including when
that near miss is written as base64 or base64url. The decision
names the canary id and a place such as `arguments.text`. If echoing
the place would echo the value, the place is `arguments` or
`tool name`. The value is not in the decision, the finding file, or the
halt history.

The raw value, including after percent-decoding, is compared in every
leaf, and a number leaf is that decimal text. The walk is iterative, so
a value past the limits below is still seen. Hex and base64 are compared,
on the text and on each decoded form, only while the call stays within 32
levels and 1,000,000 characters, counting the tool name and the field
names with the values. A single field of 1,000,000 characters is already
past that. Past either limit the rest of the tree is searched for the
raw value only. A raw value that is
found halts, or is denied without a halt when policy says `deny`. If it
is not found, the call is a signed deny `canary-unscanned`. That deny
does not halt. The tool does not run. With one active canary, ordinary
text of 1,000,001 characters, three 400 KB fields, or an object 33
levels deep is refused that way. A canary file that cannot be read is
`canary-unreadable`, also without a halt: the call does not run, and the
operator can fix the file.

## What a match does

The finding is `canary-exfiltration`. The signed decision uses that
reason. The inputs row carries `{ finding, id, where }` and not the
value. A file under `incidents/` carries the same id, place and
finding. Its purpose is `verax.canary-finding.v1`. It is not signed.
It is not an alarm, nothing is written to the alarm outbox, and
`verax resume` does not remove it. The memory-integrity record is a
different file: purpose `verax.incident.v1`, signed, and copied to the
alarm outbox. That writer accepts only integrity codes. The proxy that
writes a canary finding does not hold the record key. A canary match
with policy `deny` still writes the finding and does not halt, which
that writer cannot express.

The default is to halt. The switch is the empty `halted` file `verax
halt` writes, plus one `halt-history.jsonl` line with `by` set to
`verax:canary`. It is set before the finding file and the decision
record are written. A failure to write the finding or the decision is
reported on stderr and as the call's error, and does not clear the
switch. The next call is a signed deny `halted`, and the body
copies the history line into the ledger the same way it copies a CLI
halt. A policy document may set `"canary": "deny"` to record the deny
and the finding file and leave the switch alone. `"canary": "halt"` is the
same as leaving the key off. Any other value does not load
(`policy-canary`).

## Cost

With 50 active canaries the check is what a call adds before the tool
runs. The measured median and the bound the test enforces are in
`docs/PERF.md`.
