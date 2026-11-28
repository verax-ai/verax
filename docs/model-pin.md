# Model pin

A brain's model is declared on its inventory roster. The declaration is
optional. `id` is the model identifier. When the weights are a file on
this machine, `weights` is that file's path.

`verax model pin --file <roster> --brain <id>` hashes a local weights
file and shows the digest, the size and the path. It writes a
content-addressed manifest beside the roster only after the operator
types `yes`. The roster is not edited. The operator copies the printed
`"pin": "sha256:..."` line onto that brain. A hosted model has no file;
the pin records the identifier only.

Verax hashes a pinned weights file when it starts, and again when that
file's size or modification time changes. It does not hash the file on
a decision while both are unchanged. When the bytes no longer match, or
the pin manifest does not match the declaration, Verax writes a signed
`verax.model-incident.v1` envelope with the record key and refuses that
brain's decisions until the operator pins again. The finding is
`model-weights-changed:<brain>` or `model-pin-invalid:<brain>`. The
envelope names the brain, the pinned digest (or `pin` when the manifest
itself cannot be used), and the digest Verax just computed, or null
when the file could not be hashed. It does not halt the other brains.
This is not a `verax.incident.v1` record. When an alarm webhook is
configured, the same envelope is posted through the alarm outbox. A
mismatch already present at start stops the start, as
`downstream-definition-changed` does, after the envelope is signed and
posted.

A roster file that is missing is no model declaration. A roster file
that exists and cannot be read, is not JSON, or does not parse,
including another brain's `state`, stays absence with its reason unless
model pinning is in use. Pinning is in use when a manifest file is in
the `models/` directory beside the roster, or this process's last good
read had a brain that declared a model. Then the start stops with
`model-roster-invalid`. While running, that failed read refuses only
the brains that declared a model in the last good read.
`verax approve` builds a fresh gate, so it has no last good read. When
the roster is invalid and a manifest in `models/` names the brain,
approve refuses that brain until the roster parses again. A missing
roster file stays no declaration.

`verax verify` and `verax doctor` read each model incident and say
whether its signature verifies. `verax explain` shows the identifier,
the digest or `none`, and whether the digest was measured or only
declared, and only from the inputs row whose hash is the decision's
signed `inputsHash`. When that row was changed after signing, the line
is `model unverified`. A ledger written before this field still verifies.

The digest on a decision is a hash Verax computed, or
null. `source` is `measured` only when the digest is the one Verax
last computed for that file: when the process started, or when the
file's size or modification time last changed (`verax approve` computes
it each time).
A model carried from an earlier row when the gate returns
nothing is `declared` with `digest` null. A missing or unreadable
weights file is not recorded as the pinned digest with `measured`.

For a hosted model Verax records the operator's declaration and cannot see which weights answered.
