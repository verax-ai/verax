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
the `models/` directory beside the roster, this process's last good
read had a brain that declared a model, or the state directory records
a verified pin or a pin refusal. Then the start stops with
`model-roster-invalid`. While running, that failed read refuses
the brains that declared a model in the last good read.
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
signed `inputsHash`. When that row was changed after signing, the line
is `model unverified`. A ledger written before this field still verifies.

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
