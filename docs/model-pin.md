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
a decision while both are unchanged. When the bytes no longer match,
Verax writes the finding `model-weights-changed:<brain>` and an
incident, and refuses that brain's decisions until the operator pins
again. A mismatch already present at start stops the start, as
`downstream-definition-changed` does.

`verax verify` and `verax explain` show the identifier, the digest or
`none`, and whether the digest was measured or only declared. A ledger
written before this field still verifies.

For a hosted model Verax records the operator's declaration and cannot see which weights answered.
