# Upgrading

This page is how an existing install moves to the policy a new install
starts with. The capability matrix and the dated record are in
[STATUS.md](STATUS.md).

## A new install starts on policy version 2

`packages/proxy/policy/default.json` is version 2. `verax init`,
`verax init --local` and `verax install` copy that file when the state
directory has no `policy.json`. Each shipped rule masks personal-data
classes on arguments (`dataClasses`) and on results (`resultClasses`).
The choice is `mask`, so the call still runs. The signed decision carries
the counts and a hash of what was forwarded, not the value.

The classes, named from the masker's `SPAN_CLASSES`, are `email`,
`entity-email`, `phone`, `tckn`, `ssn`, `iban`, `mrz` and `name` on
`memory.put` arguments, and `email`, `entity-email`, `card`, `ssn`,
`iban`, `mrz` and `name` on `message.read` results. The masker also
replaces some digit runs it does not count as one of those classes.
A rule that names any class is scanned, so a rule is left without
classes where that scan would break the tool:

- `memory.put` arguments do not mask `card`. `validUntilMs` is a 13-digit
  number, and a Luhn-valid one is classified as `card`. Masking it turns
  the number into text and the write is refused.
- `memory.get` and `audit.explain` name no classes. A `memory.get` call
  can carry a version hash in `_inputs`, and about a third of those hashes
  contain a digit run the masker replaces. `audit.explain` is given a ref,
  and about one ref in eleven is replaced the same way, so the lookup
  misses. Their results are JSON that carries those hashes.
- `memory.put` names no result classes, for the same hash in the stored
  object. `message.read` names no argument classes, because a read can
  carry the same hash in `_inputs`. Its result is the inbox text, which
  is where a message's addresses are masked. A digit run in a ref inside
  that JSON can be replaced too.
- `message.read` results do not mask `phone` or `tckn`. The inbox JSON
  includes a ref, and those classes match digit runs that are not a phone
  or a TCKN.

Left out of every shipped rule: `ip` (a server address is not always
personal data, and naming the class turns the detector on), `secret`,
`connection`, `bearer` and `labelled-secret` (the secret tier, not
personal data), `embedded` (a version hash is a hex token in the range it
scans, and a hit inside `_inputs` refuses the call) and `custom` (no
operator pattern is set).

## An existing install keeps its policy

A state directory that already has `policy.json` keeps that file byte for
byte. A later `init` or `install` does not rewrite it, including an install
that upgrades the command. A version 1 file still loads. It reads arguments
in three places: `spend`, the recipient host of `message.send`, and an
amount condition (`amount`). It does not scan argument text or a tool
result, so it masks nothing.

`verax doctor` warns when the loaded policy is version 1, and names this
page and the section
[Data classes on arguments and results](STATUS.md#data-classes-on-arguments-and-results--since-080)
in STATUS.md. The warning does not change the exit code.

## Opting in

Edit the state directory's `policy.json`, using the shipped file as the example:

1. Set `"version": 2`.
2. On each rule, add `dataClasses` and `resultClasses` for the classes to mask.
3. Restart the body.

`init` and `install` will not do this for a file that is already there.
