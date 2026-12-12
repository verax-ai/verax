# Upgrading

This page is how an existing install moves to the policy a new install
starts with. The capability matrix and the dated record are in
[STATUS.md](STATUS.md).

## A new install starts on policy version 2

`packages/proxy/policy/default.json` is version 2. `verax init --local`
and `verax install` copy that file when the state directory has no
`policy.json`. `verax init` without `--local` is refused. Two shipped
rules scan. The choice is `mask`, so the call still runs. The signed
decision carries the counts and a hash of what was forwarded, not the
value.

`memory.put` masks `email`, `entity-email`, `phone`, `tckn`, `ssn`,
`iban`, `mrz` and `name`, and rewrites only the `body` argument. `id`,
`source`, `validFromMs` and `validUntilMs` are still scanned. A `mask`
class there denies the call, and only `body` is rewritten. The refusal
names the position and the class
(`data-class-unlisted-field:#<n>:<class>`). It does not name the
argument: not the raw name, not a hash, and not a truncation. `#1` is
the first top-level argument and `#2` the next, in the order the call's
own keys are enumerated. A nested hit uses that same index. The class
is the first masked class found there, in detector order. No refusal
names the argument, for every class the policy masks or blocks and for
any `scanCharCap`. `data-class-block`, `data-class-local` and
`data-class-number` name the class only, with no position.
A number is never rewritten. A number that
matches no class keeps its type and value. A number that matches a
`mask` class denies the call (`data-class-number:<class>`). `block` and
`local` stay `data-class-block` and `data-class-local`. `card` is not
on this rule: a 13-digit Luhn-valid time is classified as `card`, and
that number keeps its type and value.

`message.read` masks, on each `text` string inside the inbox JSON,
`email`, `entity-email`, `card`, `ssn`, `iban`, `mrz` and `name`. The
payload is one inbox line, or an array of lines. A line is an object
whose `text` is a string. Any other JSON shape is an error
(`withheld:result-inbox-shape:<ref>`), not a success. Every other
string, every key and every number is scanned. A `mask` class outside
`text` is an error that names the position and the class
(`withheld:result-unlisted-field:#<n>:<class>:<ref>`, signed deny
`result-unlisted-field:#<n>:<class>`). `#1` is the first own key of
that inbox line, in enumeration order. Lines are walked from first to
last, and a nested hit uses the index of the line field that contains
it. The field's name is not written, in any form. Only `text` is
rewritten. A number is not rewritten. A JSON number is scanned as the
token it was written as, including an exponent, `-0` and a digit string
longer than 2^53, and a rewritten result sends that same token. A number
that matches no class keeps its exact text. A number that matches a `mask` class is an error that
names the class (`withheld:result-class-number:<class>:<ref>`, signed
deny `result-class-number:<class>`). `message.read` masks `card`, so a
card number written as a JSON number is that error, including one
written with an exponent, and so is a 13-digit Luhn-valid time. The
text pipeline's card detector reads a run of 13 to 16 digits, so a
longer digit string is not a card. A result nested deeper than 64
objects or arrays is an error that names that limit
(`withheld:result-depth:64:<ref>`, signed deny `result-depth`). The
walk stops at 64, so it does not throw. A string or a key outside `text` that is
longer than `scanCharCap`, or that the masker replaces as a whole, is
not returned: the result is an error that names the limit
(`withheld:scanCharCap:<cap>:<ref>`). One line that carries a mask
class outside `text` makes every `message.read` return that error
until the line is removed. The gate does not skip the line. A repeated
key is returned from the scanned object, so the model sees the value
that was scanned. Text that is not JSON is scanned one line at a time. A
`text` value longer than `scanCharCap` is not returned as a success:
the result is an error that names the limit
(`withheld:scanCharCap:<cap>:<ref>`). `phone` and `tckn` are not on
this rule.

These do not scan:

- `memory.get` and `audit.explain`, in both directions. A `memory.get`
  call can carry a version hash in `_inputs`, and about a third of
  those hashes contain a digit run the masker replaces. `audit.explain`
  is given a ref, and about one ref in eleven is replaced the same way,
  so the lookup misses. Their results are JSON that carries those
  hashes.
- `memory.put` results, for the same hash in the stored object.
- `message.read` arguments, because a read can carry the same hash in
  `_inputs`.
- `message.send`. The shipped file has no rule for it.

Left out of every shipped rule: `ip` (a server address is not always
personal data, and naming the class turns the detector on), `secret`,
`connection`, `bearer` and `labelled-secret` (the secret tier, not
personal data), `embedded` (a version hash is a hex token in the range
it scans, and a hit inside `_inputs` refuses the call) and `custom` (no
operator pattern is set).

A rule may name `fields`, a list of argument or result names to
rewrite. The shipped file uses `body` on `memory.put` and `text` on
`message.read`. The list is closed: an unknown name, an empty list, a
duplicate, or a non-string is refused at load
(`policy-data-class-field`, `policy-result-class-field`). A `fields`
key on the document, rather than on a rule, is refused. The names
`dataClassFields` and `resultClassFields` are internal. A policy file
that contains either name at any depth is refused
(`policy-internal-key`). Omitting `fields` is not the same in both
directions. Arguments are a typed tree of strings, keys and numbers:
every one of them is scanned, and string values are rewritten. A
result with no `fields` is scanned one line at a time.

## An existing install keeps its policy

A state directory that already has `policy.json` keeps that file byte
for byte. A later `init --local` or `install` does not rewrite it.
Upgrading the command is `verax uninstall --keep-state`, then
`verax install --force`. A version 1 file still loads. It reads
arguments in three places: `spend`, the recipient host of
`message.send`, and an amount condition (`amount`). It does not scan
argument text or a tool result, so it masks nothing.

`verax doctor` warns when the loaded policy is version 1, and names this
page and the section
[Data classes on arguments and results](STATUS.md#data-classes-on-arguments-and-results--since-080)
in STATUS.md. The warning does not change the exit code. A policy path
that is not a regular file is not read. A Windows device or named-pipe
path is refused before any read. Slashes are folded, repeated
separators collapse, the match ignores case, and a trailing dot on a
segment is dropped. That covers `\\.\`, `\\?\`, `//./`, `//?/`,
`\\.\pipe\`, `\\?\pipe\`, `\\.\GLOBALROOT\`, and a UNC path with any
segment named `pipe`, which also refuses a folder named `pipe` on a file
share. An extended or device path to a file on a drive (`\\?\C:\...`,
`\\.\C:\...`) is still read, whatever its folders are called, unless it
has a `..` segment: Windows resolves `\\.\C:\..\pipe\x` to the pipe.

## Opting in

Edit the state directory's `policy.json`, using the shipped file as the example:

1. Set `"version": 2`.
2. On each rule, add `dataClasses` and `resultClasses` for the classes to mask. The shipped file also sets `fields` so only `body` and `text` are rewritten.
3. Restart the body.

`init --local` and `install` will not do this for a file that is already there.
