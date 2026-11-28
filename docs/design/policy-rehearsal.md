# Policy rehearsal

`verax policy rehearse` reads a ledger and says what a policy that is not
switched on would have decided for the calls already recorded. It writes
nothing in the state directory, installs nothing, and runs no tool.

```
verax policy rehearse --policy <file> [--since <duration>] [--brain <id>] [--json] <stateDir>
```

Exit 0 when no rehearsed decision changes. A decision that cannot be
rehearsed is counted on its own and does not change this exit code.
Exit 1 when some rehearsed decision changes.
Exit 2 on usage, or when the policy or the ledger cannot be read. A policy
the parser refuses prints the parser's message.

`--since 30m` keeps decisions whose `timestampMs` is at or after the moment
the command starts, minus that duration. The unit is `ms`, `s`, `m` or `h`.
`--brain <id>` keeps decisions whose inputs row names that brain. A decision
with no matching inputs row does not name a brain, so it is left out.
`--json` prints one object. Its strings are the ledger's. The table escapes
every value taken from the ledger with the same function `verax verify` uses,
so a newline in a brain id cannot start a line of its own.

`held` in the report is the ledger's `defer`. A decision that stays allow,
deny or held is unchanged, including when the rule id is different. Only a
different result is a change. When `claims.policyHash` equals the rehearsed
policy's hash, the decision is unchanged without another evaluation. The
old rule comes from the recorded reason, not from rehearsing the snapshot
again. `no-rule`, `spend-not-wired` and
`inputs-required` name no rule. Any other policy reason names the one rule
in `<stateDir>/policies/<policyHash>.json` whose tool is the record's tool,
when that file loads and its hash matches. A limit or an argument check is
not applied on the old side. When the file is missing, the hash does not
match, or that tool has no single rule, the old rule is blank. The result
still comes from the record.

## What the ledger keeps

A decision record keeps the tool name (`subject`), the result (`allow`,
`deny`, `defer`), the reason, the time, the ref, the policy hash, the inputs
hash, and the request hash. The request hash is a hash of the arguments. It
is not the arguments.

The inputs row keeps the brain, the scopes, and `iss`, `tenant` or `org` when
the token carried them. It keeps declared inputs that were accepted: id,
version hash, and the validity window. It keeps an approver, a control event,
a revocation or an operator-removal when the record is one of those. For a
class gate it keeps counts and a hash, never the text.

## What it does not keep

It does not keep the arguments. A spend rule reads the amount, the currency
and the payee, and a daily cap also reads a total that is not on the record.
An egress rule for `message.send` reads the destination from the arguments.
Data classes and file-type blocks read the argument text. Once the new
policy names data classes, the proxy refuses arguments deeper than 64
before any rule, whatever the selection, and the record does not keep the
arguments that check would read. When the rehearsed policy is a different
one, that check cannot be reproduced, so the record is not rehearsable and
the rehearsal does not name a rule. Rate and daily limits read counters. A
disk limit reads free space. The proxy checks it before any rule. The limit
compared is the effective `limits.diskFreeBytes` of each policy, default
included. When the new limit is higher than the recorded policy's, the
record is not rehearsable: the free space at the time is not on the record,
so the rehearsal does not name a rule. The recorded limit is read from
`policies/<hash>.json`. When that snapshot is missing or cannot be read, an
allow or a hold is not rehearsable: the rehearsal does not assume a limit.
A deny does not need the snapshot for this check. None of those
values are on the decision or its inputs row. A rehearsal does not invent
them, and it does not read `approvals.jsonl` to fill them in. A timestamp
outside -8.64e15..8.64e15 cannot be shown. When the hashes differ and the
rehearsal cannot reproduce the decision, it is not rehearsable. It is
never counted as changed or unchanged.

Some verdicts do not read that missing input. A tool with no rule is `no-rule`
without the arguments. A missing scope is `scope-missing` before the
arguments are read. The rehearsal names that rule only when the depth check
and the disk check are not uncertain. A deny that stays a deny is rehearsed
in that case. For `memory.get`
and `audit.explain`, a deny the new policy would turn into an allow or a
hold is not rehearsed: the tenant gate runs only for an allow or a hold,
and it reads the arguments. `requireInputs` looks only at whether the stored
declaration list is empty. A deny from an empty list is rehearsed when the
depth check and the disk check are not uncertain.

A halt, a disk refusal, a rate refusal, a tenant refusal, an operator
approval, a control event, a revocation, and a result record are not policy
verdicts of the call. They are counted as not rehearsable, with the reason.
Declared-input expiry is not re-decided: the windows are stored, and the
clock is not a change of policy.

## The limit

A rehearsal shows what the recorded calls would get. It says nothing about
calls that were never made.

The guard is `policy-rehearsal`.
