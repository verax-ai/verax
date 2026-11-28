# Session taint

An agent that can read private data, read content the operator does not control, and send data out can be steered by that content. Verax sees the calls of one session. After a call that reads untrusted content returns, a later call that can carry data out is held for an operator.

## What one session is

One session is the SHA-256 of the tenant key concatenated with the JWT `jti`. The body already refuses a token with no `jti` before any decision is written (`packages/body/src/server.ts`). Any other `jti` is a session, including one longer than 256 characters or one that contains a control character. The MCP transport is created with `sessionIdGenerator: undefined`, so MCP has no session id of its own. The `jti` is not part of the tenant key and not part of `principalInputs`. The inputs document stores the `jti`. The gate's key is the hash, so the same `jti` from two tenants or two issuers is two sessions.

Session tracking applies to a call that carries a `jti`. Every call through the served body does. An in-process caller of `proxy.call` without a `jti` is not tracked. Two tokens are two sessions, even when they share a subject. Revoking the `jti` ends the session because that token can no longer call. A new `jti` starts clean. Restarting the process does not: the body rebuilds taint from the ledger on the first labelled call. That rebuild reads each inputs file once, and it does not hold the admission queue, so a call with neither label is not stuck behind it.

## Labels

A tool is `reads-untrusted` when its result is content outside the operator's control, and `egress` when the call can carry data out. The policy key is `toolLabels`, a map of tool name to a list of those two names. A key that is present replaces every other source for that tool, including an empty list (the operator said neither). A missing key is not a label.

Resolution order:

1. The policy's `toolLabels` entry, when the key is present.
2. The downstream document's `labels` entry for that child, keyed on the prefixed name the gate sees.
3. The built-in defaults.
4. A downstream tool with no entry in either place is both labels, unless the policy sets `unlabelledDownstream` to `neither`. `verax doctor` names each of those tools (`downstream-unlabelled:`). A child with no `tools` list is named by its prefix, because doctor does not attach the child and cannot see its list.

Built-in defaults, applied in code, not written into `policy/default.json`:

| Tool | Labels |
| --- | --- |
| `message.read` | `reads-untrusted` |
| `message.send` | `egress` |
| `spend` | `egress` |
| `memory.get`, `memory.put`, `audit.explain` | neither |

There is no built-in web fetch. `egress: true` on a rule is still the host allow-list for `message.send`. It is not this label. A policy that does not mention `toolLabels`, `sessionTaint` or `unlabelledDownstream` keeps its hash: those keys are left out of the hashed document when they are absent. The runtime default is hold, and both labels for an unlabelled downstream tool.

## When a session becomes tainted

Taint starts when a `reads-untrusted` call returns and its primary effect row is written, including a `:threw` row. A deny before the tool runs does not taint. A result the result-class gate later withholds was still a return, and the session is tainted. The first such return is the source until the operator clears it. A later untrusted read does not replace that source.

The source id is `decisionRecordHash` of that call's decision record. The decision record's claim set is fixed, so the id is stored in the inputs document, which `inputsHash` binds. The same document carries `session` (the `jti`) and the labels that applied.

An egress call that is decided before the untrusted call returns is not held. The gate runs when that egress call is admitted, and the taint is recorded only after the untrusted call's effect row. Two calls in flight can pass that way. A caller that awaits the untrusted call sees the taint on the next egress call, because the return is noted before that call's promise resolves.

The first egress call in a clean session follows the policy, including the first call of an unlabelled downstream tool. That call can both read and send. The session is tainted when it returns, and the next egress call is held.

## The gate

The check runs after the policy, rate, tenant and data-class decisions, and only when that verdict is still allow or defer and the tool is egress. A tainted session is held. A deny stays the deny it already was (`no-rule`, `egress-blocked`, `scope-missing`, a spend bound, and the rest).

The default is hold. An allow becomes defer with reason `session-tainted`. A call the policy already held (spend, or a rule in approve mode) stays deferred with its existing reason, and the inputs still name the source. The wire text of every defer stays `deferred:approval-required:<ref>`.

`sessionTaint: "deny"` turns a tainted call into a deny with reason `session-tainted`. The tool does not run.

An operator approval of a held call runs the tool and is recorded as `approved-by-operator`. The taint stays, so the next egress call is held again. The approval copies `session` and `toolLabels` onto the allow and does not copy `sessionTaint`.

## Clear

Taint ends with the session, or when an operator runs `verax taint clear <stateDir> --session <jti>`. That command appends one line to `taint-clear.jsonl`. It does not take the ledger lock and it does not sign. The body copies each new line into a signed allow the next time a labelled call syncs: subject `verax.taint-clear`, reason `taint-cleared`, effect class `verax.control`, with an effect row. A line whose `atMs` is not a non-negative safe integer, or whose `atMs + 1` is not a safe integer, is skipped, and one stderr line names it; the calls keep going. Clearing a `jti` opens that session when it is the only one with that `jti`. The same `jti` on another tenant is not opened by that clear. Clearing the session key opens that one session. The same delay exists for a CLI halt. Nothing a tool call sends is read as a clear, and a second untrusted read does not reset the source.

A `taint-cleared` allow is not counted against the rate budget. `verax verify` treats it as a control record: it does not open or close a halt window, and it is not `allow-while-halted`.

## Explain

`verax explain <stateDir> <ref>` reads the ledger without taking `ledger.lock`. For a decision whose inputs carry `sessionTaint`, it prints the decision, the reason, the rule id, the rule text, and the source record id. `explain` in the library returns the same object when the inputs hash matches.

A call that carries neither label does not replay the ledger for taint. Replaying it on every `memory.get` would be a second full read beside the one the control sync already takes.

If that replay cannot parse the ledger, the call does not throw. An egress call the policy would allow is held, reason `taint-unreadable`, and no source id is invented. The next labelled call tries the replay again.

## The limit

Taint follows sessions this body can see: one tenant and one JWT `jti` on this process's ledger. An agent that splits work across sessions, or across tokens it controls, is outside this rule. Content a tainted session writes with `memory.put` does not carry the taint: a later session that reads it with `memory.get` starts clean. Content is not filtered. A shell that can write the state directory can write the clear file; that is the same bound as the halt switch, described in the threat model.
