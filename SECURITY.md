# Security

## Reporting a vulnerability

Email <security@verax-ai.com>, or use GitHub's private vulnerability
reporting on this repository. Please do not open a public issue for
something that is exploitable; everything else is welcome in the tracker.

Useful in a report: the commit you tested, the platform and Node version,
what you did, and what you expected instead. A failing command is worth
more than a paragraph.

There is no PGP key for this address.

## What you can expect

Reports are handled under coordinated disclosure: 90 days from the first
acknowledged receipt, or until a fix is published, whichever comes first.
There is no rota. The one bounty is below. The mailbox is read; silence
after an acknowledgement is a bug in the process, not a policy.

## Break it, and we pay

Each valid report gets USD 100 and the reporter's name in the release notes
and in this file, unless you ask to stay anonymous. The budget is USD 500
in total. When it is spent, the offer ends and this section says so.

A report is valid when, against Verax 0.4.0 or later installed with
`verax install` as the README describes and running the default policy, a
user who is not an administrator (the account the agent runs as) can do one
of these:

- get the gate to allow a call that its policy refuses;
- run a tool call that leaves no decision record;
- change the service's code, keys or ledger.

Not covered: anything that needs an administrator or root account; an
elevated terminal the operator leaves open to the agent; local mode
(`verax init --local`), which is not a boundary; `verax desktop`, which is
not released; denial of service; and the issues already listed as known in
the release notes of the version you tested.

Report privately, with steps that reproduce on a clean machine. The first
valid report of an issue is the one that counts. Payment is arranged with
you once the issue is confirmed.

### Thanks

No valid report yet.

## HTTP downstreams

An HTTP downstream must require a credential that only the Verax service
holds, set in `headers`. An installed body (`verax install` writes
`VERAX_INSTALLED=1` into `verax.env`) refuses one that answers an initialize
without that credential, and a 2xx the probe cannot decide: the read times
out, the body passes 1 MiB before a JSON-RPC result or error, or the bytes
do not parse. `"error": null` counts as a result. The operator can record an
exception with `"unauthenticated": "acknowledged"` on that child; an
installed body then attaches it, and `verax doctor --env-file` warns. That
flag loads the file the way `verax serve --env-file` does. Local mode
(`verax init --local`, no `VERAX_INSTALLED`) only warns. Verax can check
that the downstream refuses an unauthenticated call; it cannot check where
else the downstream's own credential is stored.

## Supported versions

A security fix is published in the latest release.

A customer on the Business tier or above also receives the fix for the
release they run, for 12 months after that release's publication date, as
a patch release on the same line. Before 1.0 a line is a minor version:
0.8.x is one line.

Response times are in the customer's contract, not in this file.

## Scope

In scope: the published packages under `@verax-ai/*` and the
decision-record path that wraps Cedulon. The panel is in scope once it
ships.

Out of scope: a compromise of the operating system that hosts the body.
That limit is stated in `docs/THREAT_MODEL.md`.
