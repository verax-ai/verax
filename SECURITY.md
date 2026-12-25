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

We authorise good-faith testing of Verax on a machine of your own, with
your own accounts and data, within the scope and conditions of this
section. This does not cover our website, our mail, any other hosted
service, or anybody else's system.

### Thanks

- Levia: the probe of an HTTP downstream stopped at the first request. Fixed in 0.14.0.

## HTTP downstreams

An HTTP downstream must require a credential that only the Verax service
holds, set in `headers`. A body without a JWKS file refuses one that has
no credential in `headers`, that answers an `initialize`, a `tools/list`
or a `tools/call` sent with none of those headers (`downstream-http-credential-required:<prefix>`), or
whose probe cannot decide
(`downstream-http-credential-undecided:<prefix>`). A body with a JWKS
file refuses in the same cases when `VERAX_INSTALLED=1`. `verax install`
writes that into `verax.env`. The probe's `initialize` is the one the
real connection sends: the same client name and version, the same
capabilities, the same protocol version, and the same `Accept` and
`Content-Type`, with none of the configured headers. It reads the stream
as it arrives and counts only the message whose `id` is its request. A JSON-RPC `result` is enough
(`"error": null` counts), and a 2xx that times out after the headers,
passes 1 MiB before that message, or does not parse, is refused as
`downstream-http-credential-required`. Only 401 and 403 count as the
child refusing the probe. Any other status, a JSON-RPC `error`, a
connection error, or a timeout before the headers is
`downstream-http-credential-undecided`. The `tools/list` and the
`tools/call` go out only after a refused `initialize`, and since 0.14.0. The
call names a tool that does not exist. `"unauthenticated":
"acknowledged"` is the only way to attach it anyway, and that field is
part of the pin. `verax doctor --env-file` loads the file the way `verax
serve --env-file` does, fails when the probe sees a result or cannot
decide, and warns for an acknowledgement. Doctor does not open
`verax.env` unless the flag names it. `verax init --local` does not write
`VERAX_INSTALLED` and only warns; at attach that warning is one line on
stderr. The probe shows that the downstream refuses those three requests.
It cannot check another method, where else the downstream's own credential
is stored, or which process listens on the port: over plain `http` a process
that takes the port while the downstream is down is sent the credential.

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
