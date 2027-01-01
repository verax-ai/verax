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
There is no rota. The mailbox is read; silence after an acknowledgement is a
bug in the process, not a policy.

## Bug bounty

**The bounty offer has ended.** Its budget of USD 500 is promised in full, to
reporters who wrote to us before we paused the offer on 28 December 2026. We
will make every payment we have promised. A report sent since that notice
earns no bounty.

Please keep reporting: every report is handled as described above. When we
release a fix, we may name those who reported the issue in the release notes
and in this file, with their permission.

What we want to hear about first is a way for a user who is not an
administrator (the account the agent runs as) to do one of these, against the
latest release, installed with `verax install` as the README describes and
running the default policy:

- get the gate to allow a call that its policy refuses;
- run a tool call that leaves no decision record;
- change the service's code, keys or ledger.

Local mode (`verax init --local`, and `verax install` in your own account) is
not a boundary, and neither is an elevated terminal that the operator leaves
open to the agent.

We authorise good-faith testing of Verax on a machine of your own, with
your own accounts and data, also outside the three cases above. This does
not cover our website, our mail, any other hosted service, or anybody else's
system.

### Thanks

These reporters agreed to be named. Fixed in 0.14.0:

- Levia: the probe of an HTTP downstream stopped at the first request; the
  approval of a held spend while the body was stopped wrote an unsigned row;
  on Linux and macOS, `verax uninstall --keep-state` could leave the state to
  a user number without an account.
- Arrizki Sydiq (arizkis): calls that were already waiting ran after their
  token was revoked or had run out; after a full disk, a call could run
  without a decision record that can be read.
- Jasdeep Bajwa, two issues: a very long tool name, and arguments nested very
  deep. Each could leave a ledger that `verax verify` answers with
  `NOT VERIFIED`.
- dChris: the very long tool name as well.

## HTTP downstreams

An HTTP downstream must require a credential that only the Verax service
holds, set in `headers`. A body without a JWKS file refuses one that has
no credential in `headers`, that answers an `initialize`, a `tools/list`
or a `tools/call` sent with none of those headers (`downstream-http-credential-required:<prefix>`), or
whose probe cannot decide
(`downstream-http-credential-undecided:<prefix>`). A body with a JWKS
file refuses in the same cases when `VERAX_INSTALLED=1`. An administrator's
`verax install` writes that into `verax.env`. The probe's `initialize` is the one the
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
stderr. A probe that passes shows that the downstream refuses those three
requests.
It cannot check another method, where else the downstream's own credential
is stored, or which process listens on the port: over plain `http` a process
that takes the port while the downstream is down is sent the credential.

## Supported versions

A security fix is published in the latest release.

A customer with a yearly contract also receives the fix for the release
they run, for 12 months after that release's publication date, as a patch
release on the same line. Before 1.0 a line is a minor version: 0.8.x is
one line.

Response times are in the customer's contract, not in this file.

## Scope

In scope: the published packages under `@verax-ai/*` and the
decision-record path that wraps Cedulon. The panel is in scope.

Out of scope: a compromise of the operating system that hosts the body.
That limit is stated in `docs/THREAT_MODEL.md`.
