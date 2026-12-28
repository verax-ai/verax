# What changed in 0.14.0

What 0.13.1 did in each case, and what this version does. [STATUS.md](STATUS.md) says what holds
today, with its limits; read [Upgrading from 0.13.1](STATUS.md#upgrading-from-0131) before you
upgrade.

## The panel

- **What it shows:** whether Verax is working, what waits for you, what was stopped and whether the
  records hold, with what each answer rests on. From there you can approve a held call, stop all new
  calls through this Verax, look a record up, and take a report of a period. A tool that is already
  at work is not interrupted.
- **Who gets in:** a passkey enrolled with a one-time code from the terminal. The panel listens on
  this computer only, on a port of its own, and an agent's token does not open it.
- **On an installed service:** a new install turns it on at `http://localhost:8790`, or at the next
  free port; `--panel-port` moves it and `--no-panel` leaves it shut, as an operator door at
  `localhost` does. An upgrade that finds your `verax.env` leaves it as it was unless the install
  line has `--panel-port` or `--no-panel`. The line that `verax install` prints can have
  `--panel-port` in it: put `--no-panel` in place of that flag and its number to keep the panel
  shut, which also removes the panel's identity files. In a window that is not elevated, `verax
  panel` prints the address, checks that the page belongs to the installed service and tries to open
  it.

## Upgrading an installed service

`verax install` over an earlier version now changes nothing and prints the two commands to run.
Between them the service is stopped. [The steps in full](STATUS.md#upgrading-an-installed-service).

- **First:** update the administrator's copy of Verax and type `verax install` from it while the
  service still runs. It names a setting the new version would refuse, or a file of your own in the
  program directory. Put that right before you go on. On Windows, copy a token that you put into
  your account's `agent-token` directory: the first command removes `agent.token` and `panel.json`
  there. End any other program that the account `verax-svc` runs: neither command does. On Linux and
  macOS, a file in the state directory that has a second name (a hard link) stops the install: put a
  copy of its own in its place.
- **Use the new uninstall:** on Linux and macOS, `verax uninstall --keep-state` of 0.13.1 can delete
  the service account. Run both commands from the 0.14.0 copy. If the older one has run already,
  read the steps in full before you install.
- **A copy to go back to:** make it between the two commands, while the service is stopped. Take the
  state directory with its keys, and the directories that `VERAX_KEYS_DIR` and
  `VERAX_MEMORY_HEAD_DIR` name, if you set them. Going back to that copy loses every record written
  since. 0.13.1 takes a panel pairing code or panel passkey as its own, so read [Going back to
  0.13.1](STATUS.md#upgrading-from-0131) first.
- **What stays:** records, record keys, rules, passkeys and the settings in `verax.env`, with the
  lines you added. A flag you give replaces its own setting and what hangs on it: a new port changes
  the audience made from the old one, `--panel-port` closes an operator door at `localhost`, and
  `--operator-door` takes a `VERAX_OPERATOR_BIND` away. The paths of the local token and its keys
  are written anew.
- **What changes:** the local issuer's key and the local agent token. A token made with the older
  key is no longer accepted, so clients that use the local token reconnect with the new one. It is
  good for 30 days: if you chose another length, give `--days` again. An issuer of your organisation
  is left as it is, and no local token is made for its clients.
- **An interrupted upgrade:** if either command stops half way, run both again.
- **A first install on Windows** that failed or was stopped can be finished: run the same command
  again, and if it refuses, do what it names. In 0.13.1 many such stops left a directory that every
  later install refused.
- **Uninstall:** on macOS it also works when the service is already stopped, and on Linux when your
  home is not under `/home`. It asks the system whether the service has stopped, and takes nothing
  away before it has. 0.13.1 went by the words of an error there, and could remove the program of a
  service that still ran. A file that the disk cannot look at for a moment is not taken for one that
  is gone: the command stops, and goes on from there when you type it again. On macOS it leaves what
  you have beside the code in `/Library/Verax`, which 0.13.1 deleted with the directory.

## Security

Most of these are fixes in how files in the state directory are read, written and checked. We have
received no report of any of them being exploited.

- **Revocation list:** when a line of `revoked-jti.jsonl` named a member twice, 0.13.1 used the last
  value, so a revoked token could stay usable. A protected request with an otherwise valid bearer
  token is now refused with `401 revocation-unreadable` until the line is repaired.
- **Approvals and queued commands:** a line that names a member twice is no longer used to approve
  anything. The approvals log stops the open; a queued command goes to
  `approval-commands.poison.jsonl` and is not applied.
- **Effect class:** `verax verify` now requires an ordinary effect row to have the class its
  decision allowed. 0.13.1 checked the signature and the effect hash of such a row but not its
  class, so it accepted a row that named another class if a key you trust for effects had signed it.
- **Revoked and expired tokens:** 0.13.1 checked the token for the HTTP request as a whole. Calls
  that were already waiting in the body, such as the rest of a batch, still ran after their token
  was revoked or had run out. The token is now checked again when a call's turn comes, and such a
  call does not run. A tool that has already started is not interrupted. Reported by Arrizki Sydiq
  (arizkis).
- **Downstream over HTTP:** before a body attaches such a server with a credential, it asks whether
  the server refuses a call without one. 0.13.1 asked with the first request of a session only, so a
  server that guarded that request and no other was attached as if it were guarded, and an agent
  that could reach it could call it past Verax. Where that request is refused, a tool list and a
  tool call now go out without the credential too. The body does not start unless each is refused or
  you have acknowledged that server; in local mode it only warns. Reported by Levia.
- **A downstream over HTTP that does not finish:** a call that reached its time limit left its
  connection open for as long as the server held it, so a server that hung could gather one for
  every call. At most 64 connections to one server now stay open whose call is over; one more closes
  the oldest. Once 64 cancellations and answers to its own requests, such as `ping`, wait for the
  server to take them, no more of these are sent until it takes one. This limit holds back no call.
- **Names on the panel:** the name of an agent, a tool or an approver is written out character by
  character where it holds something that draws nothing or turns the text around, on every screen.
  The approval card did this already.
- **What an agent is told of a disk fault:** when a file of the body could not be opened or written,
  0.13.1 passed on the text of the system error, with the path of the file and, in it, the name of
  the account the body runs in. The agent now gets the code alone, `storage-fault:EBUSY` for
  example, and stderr has the whole text. A call that carries a canary whose finding cannot be
  recorded fails as `canary-unrecorded`, also without the path.
- **Counts of refused requests:** requests that came at the same moment could take counts out of
  `metrics.json`, among them the only trace of refusals for which the disk had no room, and a full
  disk emptied the file. Where the file could not be written, a request without a token was answered
  400 or 500 in place of 401. The counts are now added up by one writer, and the answer does not
  depend on the file.
- **Shutdown:** a body that stops now makes the ledger writes that are waiting before it gives up
  the lock. An effect row that the disk still refuses then is named on stderr, and lost. 0.13.1 gave
  the lock up at once, so a second process could open the directory while they were still being
  written.
- **A queued approval that fails:** stderr now names each command that was not applied and where it
  is kept. One that was applied, but could not be noted as done, is no longer kept among the failed
  ones, where it would have been given once more.
- **Command queue:** queued approvals are taken under the ledger lock, and commands that could not
  be handled are kept. 0.13.1 deleted the file, with the remaining commands in it, when it could not
  write its log of refused commands.
- **Links in the state directory, Windows:** `install --force` sets the rights of the kept files
  anew. In 0.13.1 that followed a link placed there by the service account, so the rights of files
  elsewhere could change. A link in that directory now stops the command.
- **Very long tool names:** up to 0.13.1 a caller with a valid token could call a tool by a name of
  about 8,000 bytes or more. The call was refused, but the record of that refusal was too large to
  be read back, and `verax verify` answered `NOT VERIFIED` for that ledger from then on. A name of
  more than 1,024 bytes is now refused, as `tool-name-too-long` unless an earlier check has refused
  the call already, and each signed decision record is checked before it is written. A ledger that
  already holds such a record stays `NOT VERIFIED`. Reported by Jasdeep Bajwa, and by dChris.
- **Deeply nested and unusual values:** up to 0.13.1 any agent with a valid token could send
  arguments nested about 1,500 levels deep or more. In a range of depths that differs between
  systems, the call was signed as allowed and then failed before the tool ran. The ledger held an
  allow without its effect, and once the ledger held a record more than five minutes newer, `verax
  verify` answered `NOT VERIFIED`. The same happened after a tool had run, when its answer or its
  error held a value with no canonical JSON, such as a string cut in the middle of a character.
  Arguments nested more than 256 levels deep, and values with no canonical form, are now refused
  with a signed record. An answer is repaired or withheld before it is signed, so such a value no
  longer keeps a tool that ran from its effect row. A ledger that already holds such an allow stays
  `NOT VERIFIED`. The nesting was reported by Jasdeep Bajwa.
- **Canaries:** while a canary was active, one deeply nested call of about 160 KB kept 0.13.1 from
  answering anyone for some 40 seconds on our machine. The check now takes time in proportion to the
  size of the call.
- **A tool server that signs its own effects:** with `effectKeyPem` set for it, such a server could
  put anything beside its signed receipt, and 0.13.1 wrote that into the ledger too. When it could
  not be written, the call had run and its allow stood without an effect, so `verax verify` answered
  `NOT VERIFIED`. The ledger now keeps the signed body, up to 4,096 bytes, its signature and the key
  that is pinned for that server, and nothing else of the receipt.
- **Untrusted content after a restart:** when one session asks for such content, an operator
  approves it and another session fetches it, the second one is held back from sending. After a
  restart, 0.13.1 held the first one instead if the tool's server had signed the effect row. The
  record of the use now names the session that got the content.
- **Files that cannot be read:** when the disk could not say whether a halt switch, a revocation
  list or a passkey file is there, 0.13.1 took it for one that is not, and went on as if nothing was
  halted, revoked or enrolled. Each now counts as there until the disk can say otherwise. An
  enrolment that could not read the passkeys of before replaced them with the new one; it now fails
  and keeps them. One failed read of the ledger's lock ended every later call until a restart; it
  now fails that call only. While the halt switch cannot be written or looked at, `GET /api/halt`,
  the panel and the operator page now say that nothing runs, and why; a resume that cannot see the
  switch fails with `switch-unreadable`. The same went for a ledger file when the first piece of a
  ledger closed, which was emptied then, for the mark of a call that had started, for the head of
  the memory, for a pairing code, and for the `policy.json` of a directory that is set up again. An
  upgrade that failed could take the whole state directory away like this, with the ledger and the
  keys. A memory item whose file could not be read for a moment was taken for one that had been
  changed, and the body was halted; such a call now fails, and nothing is halted. The operator
  command `verax memory rehead`, run while the disk could not say whether the memory's commits were
  there, signed a head for an empty memory; it now fails.
- **A setup or an install that fails:** `verax init --local <stateDir> --force` now puts back what
  it had written over: the keys, the key set, the token and the settings. `verax install` puts back
  the settings and `install.json`; the keys and the token of the service it was setting up are made
  anew by the next install. On Linux and macOS an install does not begin while anything stands where
  its service file goes, nor on Linux while another program has a systemd unit `verax`; 0.13.1 wrote
  over such a file, and through a link. A file that somebody changed meanwhile is left as it is, or
  kept beside its place. That one, and one that could not be put back, is named on stderr. Nothing
  locks these files, though: run one such command at a time, and save nothing in them while it runs.
  When the service of the failed install cannot be stopped, its files stay, and stderr names the
  command that goes on from there. An account that cannot be deleted is named with the command that
  deletes it. 0.13.1 took away only what was new, so a setup that stopped halfway could leave a new
  key beside the old key set.
- **A halt switch that comes back:** when the file `halted` was put back after a resume, from a
  backup for example, 0.13.1 refused every call while its signed record went on saying that the body
  runs. The halt is now signed as well.
- **A checkpoint file that is gone:** the witness of 0.13.1 began a second chain at epoch 0 when
  `checkpoints.jsonl` was missing. It now refuses with `checkpoint-unreadable` while its own log
  names an earlier checkpoint. Put the file back from a copy.
- **Commands typed with sudo:** files that `sudo verax halt`, `unlock`, `canary`, `taint clear` or
  `memory rehead` wrote belonged to root, and a service with an account of its own could not read
  them. After `canary add` it refused every call. A link that the service account had put in the
  state directory could also lead root's write to another file. These commands now write as the
  owner of the directory, with the groups that account has. Where root may not change its account,
  `halt` writes as root and says so, and the others stop. With `VERAX_ROOT_BODY=1`, which is for a
  body that itself runs as root, they write as root as before.
- **Two tools of Windows that do not answer:** `verax` asks `net session` and `whoami` whether the
  window is elevated. 0.13.1 waited for them without an end and said nothing. Each now has 30
  seconds; when `whoami` has not answered by then, the command says so and ends with exit code 78.
- **Lost keys:** when signed records are there and the keys are not, for example because
  `VERAX_KEYS_DIR` was left out, 0.13.1 made new keys and wrote on, and the ledger no longer
  verified. The body and the commands now stop with `record-key-missing`.
- **Revoked tokens:** a line in `revoked-jti.jsonl` that names no token, for example because `jti`
  was mistyped by hand, was passed over, and the token it was meant for stayed valid. Every token is
  now refused until the line is repaired, as with a line that is cut off.
- **Customers of one issuer:** a token's `tenant` or `org` claim keeps the memory, the inbox and the
  `_ref` names of an issuer's customers apart. When the claim that names the customer was not text,
  a number for example, 0.13.1 left it out in silence, and customers with the same `sub` could read
  each other's inbox, and read and overwrite each other's memory. Such a token is now refused with
  `401 tenant-claim-not-text`, or with `org-claim-not-text` where no `tenant` is given. `null` and
  an empty text name no customer, as before.
- **Approving while the body is stopped:** in 0.13.1, `verax approve` of a held spend with the body
  stopped wrote the effect row without a signature, and `verax verify` answered `NOT VERIFIED` for
  that ledger from then on. The row is now signed. A ledger that already has such a row stays `NOT
  VERIFIED`. 0.13.1 also made new keys when all four key files were missing. The command now stops
  when it finds no record key, and when the key there did not sign the hold. A held spend whose row
  names the rule of another tool is refused, with the body running or not. Reported by Levia.
- **Kept state on Linux and macOS:** `uninstall --keep-state` of 0.13.1 can delete the service
  account and leave the state directory to its user number. An account made later can get that
  number, and with it the ledger and the record keys. 0.14.0 keeps the account and the group. If you
  have run the older command, the upgrade notes say what to look at before you install. Levia
  reported this too, and the upgrade notes are better for it.

## Added to verification

- **Extract roots and conditions:** `verax verify` says which kinds of key answered for the effect
  rows, how many rows each has and where the key came from, and lists what the files cannot show.
  `--json` identifies each key by its SHA-256 fingerprint. The last line can read `VERIFIED
  (internal consistency only; conditional: …)`. A condition alone changes the exit code only with
  `--require-unconditional`.
- **No bare `VERIFIED`:** with every key pinned, a checkpoint that covers the newest record and its
  anchor receipt verified, the last line of `verax verify` now says `rollback not checked: the
  anchor service was not asked for a newer checkpoint`. 0.13.1 could end in a bare `VERIFIED` there,
  also for files that had been set back to an older anchored checkpoint. The new line changes
  neither the exit code nor `--json`. A script that compares the whole last line needs a change.
- **A ledger in use:** `verify` and `report` read a ledger that is being written to as it was at one
  moment. If the files change so fast that no such moment is found, the result is `NOT VERIFIED`
  with `ledger-unsettled`: run it again.
- **A clock that was set back:** the records and counts asked for a period could leave out rows when
  the computer's clock had been set back. The rows were in the ledger and `verax verify` read them.
  The panel now reads records by their place in the ledger. Counts for a period are exact too,
  except in ledger files that an older version closed: there a clock set back by more than a minute
  can still hide a row.
- **A full or failing disk:** a ledger line that does not reach the disk is taken off the file
  again, and its call fails. A call that fails with `effect-unrecorded` did reach the tool: look at
  what it did before you repeat it. 0.13.1 left what there was of the line, and the next one was
  written behind it. When it cannot be taken off, no new call is taken until the body is started
  again, and the panel says so. The free space is now checked again when a waiting call's turn
  comes. In 0.13.1, after the disk had been full and had space again, some calls could run without a
  decision record that can be read. Reported by Arrizki Sydiq (arizkis). When the disk refuses what
  goes with a safe row (its line in `evidence-copy/`, the heartbeat, its index line), the row still
  counts: the rest is written before the next decision and before a tool starts. In 0.13.1 one such
  refusal could leave an allow without its effect, which `verax verify` then reported for good. A
  start on a full disk ends with one line that says so. In 0.13.1 a lock or a rule file that such a
  start had left half written could keep the body out until somebody removed the file. Now the body
  tries to take such a lock away at once, and completes such a rule file at the next start. A first
  set of keys that the full disk cut short can still be refused, and STATUS says what to do then.
- **What an approval costs:** before an approval is signed, the decisions and the inputs of every
  piece of the ledger are read, because a line with a repeated member name anywhere in them has to
  stop it. So it takes longer as the ledger grows. On our Windows machine the median was 17 ms
  behind 600 decisions, where 0.13.1 took 5 ms, 98 ms behind 10,000, where it took 17 ms, and 367 ms
  behind 40,000. Other calls waited for up to 67 ms meanwhile. A call that needs no approval takes
  about as long as in 0.13.1.
- **Approvals that nobody used:** an approval is a signed allow. The tool starts only when the agent
  comes back for the call in time and the checks at that moment pass. (Nobody comes back for a
  `spend`: its effect is written with the approval.) 0.13.1 did not record that second moment. So
  once the ledger held a record more than five minutes newer, `verify` named an approval that nobody
  used as an allow without its effect and answered `NOT VERIFIED`. The body now signs one more
  record, `approval-taken-up`, before the tool starts. `verify` counts an approval without that
  record as unused, which is no problem, and names one that was used and has no effect. An approval
  that an earlier version signed is judged as before, until its call is started under this version.
- **A file that another program has open, on Windows:** a virus scanner, a backup or a plain copy
  can keep others from writing to a file while it reads it. In 0.13.1 the write failed at once.
  Copying the state directory of a running body could leave calls that ran without their effect row,
  which `verify` then reported for good. A write now waits about two seconds before it fails, unless
  the file was blocked for that long already. An effect row that cannot be written even then is
  kept while the body runs, and written before the next decision.
- **The evidence copy:** a body that ended between a row and its line in `evidence-copy/` left the
  copy without that line for good, and `verax doctor` reported it at every run. The next start now
  adds to a copy the lines that it lacks, also in its middle and in the parts of the ledger that are
  closed. A copy that an older version left with a gap is completed at the first start of 0.14.0. A
  copy that says something else than the ledger is left as it is, for `doctor` to name.
- **`verax doctor` beside a body at work:** 0.13.1 read the ledger first and its copy and index a
  moment later. On a busy body it could then say of a sound ledger that it was shorter than its
  evidence copy, which is what a ledger that somebody has cut looks like. When the files differ
  while a body can be writing, `doctor` now looks again for up to two seconds before it names a
  fault.
- **The records behind the newest checkpoint:** once a second ledger file was closed, `verax verify`
  named too many records as covered by no checkpoint. It now counts from the last record that a
  checkpoint names.
- **Approvals given while the body runs:** `verax approve` writes them to a queue. In 0.13.1, on
  Linux and macOS, one of two commands that started a new queue at the same moment could be written
  over, and on every system a command that came while the body was taking the queue could be lost,
  after `approve-queued`. Nothing was allowed by that: the held call stayed held. A command is now
  written again when the queue was taken. `approve-failed` says when it could not be queued, and
  when it can stand in the queue all the same and be applied. One that the body takes from the queue
  and then refuses is named on stderr with its reason, and a queue that it could not read is tried
  again after a start; 0.13.1 did neither.
- **An approved call after a power cut:** 0.13.1 marks that the call has started in a file that it
  does not sync. When the power went while the tool ran, or right after it, the mark could be gone,
  and the same call ran a second time on the one approval. 0.14.0 writes the use of an approval to
  the ledger, on the disk, before the tool starts. A retry is answered from the effect row, or with
  `outcome-unknown` where there is none.
- **A power cut soon after a ledger file closed:** at 50,000 decisions or 200 MiB the body goes on
  in a new file. In 0.13.1 a power cut in the seconds after that could leave the list of these files
  empty, and the ledger did not open again. These are now on the disk before the body or the command
  goes on: the list, the second copy, new keys and the directories they stand in, passkeys and the
  ones you removed, pairing codes, a halt, a queued approval and its answer, and what a setup or an
  install writes. On Windows and on some file systems, a power cut can still lose a file that is
  seconds old.
- **`verax verify` beside a body at work:** 0.13.1 could answer `NOT VERIFIED` for a sound ledger,
  because it read effects of calls whose decisions had come after it had read the decisions. That is
  no fault any more.
- **A crash during a halt or a resume:** each writes two rows. When the body ended between them,
  0.13.1 left the first without the second, and `verify` answered `NOT VERIFIED` once the ledger
  held a record more than five minutes newer. The next start now writes the missing row. A call that
  was cut off while its tool ran is still named: whether the tool did its work is not known.
- **A crash or a full disk during `memory.put`:** 0.13.1 could leave an object that no signed commit
  named, and the next `memory.get` of that item took it for tampering and halted the body. When the
  commit or the signed head could not be written, memory closed, and the next `memory.get` halted
  the body as well. An item now counts from its signed commit on. A put that fails before that
  changes nothing, and memory stays open.
- **Files that grow by a line:** the halt history, the queued approvals, the checkpoints, the
  anchors, the messages of an outbox and others. A line that a crash or a full disk had cut short
  took the next one with it in 0.13.1. For the checkpoints of a witness that meant that none was
  signed until the file was repaired by hand. Each line now begins on a line of its own. Among the
  checkpoints, the anchors, the starts and the messages of an outbox, what a full disk took of a
  line that it then refused is overwritten with empty lines, unless another process wrote at the
  same moment.
- **A power cut:** when the ledger is next opened, a last line that was never finished in a log it
  still writes to is moved to a `.torn` file beside that log. A whole line that only lacks its
  newline gets it, and an unfinished index line is made again from the records. 0.13.1 could fail to
  start after such a crash, or write the next record behind the unfinished one. The memory log is
  repaired in the same way when its signed head confirms the lines before the last one; in 0.13.1
  such a line closed memory until the file was repaired by hand.
- **`verax reconcile` on a ledger that has rotated:** it now reads the effects of every ledger file.
  0.13.1 read the first one only. After a rotation, at 50,000 decisions or 200 MiB, a call that did
  run could be listed as `ghost`. If you reconciled a ledger with a `pieces` directory, run that
  period again.
- **`verax reconcile` with an empty statement:** a period without a transaction is now compared for
  the window you name, with the usual tolerance on both sides. 0.13.1 dropped the window you named
  and listed every effect it had read as unpaid or unsent.
- **A separate witness key for effect rows:** the witness makes `witness-extract.private.pem` on its
  first start and keeps the older key for checkpoints. Where its `keys` directory is read only, the
  new pair has to be there first.
- **Reader options for `verax report`:** `--key`, `--effect-key`, `--witness-key`,
  `--checkpoint-key` and `--legacy-epochs-until`, with the meaning they have in `verax verify`.
- **Memory log:** the reader accepts commits and heads that sign their hash schema, SHA-256 or
  SHA-512. This version still writes the earlier form.
- **Update notice:** off by default. With `VERAX_UPDATE_CHECK=1` the operator door page and the
  panel say when a newer `@verax-ai/body` is on npm. Nothing is installed.

## What to check when you upgrade

[Upgrading from 0.13.1](STATUS.md#upgrading-from-0131) lists what to back up, what to look at before
you stop the older body, and what changes for an operator door at `localhost`, a downstream over
HTTP, a witness, an issuer, scripts and programs. For an installed service, [Upgrading an installed
service](STATUS.md#upgrading-an-installed-service) has the commands and their order.
