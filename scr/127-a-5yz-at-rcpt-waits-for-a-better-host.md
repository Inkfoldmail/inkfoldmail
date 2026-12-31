# SCR-127: A 5yz at `RCPT` waits for a better host that failed for now

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-30**, to take effect when this file is on `main`. Read whole by the CTO; its Fable 5.2 check is back (of the draft, off the repository, before pull request 319; the review posted on pull request 319 is the second). Not reviewed by a cryptographer (nothing here is cryptographic) or any other human
- Date: 2026-12-30
- Author: drafted for the CTO by an agent
- Spec sections changed: none. `spec/SPEC.md` B5.4 says nothing on the choice of a host
- Accepted requests changed: SCR-098, decision 2 (one cell of the table and two sentences behind it)
- Protected parts touched (B0.9): none. SCR-098 names the outbound TLS decision table, which this does not touch
- Invariants: none is changed
- Human review needed: none beyond the CTO
- Sources: SCR-098; SCR-097, "The order"; `crates/inkfold-mta/src/queue.rs`; `plan/status/T24b.md`; RFC 5321, 4.2.5 and 5.1 (`vectors/third-party/smtp/rfc5321.txt`)
- Line numbers: `main` as read on 2026-12-30. `098:58` is line 58 of `scr/098-smtp-client-dialogue.md`

*Ruled*: a working ruling of the CTO. *Judgment*: an opinion. *Recalled*: from memory.

## Summary

SCR-098 records a 5yz at `RCPT` as failed at once, from any host. A backup host with an out-of-date user list or relay list can then bounce a message that the primary would have taken at the next attempt. This request keeps "no further host" and records such a 5yz as "for now" when a better host failed for now in the same attempt.

## Why

1. The primary (preference 10) answers 451 to `RCPT`. How common that is (greylisting): *recalled*.
2. The client tries the next address, as RFC 5321, 5.1 asks ("MUST be able to try (and retry) each of the relevant addresses in this list in order").
3. The backup (20) answers 550 to `RCPT`.
4. By `098:58` the outcome is `Failed`. The member gets a bounce, and the primary is not asked again.

The same happens today when the primary is down and the backup answers 550.

## The change (*ruled*)

**`098:58`, last column. Now:**

> At `RCPT` and after the final dot: `Failed(Some(code))`. At the greeting, `EHLO`, `MAIL` and `DATA`: **the caller decides,** also whether to try the next MX

**Proposed:**

> After the final dot: `Failed(Some(code))`. At `RCPT`: no further host is tried for this recipient in this attempt, and the outcome is worked out over the hosts of the attempt, this one as the last. A refusal for good counts if no host with a better MX preference failed for now in the attempt (no connection, a host that was skipped, a fault, a 4yz, no TLS, or a 5yz that the caller judges so). If one counts, the outcome is `Failed` with the code of the best host that counts, the first tried among equals; else it is `Deferred`, with the code of the best host that failed for now, if it gave one. At the greeting, `EHLO`, `MAIL` and `DATA`: **the caller decides,** also whether to try the next MX

**What "a 5yz that the caller judges so" means** is fixed by card T24f1's table (a 5yz at the greeting or `EHLO` is "for now" for this purpose; at `MAIL` and `DATA` it is for good) and by this request's two tests on it (the 554 at the greeting, and the primary's 5yz at `MAIL`, under "Tests"). The card keeps that table; a change of it is a change of this request.

**`098:66`. Now:**

> What is fixed here for it: the last column above, with a 5yz after the final dot as "failed for good" (O-12).

**Proposed, added behind it:**

> A 5yz at `RCPT` ends the hosts of the attempt for that recipient: no later host is asked. Whether it is recorded as "failed for good" is worked out as the table says.

**And one more sentence behind it:**

> A *Later* before the caller's "go" is `Deferred(code)` when it is recorded; whether another host is tried first is the caller's.

`098:59` says `Deferred(code)` flat. The reading that this column is what is recorded when it is recorded, and that the next host is open (`098:352`, `098:362`), is what step 2 of "Why" rests on.

**One line for S1 and O-1:** where SCR-098 says that a 552 at `RCPT` that is not behind an accepted one is "failed for good", it is so as decision 2 has it for a 5yz at `RCPT`.

## Every "for good" of SCR-098

| Line | Where | Text | Changed? |
|---|---|---|---|
| 26 | S1 | "else \"failed for good\" (O-1)" (552 at `RCPT`) | changed in meaning by the one line above; the words stay |
| 58 | decision 2, the table | names no "for good"; the cell that says `Failed` | changed, above |
| 66 | behind the table | "a 5yz after the final dot as \"failed for good\"" | kept; two sentences added |
| 96 | alternatives of decision 2 | "The client says \"failed for good\"" | not changed: it is about the client, whose values stay |
| 147 | alternatives of decision 4 | "**For good, for that host (ruled)**" (8BITMIME) | not changed |
| 288 | the list of results | "failed for good, failed for now" | not changed |
| 370 | O-1 | "otherwise \"failed for good\", like any 5yz" | changed in meaning by the one line above; the words stay |
| 382 | O-12 | "\"Failed for good\"" (after the final dot) | not changed |
| 414 | the row of the decisions log | "else \"failed for good\"" | a record, not edited; this request brings its own row |

Also read and not changed: `098:88` (after the final dot), `098:321` (the text for B5.4: "A 5yz before `RCPT` is judged by the caller", still true).

## Outside this request

- `crates/edge-out/src/client.rs:90` says "At `Rcpt` and `FinalDot` it is for good". The client's values do not change; the comment goes stale. Card T24f1 owns that one line.
- `plan/status/T24b.md` is a handoff, a record: not edited. Card T24f1 names this request instead.

## What it costs

A true 5yz of a backup is told late while the better host fails each time, at the latest when the queue ends after 5 days (`spec/SPEC.md` B5.4).

**Not changed, and a known cost:** a best host's 5yz at `MAIL` or `DATA` is still followed by the next host, which may take the message and bounce it later (`098:95`: "A 554 greeting of one MX says nothing about the next one").

## Not taken

| Option | Why not (*judgment*) |
|---|---|
| Try the next host after a 5yz at `RCPT` | A primary's 550 for an unknown user would be followed by a backup that takes everything and bounces later; the member would read `delivered` |
| Record a 4yz at `RCPT` at once, and ask no other host | 421 and 452 are not about the mailbox (RFC 5321 gives 452 for "too many recipients") |
| Leave SCR-098 | The wrong bounce above |

## Tests (card T24f1)

A better host's 451 at `RCPT`, then 550 at `RCPT` of a worse one: `Deferred(451)`. A better host skipped or not connected, then 550: `Deferred`. 550 at `RCPT` of the best host: `Failed(550)`, and no further host. Equal preference, one failed for now, one 550: `Failed(550)` (equal is not better). After the final dot, 550 behind a better host's failure for now: `Failed(550)`. A 554 at the greeting of the primary, then 550 at `RCPT` of the backup: `Deferred(554)`. A primary's 5yz at `MAIL`, a second host's 4yz, a third host's 550 at `RCPT`: `Failed` with the primary's code.

## The row for the decisions log

> | 2026-12-30 | **SCR-127 accepted: SCR-098, decision 2, is amended for a 5yz at `RCPT`.** No further host is asked about that recipient in that attempt; the outcome is worked out over the hosts of the attempt: a refusal for good counts only if no better host failed for now, else it is deferred. A *Later* before the caller's \"go\" is deferred when it is recorded, and whether another host is tried first is the caller's. | CTO, under the CEO's delegation | A backup's out-of-date list must not bounce mail that the primary would take | Trying the next host after the 5yz; recording a 4yz at `RCPT` at once | None known. A true refusal by a backup can be told up to 5 days late |

## Not checked

Nothing was built or run. What other mail servers do was not looked up. `scr/098` was read at the lines named and their neighbours, not from end to end. The merged tests of T24b were not searched for this change; the client's values do not change.
