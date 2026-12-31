# SCR-139: A planned stop of `edge-smtpd`

- Status: **proposed**, 2026-12-30. Nothing here is in force but the CTO's ruling of that day: **a test install treats a stop
  as a crash** (no signal handler, no new package, no `unsafe`). The signal handler, its sandbox calls and the new reply row
  are decided at G3 before real mail. Not reviewed by a cryptographer (no cryptography is touched)
- Date: 2026-12-30
- Author: agent for the CTO (Sonnet 5.6)
- Spec sections changed: B5.1 (replies)
- Protected parts touched (B0.9): "the SMTP state machine, extensions and smuggling rules": new cases on the wire
- Human review needed: none beyond the CTO
- Sources: T12, deliverable 32; card T12c5c; SCR-029, "Replies of later cards, not in this table" ("A planned shutdown of the
  edge"); T12, OP-34; SCR-107, R7; T15, rule IV; `plan/status/T12c2a.md`, ruling 3

## Summary

No accepted text gives what a sender gets while the edge stops, how long a message in hand may take, or how the process
learns that it should stop. This request gives options for the three. Its recommendations are not rulings.

## 1. How the stop is heard

**The merged daemons hear no signal.** A signal ends the process as a crash does (card T13; card T15g; `vault-auth`,
`plan/status/T22d3b.md`). `edge-spool`'s listener takes a future `quit` and has no product caller.

**What `edge-smtpd` has:** `tokio` with `io-util`, `macros`, `net`, `rt`, `sync`, `time`, and on Linux `libc` and `rustix`. tokio
1.55.1's feature `signal` needs `signal-hook-registry`, which is not in `Cargo.lock` (*read*). The signal calls of `libc` and of
`rustix` 1.1.6 that were looked at are `unsafe fn`, which our crates forbid, and no safe `signalfd` was seen there (*read*, not
an exhaustive search). So, as far as that search went, a signal cannot be heard without a new package (*worked out*).

| Option | What it is | Cost |
|---|---|---|
| H1 | No handler. A planned stop is the crash that the edge is built for | Deliverable 32 is given up. No `421`: RFC 5321, 3.8, says that a server forced down "SHOULD attempt to send" one; the client treats a lost connection as a `451`. No mail is lost: `250` follows the durable commit (B5.3; SCR-042), shown by T12c5b1's kill test |
| H2 | `tokio` feature `signal` | A new package (G3: its owner, age and licence are not checked here). The filter's list has no `rt_sigaction` and no `rt_sigreturn`, so it changes (*recalled*); what else delivery needs was not traced |
| H3 | A stop told by something else (a file that is watched, a socket) | A new surface, a new place in the sandbox view, and each supervisor has to speak it |

**Ruled for test installs: H1.** **Recommended for real mail:** H2, decided at G3 (*judgment*, medium). H3: no.

The rest of this request holds for H2 (or H3).

## 2. What a sender gets

**A new connection:**

| Option | Reply | Note |
|---|---|---|
| N1 | The listening socket is closed: TCP refused, no reply | Deliverable 32's "no new connections". The sender queues and retries (RFC 5321, 4.5.4.1). No row |
| N2 | `421 4.3.2 <name>` as the opening line, until the process ends | Says why; the form of row 2; one more row and code |

**Recommended: N1** (*judgment*).

**An open session, the code:**

| Option | Reply | For | Against |
|---|---|---|---|
| C1 | `421 4.3.2 <name>` | RFC 3463 names the case: "immanent shutdown, excessive load, or system maintenance" | The limits of rows 2 and 26 use it too |
| C2 | `421 4.3.0 <name>` | What row 41 sends when the service must stop | Row 41 is a defect of ours; the two look the same to us |
| C3 | `451 4.3.0` for a message in hand, then `421` | The message gets its own answer | Two replies to one command, and the client may not be waiting for one |

**Recommended: C1** (*judgment*).

**The row for SCR-029.** The number is provisional: 41 is the last accepted row, and the proposed SCR-118 takes 42 to 45.

| Row | Case | Reply | Session | Source |
|---|---|---|---|---|
| 46 | A planned stop | `421 4.3.2 <name>`, at the moment given below; no `250` for a message that was not committed | closes | RFC 5321, 3.8: after the server detects the need to shut down, "after the server receives any command or, if necessary, asynchronously" |

**By phase, under bound B0 of section 3:**

| The session is | What it gets |
|---|---|
| In the TLS handshake | A close, no reply (nothing is sent in the clear, as row 15) |
| Waiting for a command, with or without an open transaction | Row 46, at once |
| Receiving message data (`DATA` or `BDAT`) | Row 46, at once |
| After the end of the data, `Commit` not sent | Row 46 in place of the message's reply; `Commit` is never sent |
| `Commit` sent | Its own reply first (`250`, or after 60 s `451 4.3.0`, SCR-107), then row 46 |

This is the rule of `edge-spool` (T15, rule IV). Without `Commit` the message is certainly not stored (SCR-107, R7). The `421`
is written with one try and no wait, as after a passed deadline (SCR-029, rule 16; *judgment*). Under B1 the fourth line
becomes the fifth: the message runs on, within the times of SCR-107, R7.

## 3. The bound

No accepted text gives a stop time: OP-34 has no number, and card T45 gives none for a unit.

| Option | What may finish | Bound | Source of the number |
|---|---|---|---|
| B0 | Only a message whose `Commit` was sent | 60 s | SCR-107, R7, `Commit` to `Stored`; `Deadlines::answer` in `edge-smtpd`'s `handover.rs` |
| B1 | Every message whose data has ended | 540 s | SCR-107, R7, the two times together |
| B2 | Every message, data still coming too | none: the 10 minutes are between bytes, not a total (SCR-029, rule 16) | not a bound |

**Recommended: B0** (*judgment*): no new number, and what is cut was certainly not stored. What would change it: large messages
cut at each upgrade being a nuisance (B1).

The bound must be consistent with:

- `edge-spool`'s 300 s for a hand-over (T15): under B0 a hand-over without `Commit` is cut, so it does not enter; under B1 it
  does;
- the signer's limit of 5 s, by which a handshake thread can outlive its session (`plan/status/T12c2a.md`, ruling 3): the bound
  is larger, the process waits for such a thread no longer than the bound, and nothing in it may panic afterwards;
- the last reply and the close (`LINGER`, 1 s) and the last log lines (`LAST_LINES`, 1 s);
- the supervisor's stop time, which must be longer than the bound plus these (not given in T45);
- `edge-spool`, which must still run while the bound runs, so `edge-smtpd` is stopped first.

## 4. The end

A stop that was asked for ends with exit code 0; every other end is a failure code (cards T13 and T15). One log line at the
start of the stop, with no data (INV-7). A second signal does nothing; the manager's kill is the backstop.

## The text B5.1 gains

Not ruled; decided at G3 with the handler. With H2 and B0, under "Limits":

> **A planned stop.** The edge takes no new connection. A session whose message was handed over and not yet answered gets that
> answer first. Every session then gets `421 4.3.2` and is closed; a TLS handshake is closed without a reply. The process ends
> at most 60 s after it was asked.

For a test install (ruled):

> A planned stop of `edge-smtpd` is not told apart from a crash: connections are closed without a reply.

## Effects elsewhere

SCR-029, the line "A planned shutdown of the edge": gains "see row 46" when the row is accepted. Card T12c5c: the test-install
half. T12, deliverable 32: withdrawn for test installs, owed before real mail. T45, before real mail: the units need a stop
time above the bound, and `edge-smtpd` stopped before `edge-spool`.

## Tests

For a test install there is no new code. A crash at each state loses no accepted message: card T12c5c, which rests on
T12c5b1's kill test.

For the card that builds the handler:

| # | Test | Fault it must notice |
|---|---|---|
| 1 | Stop, then connect | The socket still listening |
| 2 | An idle session, one after `RCPT`, one with data ended and no `Commit` | A close with no `421`; a wait for the client; a `Commit` sent |
| 3 | Stop in the middle of `DATA` | A `250`; a `Commit` sent after the stop |
| 4 | Stop with `Commit` sent and `Stored` held, then released | A stored message answered with an error; `250` before `Stored` |
| 5 | `Stored` held past 60 s | A process that does not end |
| 6 | Stop during a handshake whose signer is slow | An end that waits past the bound; a panic |
| 7 | The started program gets the real signal under the sandbox, on both processors | The filter killing the process; an exit code other than 0 |
| 8 | The log of 1 to 6 | An address, a path or a size in a line |

## What this does not decide

The stop of the other daemons; `ready` or health during a stop (no text has it); what `edge-gate` does.
