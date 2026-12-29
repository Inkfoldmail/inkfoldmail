# SCR-005, Part 1: Outgoing mail: the queue, the hand-over to the edge, and an unknown outcome

- Status: **Proposed.** The CTO took R1 to R12 as the working reading on 2026-12-29. The Fable 5.2 check of 2026-12-29 says "accept after changes"; its points are worked in here. It is accepted only after the CTO has read it whole, because it touches a protected part. **The CEO answered two questions on 2026-12-29;** the words, and what the CTO reads in them, are under "Questions". Not reviewed by a cryptographer
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO
- Spec sections changed: B5.4 ("Submission states", "Delivery"), B5.3 (the bytes of `OutStatus` and `Submit`, four new frames, one sentence in "Semantics"), B5.5 (table `submission`, a table in `system.db`), B3 (the drawing), B3.1 (rows `edge-spool` and `edge-out`), B2.3 (one new row). SCR-059: a fifth directory
- Protected parts touched (B0.9): the EVP semantics (B5.3). INV-11 and INV-4 (B1.2), only through question C2
- Human review needed: the CTO for R1 to R12. The CEO for C1 (what the member sees): answered on 2026-12-29. For C2: the CEO allowed the server to keep sending a member's queued mail while they are logged out; that this means the four calls, and what they return, is the CTO's reading. B6.9 for one point: the edge's journal is not encrypted because it holds no address (R5)
- Sources: B1.2, B1.3, B2.3, B3.1, B5.3 to B5.5, B7; SCR-036, 038, 042, 043, 054, 055, 057, 059, 060, 061 (accepted); the CEO's directive of 2026-12-28; card T23 (open points 8 and 9) and its rulings; rulings X-42, X-56, X-57, X-58, X-65; findings R-23, VB-14, VB-21, VB-22; RFC 5321. **Proposed only, and named so where used:** ADR-006, 011, 015, 018. Read on `main` at `783eb9e`

*Worked out*: a sum or a step of logic. *Judgment*: an opinion. *Recalled*: from memory. *By script*: a short script outside the repository. *Modelled*: another one, a walk through every order of steps for one message with one recipient; the chapter "The model" has its rules and its output. No product code has run.

## Summary

SCR-061 left open what happens to a submission after a lost answer or a restart, and what ends one whose outcome is unknown. This request answers it in five sentences:

1. **The vault holds a message until the edge has it safely on disk. From then on the edge holds the queue**, and keeps progress for each recipient across restarts.
2. **After a lost answer or a restart the vault asks again with the same id.** The edge answers a known id from its journal and sends nothing.
3. **A message can arrive twice in one case only** in normal running: the receiving server took it, and its answer was lost or not yet on the edge's disk. Every mail server has this gap (RFC 5321, 4.5.3.2.6).
4. **The edge shows on every link which journal it has.** So the vault notices when the whole journal was lost, and then an outcome can be unknown for good. A disk put back to a copy can escape it (section 8).
5. **The vault never sends a message again whose outcome is unknown.** Only the member can.

In that last case the member sees the state `unknown`, with "send again" and a warning that the message may arrive twice (C1, decided by the CEO).

## What the texts say

| Text | Where | Standing |
|---|---|---|
| "After a reboot, `edge-out` drops its local state and pulls again. The vault is authoritative until `OutStatus` arrives." | `spec/SPEC.md:541` | Spec |
| "Enforce outbound quotas at the edge and preserve submission deduplication and per-recipient progress across restarts." | `docs/company/directives/2026-12-28-architecture-decision.md:23` | The CEO's directive. It contradicts the row above, and by its own words (line 50) "does not amend the repository" |
| `sending` is set before the first `Submit`, only when a link is up, and never goes back. After a deferral the same `Submit` goes again | `scr/061-jmap-methods.md:331-332` | Accepted |
| "After a lost answer or a restart of the vault nothing is ruled here. … SCR-005 decides" | `:332` | Accepted |
| A hold that has not passed at the edge: "SCR-005 must make this a deferral and not a refusal" | `:326` | Accepted |
| An unknown outcome keeps its blob and its charge. "SCR-005 must give it an end before real mail." | `:338` | Accepted |
| "`sending` may be either" (with or without a blob); "`created` is there for the end that SCR-005 gives" | `:406` | Accepted |
| A submission without an answer counts as relayed; the vault "does not send it again" | `adr/006-submission-key-retention.md:76`, point 4 | Proposed. R3 departs from it |
| The outbound record "holds addresses, so it is encrypted under a key in the TPM-sealed key file" | `adr/018-permission-to-send.md:153`, point 6 | Proposed. R5 departs from it |
| "A fifth call without a user needs a new answer." | `scr/038-account-database-for-mail-from-the-edge.md:350` | Accepted. The CEO allowed the server to keep sending a member's queued mail while they are logged out; that this means the four calls, and what they return, is the CTO's reading (C2) |

The working readings X-42, X-57, X-58 and X-65 need "the CEO's yes through SCR-005", and X-56 in part, by `spec/review/second-review/resolutions.md`. Under the SCR rule of `CLAUDE.md` ("SCRs (CEO decision, 2026-12-28 …)") the CTO accepts SCRs in the CEO's place, so they are the CTO's to rule here. (`scr/README.md:12-14` says the same of older SCRs and ADRs only.) VB-14, first part, is not one of them: `resolutions.md`, list E, gives it to the CEO.

# The rules

## 1. Who holds the queue (R1)

| Option | What it loses |
|---|---|
| A. The vault holds it, the edge keeps nothing (the spec's letter) | After each restart of the edge every recipient who already has the message gets it again. Nothing is retried while the home line is down. Against the directive |
| **B. The vault until the edge confirms, then the edge (recommended)** | The edge stores the sealed message for up to 5 days. If its disk is lost, so is the knowledge of what went out |
| C. Both, each trying | Two senders of one message. Duplicates in ordinary running |

B is how mail servers hand over: the sender keeps the message until the receiver has taken responsibility. B3.1 already gives `edge-out` a directory for ciphertext.

**What the edge may keep, and for how long**

| What | Where | Until |
|---|---|---|
| **The parcel**: the sealed message, as the client sealed it | `/var/spool/inkfoldmail-out` | Every recipient has a final outcome: at most 5 days |
| **The journal** of a submission: its id, account and key id, its size, three times, its number, the number of recipients; for each recipient *its place in the signed list* and the results so far, with the server's three-digit code; for each notice its delivery id | The same directory | The latest of: the end of its key (21 days after issue, SCR-061, ruling 15); the vault's `OutDone`; two days after it was accepted, for the daily count (*judgment*: a day in any time zone). The journal with the highest number always stays |
| The opened message, with addresses and text | RAM of `edge-out`, for one attempt | The end of the attempt |

**The journal holds no address and no text of a server's reply** (R5). A recipient is the number 0 to 99 of its place in the list inside the sealed body. **What the disk tells whoever reads it, without any key:** which account sent, when, how large, to how many, and the result and code for each number, for 21 days or more; and the delivery ids of notices and the store's name. Today B2.3 has nothing readable about outgoing mail on the edge's disk, so all of this is new there. It is no address and no text. The journal gets no key (*judgment*; for the review of B6.9): the open choice O-26 and the question VB-22 (which process holds that key) then do not arise for it. After a loss of the TPM the edge can still report every finished outcome, which an encrypted record could not.
**The id survives damage inside the file** (R4): the *name* of a journal has its number, its account and its submission id. If the head or a middle line cannot be read, the edge still knows the id and answers `Lost`, and still knows its highest number. It keeps such a file for 21 days after it found the damage (*judgment*: no key that it could belong to lives longer), and until `OutDone`. **Damage that cannot be given to an id stops the store, as a missing store does:** a name of another form, two files with one number or one id, a directory that cannot be read. *Not seen:* a journal that vanishes with its name.
*What it loses:* a checksum finds damage, not a forger. Someone who can write to the disk of the edge while it is off can make it send twice, or forget. *Judgment*, medium-high.

## 2. The path between the vault and `edge-out` (R2)

SCR-055 leaves two ways (`scr/055-link-start-and-life.md:71-73`).

| Option | What it loses |
|---|---|
| **A. `edge-spool` keeps the one link and passes these frames, unchanged, over a Unix socket (recommended)** | `edge-spool` must run for mail to go out. It sees the ciphertext, and now also the account, the key id and the size of every submission; the spec's `Submit` had only the id and the sealed bytes |
| B. A second link with an EVP key of its own | A second key, pin, listener rule, timer and alarm. One more process that can reach the vault |

With A, `edge-out` loses `wg0`. The socket is that of SCR-059: directory `/run/inkfoldmail/spool-out`, daemon `edge-spool`, caller `edge-out`. The frames on it are the six of section 3 with the same bytes, so there is one codec. `edge-out` speaks first, with `OutStore`. Unlike the other sockets there is no turn: each side may write at any time.

- `edge-spool` checks the form, the order and the size of the pieces, and nothing else. It adds one thing: the current `SubmissionKey` behind each `OutStore` (section 8). A fault of the vault closes the link (B7). A fault of `edge-out` closes the socket.
- It holds at most one frame for `edge-out`. If `edge-out` takes no byte for 60 s (SCR-055's `FRAME`), it closes the socket. Until then it reads nothing more from the link. That delays an `Ack` by up to 60 s and ends no link ("A missing `Ack` ends nothing").
- **Each link has a socket of its own** (M2 of the check). `edge-out` never sees a link, so the socket tells it: `edge-spool` closes the connection to `edge-out` at each start and at each end of a link, and while no link is up it closes a new one at once. `edge-out` connects again after 5 s (*judgment*), until it is let in. On each new connection it reads its highest number afresh, sends `OutStore`, and then its final codes that have no `OutDone`. `edge-spool` never keeps or repeats an `OutStore`.
- **When the socket closes, what is under way is dropped on both sides:** the frame that `edge-spool` holds, in either direction, and at `edge-out` the open body. A lost `Submit`, piece or `Accepted`: the vault asks again. A lost `OutDone`: the edge repeats the final code. A journal that is synced stays accepted.
- **While a link is up and no `edge-out` is connected** it answers each `Submit` itself with `Later`, 60 s (*judgment*), and drops the pieces of an open one.

## 3. The frames (R8)

The form is that of SCR-036: `len` big-endian, numbers seven bits to a byte, one form only.

| Type | Frame | Direction | Fields, in this order | `len` |
|---|---|---|---|---|
| `0x09` | `OutStore` | to the vault | `store: [u8; 16]`, `accepted: u64` | 18 to 27 |
| `0x87` | `Submit` | to the edge | `submission_id: [u8; 16]`, `account: Uuid`, `key_id: [u8; 32]`, `size: u32` (1 to 75,497,472) | 66 to 69 |
| `0x89` | `SubmitPiece` | to the edge | `bytes` (1 to 65,536) | 3 to 65,540 |
| `0x8a` | `SubmitStop` | to the edge | none | 1 |
| `0x03` | `OutStatus` | to the vault | `submission_id: [u8; 16]`, `account: Uuid`, `code: u8`, `value: u64` | 35 to 44 |
| `0x8b` | `OutDone` | to the edge | `submission_id: [u8; 16]`, `account: Uuid` | 33 |

`0x03` and `0x87` were reserved for these two. `0x09`, `0x89`, `0x8a` and `0x8b` are free (`scr/036`, decision 3; `scr/054`, decision 2). The largest decoded size is 65,536 bytes. 75,497,472 is `maxSizeUpload` (SCR-060). A `size` of 0 or above that is a broken frame.

**The codes of `OutStatus`**

| Code | Name | `value` | Meaning | Kept by the edge? |
|---|---|---|---|---|
| 1 | `Send` | 0 | Unknown id, there is room: send the pieces | no |
| 2 | `Later` | seconds | Not now, for a reason of the account or of the edge | no |
| 3 | `NotYet` | seconds | Not now, for this message only: its inner hold time has not come | no |
| 4 | `Accepted` | its number | On disk. The edge answers for it from now on | **yes** |
| 5 | `Delivered` | 0 | Final. A receiving server took it for every recipient | yes |
| 6 | `Undelivered` | 0 | Final. At least one recipient did not get it; a bounce says who | yes |
| 7 | `KeyExpired` | 0 | The key is gone, **and this id is not in the journal: the edge never took it** | no |
| 8 | `Lost` | 0 | Final. The edge took it and can no longer say what happened (damaged parcel or journal) | yes |
| 16 to 31 | `Refused` | 0 | A check failed; the edge never took it. 16: cannot be opened or read, or too large. 17 to 22: checks 1 to 6 of ADR-018, point 3 (Proposed). 23: the id, account or key inside is not the one in the frame (X-56) | no |

Any other code, or a `value` other than 0 where the table has 0, is a broken frame. The vault maps 16 to 31 to `refused` alike, so a later check needs no new release of the vault. The member's client sees `refused`; the edge's audit entry has the code.

**The conversation.** One submission is open at a time on a link. Pieces have no id, so two bodies could never mix. Status frames of other submissions may come between.

```
edge                                 vault
OutStore ───────────────────────────►            first on each connection of edge-out: each link, each start
         ◄─────────────────────────── Submit
OutStatus Send ─────────────────────►            or any other code: then no piece is sent
         ◄─────────────────────────── SubmitPiece × k
OutStatus Accepted ─────────────────►
   … up to 5 days, any later link …
OutStatus Delivered ────────────────►
         ◄─────────────────────────── OutDone    only after the vault's commit
```

- Every piece holds exactly the smaller of 65,536 and what is left. A 72 MiB blob has 1,152 pieces and takes 604 s at 1 Mbit/s (*worked out*). That is why the edge says `Send` first: a repeat of a message that it has costs one small frame on a slow home line.
- `SubmitStop` ends a body early: the vault cannot read its file, or a code other than `Send` came meanwhile. The edge drops what it has and answers nothing.
- The vault waits for no answer longer than 120 s (*judgment*). It then sends `SubmitStop` if a body is open, goes on with another submission, and asks for this one again after the backoff of B5.3. **A late answer is still good, except `Send`:** every status names its submission, but a piece names none.
- **Pieces go only for the submission whose `Submit` was the vault's last, and only within its 120 s.** A `Send` that comes later is ignored, and no `SubmitStop` answers it, since that could end the body of another. The vault sends its header again first.
- **At the edge a new `Submit` drops an open body.** Pieces and a `SubmitStop` that come while no body is open are dropped, by `edge-spool` and by `edge-out`, until the next `Submit`. They are no broken frames: they were under way when the edge changed its answer or `edge-out` started again.
- *Not taken:* four at once, like `Deliver`. A large message then blocks a small one for minutes; the frames allow a change later without new bytes if the bodies stay one at a time.

### Example (*by script*)

Id `00…0f`, account `a0…af`, key id `40…5f`, store `e0…ef`; a blob of 70,000 bytes; the edge had accepted 300 before.

```
OutStore   00 00 00 13 09  e0…ef  ac 02
Submit     00 00 00 44 87  00…0f  a0…af  40…5f  f0 a2 04
Send       00 00 00 23 03  00…0f  a0…af  01 00
piece 1    00 01 00 04 89  80 80 04  <65,536 bytes>
piece 2    00 00 11 73 89  f0 22     <4,464 bytes>
Accepted   00 00 00 24 03  00…0f  a0…af  04 ad 02          number 301
Delivered  00 00 00 23 03  00…0f  a0…af  05 00
OutDone    00 00 00 21 8b  00…0f  a0…af
SubmitStop 00 00 00 01 8a
Later 600  00 00 00 24 03  00…0f  a0…af  02 d8 04
```

## 4. What the edge does with a `Submit`

**The order of refusals.** The first line that fits decides.

| # | Case | Answer |
|---|---|---|
| 1 | The id is in the journal, under this account | From the journal: `Accepted` with its number, or the final code. **Before every other line,** also when the key has ended |
| 2 | The key id names no kept key, or less than 1 hour of its life is left | `KeyExpired` |
| 3 | The store has stopped, or the disk reports an error | `Later` 600 (*judgment*) |
| 4 | A limit of section 9 is reached | `Later`: until the next day for a daily limit, else 600 |
| 5 | None of these | `Send` |
| 6 | With the whole body: it cannot be opened or read | `Refused` 16 |
| 7 | A check of ADR-018, point 3, fails (when those checks are accepted) | `Refused` 17 to 23 |
| 8 | The signed hold time has not come by the edge's clock | `NotYet`, with the seconds left |
| 9 | None of these | store it, then `Accepted` |

**Taking a message.** The parcel goes to `tmp`, is synced, renamed into `ready`, and the directory is synced; then the journal in the same way. **The journal in `ready` is the moment of acceptance.** Only after its directory sync the edge says `Accepted` and may start to send. At a start a parcel without a journal is deleted, and so is all of `tmp`. This is the order of SCR-042, and like there nothing is renamed once it is in `ready`: later results are appended to the journal.

**A refusal leaves no trace,** because nothing was sent. A repeat is checked again.

**The deferral of a hold** (line 8) costs a second transfer when the two clocks differ. *Not taken:* accept it and wait at the edge. SCR-061 asks for a deferral.

## 5. Sending, recipient by recipient (R7)

- **The schedule runs for each recipient**, counted from acceptance (T23, open point 8, recommended there): the waits, notices and expiry of B5.4 in the CTO's reading, `next_step` in `inkfold-mta`.
- **Recipients of one message that are due now and share a domain go in one SMTP transaction.** RFC 5321, 4.5.4.1: "only one copy of the message SHOULD be transmitted." *What it loses:* if the answer is lost, all of that transaction may get a second copy, and not one. *The other way*, one recipient for each transaction, sends a message of 50 MB a hundred times to one server.
- **The results of a transaction are appended and synced in one write before the next transaction begins.** A recipient with a recorded success is never tried again.
- **No answer after the final dot** counts as "not delivered yet": tried again by the schedule. The wait for that answer is 10 minutes (RFC 5321, 4.5.3.2.6).

  | Option | What it loses |
  |---|---|
  | **Try again (recommended)** | A rare second copy, with the same `Message-ID`, by which many mail systems drop it (*recalled*) |
  | Never try again | A message silently lost whenever a server closes too early. The member is told nothing true |

- **The end of the queue is the earlier of 5 days and one hour before the key's end.** A message can wait at the vault for so long that less than 5 days of its key are left. Then it gets fewer attempts. The hour (*judgment*) leaves time to open it once more and write the bounce. So every accepted message has a final outcome before its key is destroyed.
- **A bounce is safe in the inbound spool before the final code is written.** Its delivery id is chosen and synced in the journal first. After a crash the bounce is made again under the same id, and the vault keeps one of the two (B5.3, deduplication on the delivery id). The same rule holds for the notices after 1 and 3 days and for recipients in the install itself.
- If the last attempt had no answer after the final dot, the bounce says that the recipient may have the message.
- **No authority.** The edge goes on trying what it accepted when it later has no authority for new mail (X-42, second sentence). A stopped device or a suspended account ends or holds it, once SCR-004 has those frames (ADR-018, point 7, Proposed).

## 6. The vault's side

**The states of a row.** The six of SCR-061 stay, and `unknown` is the seventh (C1). One column is new: `edge_store`, the store that was current when `sending` was set.

| The row | What it means | What the vault does |
|---|---|---|
| `held` | Before its hold time | Waits. At the time: `queued` |
| `queued` | Nobody but the vault has it | Section 7 |
| `sending` with its blob | The edge may or may not have it | Asks again with the same id: after each `OutStore`, and by the backoff |
| `sending` without a blob | **The edge has it** | Waits. The edge reports by itself |
| `unknown` | *Unresolved*: see section 8 | Never sends it. A final code still ends it |
| final | | Never sends it. Keeps the id |

**On each status.** *First, whose store?* `Send`, `Later`, `NotYet`, `Accepted`, `KeyExpired` and `Refused` count only for a row whose `edge_store` is the current store and that is not unresolved by case 1 or 2 of section 8. **For the other rows only `Delivered` and `Undelivered` are heard,** and `Lost` gets its `OutDone` and changes nothing. Without this a `Submit` that crosses a new store's `OutStore` is answered `KeyExpired` by a store that knows nothing, and a member is told "safe to send again" of a message that arrived. A frame that is not heard changes nothing, but for the highest number of `Accepted`.

| Heard | Row `sending`, or `unknown` by case 3 only | Row final | No such row |
|---|---|---|---|
| `Send`, in time for the last `Submit` (section 3) | Sends the pieces. If the row is `unknown` or its blob is gone: `SubmitStop` | `SubmitStop` | `SubmitStop` |
| `Later`, `NotYet` | Asks again after the seconds, taken as 5 at least and 86,400 at most (*judgment*) | nothing | nothing |
| `Accepted` | Stores the number for the store; then one transaction gives up the blob and its charge (R6) | nothing | counted, the operator is told |
| `Delivered`, `Undelivered` | `delivered`, or `failed` with `undelivered`; after the commit `OutDone` | `OutDone`; the first result stays | `OutDone`; counted, the operator is told |
| `KeyExpired`, `Refused` | `failed` with `keyExpired` or `refused`. If the edge had said `Accepted` before: a contradiction, so the row becomes `unknown` and the operator is told | nothing | nothing |
| `Lost` | `unknown`; after the commit `OutDone` | `OutDone` | as `Delivered` |

**Why the blob goes at `Accepted`** (R6). Only the edge can open it, the edge has it, and the client keeps its own copy until the end (SCR-061). If the edge then loses it, the vault may not send it again anyway. So in ordinary running an outgoing message uses the member's storage only until the edge has it.
*What it loses:* the member's own limit no longer bounds what is on its way out. From then on the limits of the edge do: 512 MiB for an account, 2 GiB for all. **Four accounts can fill the 2 GiB, and then all others get `Later`.**

**No such row** happens after the vault's disk was lost or put back. The final code gets its `OutDone` all the same: otherwise those journals never leave, count against the 2,000 and the 64, and hold the account at `Later` for good. A row that is `held` or `queued` can hear a status only in the same way. It changes nothing and gets no `OutDone`: that case belongs to the rule for a restored vault, before which the vault does not send.

**The edge repeats each final code** at the start of every connection (section 2) and once an hour (*judgment*) until `OutDone`. At most 64 wait for an `OutDone` at any time (*judgment*); the next one goes out when one of them is answered.

## 7. Holds, undo, delay, suspension

| Question | Rule |
|---|---|
| Undo | The member cancels while the row is `held` or `queued`. A cancel and the step to `sending` are both write transactions of one database, so exactly one wins. Afterwards `cannotUnsend` |
| A delayed message comes due | `queued`. It leaves when a link is up. It can be late and never early: the edge checks the signed hold time again |
| It comes due while the link is down | Stays `queued` and can still be cancelled. It goes out when the link returns, however late, unless its key has ended: then `keyExpired` |
| The step to `sending` | One transaction, with these questions in this order: is a link up, with an `OutStore` heard on it and no fault of section 8? is the account `active` in `system.db`? is a wait of this account running? is another submission open on the link? has the key ended (then `failed`, `keyExpired`)? **The first two are read from `system.db`, which is another database, so they can change before the commit.** That is safe because the row keeps the number of the store that was read, and "unresolved" is asked of each row each time and never swept once |
| `Later` | **No other submission of that account becomes `sending` until the wait is over.** So a full daily limit holds one message in `sending`, and the others can still be cancelled |
| `NotYet` | Holds this message only |
| Which account next | In turn, one submission for each account that has one due. Within an account the oldest hold time, then the oldest `created` |
| A suspended account (X-42, first sentence) | Nothing of it becomes `sending`. The rows wait, go out after the suspension if their key still lives, and else are `keyExpired` |
| Withdrawing a message that the edge has | Not in version 1. A message that is retried for days cannot be stopped by the member |

## 8. When nobody knows (R4)

**The store has a name.** `edge-out`'s directory holds a file with 16 random bytes, made with the store. `OutStore` carries them, and the highest number that the store has given out. The vault keeps, in `system.db`, the current store and the highest number that it has heard of it: the greatest of all `OutStore.accepted` and all values of `Accepted`. **Only a new `OutStore` is compared with it.** An `Accepted` with a lower value is an ordinary repeat. It takes `OutStore` only from the one edge that sends mail; version 1 has one.

| The vault sees | It means | What follows |
|---|---|---|
| The same store, a number not below its own | All is well | An unknown id at the edge is proof that the edge never took it. So repeats are safe, and so is `KeyExpired` |
| **Another store**, also one that was current before | The journal is gone | Rows whose `edge_store` is not the current one are *unresolved*. **The vault never asks the new store about them:** it would say `KeyExpired`, which would be a false "safe to send again" (*modelled*). It deletes every row of `submission_key` that it had before, so what still waits is `keyExpired`, truthfully: no edge ever had it. The operator is told each time |
| **The same store, a lower number** | The disk was put back to an older copy | The operator is told. No submission becomes `sending`, and every `sending` row is unresolved, until another store appears |

**What this does not see:** a disk put back to a copy whose number is not below the highest that the vault has *heard*. Two things then go wrong, both unseen. Results since the copy are forgotten, and those recipients are tried again. And if an `Accepted` was lost just before, the edge no longer knows that message: a repeat is taken as new and may arrive twice, or `KeyExpired` is said wrongly. No check at the vault closes this. The runbook must say: never start `edge-out` on a copy, make a new store.

**What a taken-over edge can do with this.** It can name a new store on every link: each time all submission keys go, what waits fails and every `sending` row becomes `unknown`. With a lower number it stops all sending. With a false `Accepted` it makes the vault give up its copy. All of it is loss of service, which such an edge can cause without these frames by dropping mail; it reads nothing new. The table keeps one row, so it does not grow.

**A missing store never repairs itself** (X-65). `init` makes the store on a host that has no keys. If `edge-out` starts and finds none, it does not run and tells the operator. One operator's command destroys all submission keys, makes a new store and has a new key issued. That command also serves the edge-compromise runbook of B10.5, and answers SCR-061, ruling 15: **a new store is the message that all earlier keys are dead.** No further frame is needed. Because a new key may have reached the vault before the new store's name, `edge-spool` sends the current `SubmissionKey` again after each `OutStore` that it passes on. The accepted texts do not say when that frame is sent, beyond "each week". The vault adds no row for a key whose bytes equal its newest one (T32b).

**A row is unresolved** when one of these holds, and it is not final:

1. its `edge_store` is not the current store, or the current one went back;
2. the edge said `Lost`, or contradicted itself;
3. 21 days (1,814,400 s) have passed since `created`. Its key has ended by then, because it was issued before the message was made. The vault goes on asking, with the header alone, if the store is still the same. It can still hear the truth.

So a row stays plain `sending` for 21 days at most, and in case 3 a returning link settles it. In cases 1 and 2 nobody will ever know.

**Then the vault sets the state `unknown`** (C1), in one transaction that also gives up the blob and its charge, if the edge never confirmed the message: the vault never sends those bytes again, and the client has its own copy (*the CTO's part, not in the CEO's answer*). **The cost:** "send again" needs a device that still has the message. A copy for the member's other devices cannot be stored yet (SCR-061, 3.5), so if the sending device is gone, the text may be too. The client shows that the message may or may not have gone out, and offers "send again" with the warning that it may arrive twice. "Send again" is a new submission with a new id, sealed to the current key. A final code that still comes replaces `unknown`.

## 9. Limits

| Limit | Start value | Source |
|---|---|---|
| The sealed blob | 75,497,472 bytes | SCR-060, `maxSizeUpload` |
| The opened message | 52,428,800 bytes, else `Refused` 16 | *Judgment*: the `SIZE` of B5.1 |
| All parcels on the edge | 2 GiB (28 of the largest) | *Judgment*. ADR-008, point 3 waits for this number |
| Parcels of one account | 512 MiB | *Judgment*: one member cannot fill the queue |
| Journals of one account that wait for a final outcome or for `OutDone` | 2,000 | *Judgment*: SCR-061's figure for open submissions. It answers X-58: at the limit `Later`, and nothing is dropped |
| Waiting submissions of an account at the vault | 2,000 | SCR-061 |
| 300 a day, 30 a minute, the install's and the providers' caps | as B5.4 | At the limit `Later`. The daily count of an account comes from the journals, so it survives a restart. After a new store it starts at zero; ADR-018, point 5 (Proposed), wants the cap instead. T42 decides that and builds the rest |

At B5.4's cap of 4,000 a day, 21 days are at most 84,000 journals; at one 4 KiB block each 344 MB (*worked out*).

# Twice, or not at all

"Copies" is what a recipient gets. *Modelled:* rows V1 to V7, E1 to E5, S1 and K1, for one recipient, in every order (115 states without a lost store, 139 with one). No state had more copies than one plus the crashes in E3 and E4, and none said `keyExpired` while a copy was out or could still go. *Argued only:* E6, S2, S3, K2, M1, and "the recipients of that transaction". A frame that crosses a change of store is not in this model; the check modelled it ("The model").

| # | What breaks, and when | Twice? | Not at all? | The member sees |
|---|---|---|---|---|
| V1 | Vault stops before `sending` is committed | no | no | `queued`, then on |
| V2 | Vault stops after that, before or inside the body | no: the edge has no journal | no | `sending` |
| V3 | Edge stops before the journal is synced | no: nothing was sent yet | no | `sending` |
| V4 | The journal is synced, `Accepted` is lost, or the vault stops before its commit | no: answered from the journal | no | `sending` |
| V5 | The final code is lost, or the vault stops before its commit | no | no | `sending`, then the end |
| V6 | `OutDone` is lost | no | no | the end |
| V7 | The link is down for days | no | no: the edge goes on by itself | `queued` for new ones |
| E1 | Edge stops before or during an attempt, before the final dot | no | no | `sending` |
| **E3** | **The connection or the edge breaks after the final dot, before the answer** | **possible**, for the recipients of that transaction | no | `delivered` in the end |
| **E4** | **The answer came, the edge stops before its sync** | **certain**, for the same | no | the same |
| E5 | Edge stops after the sync | no | no | |
| E6 | Edge stops while it makes a bounce | no: the same delivery id | no | one bounce |
| **S1** | **The edge's store is lost** | not by us. By the member, if they send again | **possible** | `unknown` |
| **S2** | **The edge's disk is put back to an older copy** | **possible**: it tries again what it had finished since, before the vault can object, or without the vault seeing it (section 8) | possible | `unknown`; the operator is told |
| S3 | The parcel or the inside of a journal is damaged | no | **possible** for recipients without a result | `unknown` |
| K1 | The key ends while the message waits at the vault | no | yes, **and the member is told**: `keyExpired`, "send again" is safe | `failed` |
| K2 | The queue ends after 5 days | no | yes, told by a bounce | `failed` |
| M1 | The vault's disk is lost | no | possible for what was `held` or `queued` | nothing. The client's own copy is left |

**Not settled: a vault that comes back from a backup.** While a key lives, the edge knows every id it took, so an old queue cannot send a message twice. But the backup may hold a message that was cancelled later, and a row may be called `keyExpired` although the message went out after the backup. ADR-006, point 9, and ADR-018, point 6, have a rule (Proposed); it rests on WB-09 and WC-11, which are the CEO's. **Until it is accepted, a vault restored from a backup must not send.** Nothing enforces that yet. Card T25d is for it (a restored vault does not send until the operator confirms), is not drafted, and is needed before real mail.

# What this needs from other requests

1. **The bytes of a sealed submission and the frames `0x14` and `0x94`** (O-23; T13, OP-11). Two conditions from here. *The answer names the end of the key*, for section 5. *And memory:* the edge has 96 MB and 1.5 MB for each session (B1.3), and an opened 50 MB message beside its sealed form is more than that (*worked out*). So either the format opens in parts, or the size limit falls. I propose no format: that is a cryptographer's choice.
2. **The checks 1 to 6** (ADR-018, point 3) wait for the device list, the grants and the signature (SCR-003, SCR-004, O-02). Without them any member can send as another (finding AF-05, critical). **No real mail before they work.** The build cards take them as a port that refuses everything.
3. **Bounces and local mail need a seal,** and today only `edge-smtpd` may ask for one and may use the spool's socket (SCR-051; SCR-057 answers `edge-out` with code 1). Recommendation (*judgment*, medium): `edge-out` seals with the same library as `edge-smtpd` and becomes a second caller of both. It changes two accepted requests, so it is one of its own, after T12c and T13c.
4. **RFC 3464** (the form of a bounce) is not in `vectors/third-party/`. Neither are RFC 8461, 6698 and 7672 (T23, open point 12).
5. **SCR-004:** the frames for a stop, a suspension and its lift.

# Questions

## For the CEO: two questions answered on 2026-12-29

**C1 (VB-14). When nobody knows whether a message went out, what does the member see?**

- Asked: "Unknown delivery: when the server can't tell whether a message went out (for example, after a crash mid-send), what should the member see? I recommend a clear "unknown" status with a "send again" button and a warning that it may arrive twice."
- Answered: "yes, clear "unknown" status with a "send again" button and a warning that it may arrive twice"

| Option | What it loses |
|---|---|
| **A. A state of its own, `unknown`, with "send again" and the warning (decided)** | A seventh state in the schema and in the API. An uneasy sentence for the member |
| B. It stays `sending` for ever | The member waits for something that never comes, and can never send again |
| C. `failed`, with a reason | It says "not sent" of a message that may have arrived. People then send it again without a warning |

No client exists, so the new value costs little now; a new value in a closed list is no additive change (SCR-061, 1.3). It gives SCR-061's unknown outcome the end that it asks for before real mail.

**C2 (INV-11). May the vault itself touch a member's outgoing queue, without that member being logged in?**

- Asked: "Sending while logged out: may the server keep sending a member's queued outgoing mail while they're logged out? It would handle only encrypted mail and message IDs. I recommend yes, because mail can't be sent without it."
- Answered: "yes"

*What the CTO reads in it.* Four calls, for the table of submissions and its files only, never for stored mail, in a type of their own that only `vault-core` can make:

1. *due*: which submissions wait, with id, size, key id, hold time and state;
2. *begin*: set one to `sending`, or to `keyExpired`;
3. *read*: the sealed bytes of one that is `sending`;
4. *settle*: write down what the edge said.

*Begin* and *settle* change state without a device key, as mail from the edge does (INV-4). They are in addition to the four calls allowed the same day (`docs/company/decisions.md:95`) and go further: they return ids and ciphertext. The question named "encrypted mail and message IDs". The size, key id, hold time and state that go with an id are the CTO's reading of that, and nothing beyond this list is allowed by it. *Not taken:* sending only while the member's own request is open (no undo, no delayed send, no second try); a general system user (the sender could then read every mailbox).

## For the CTO (the recommendations are the working reading since 2026-12-29)

| # | Ruling asked | Recommendation | Confidence | What would change it |
|---|---|---|---|---|
| R1 | The edge holds the queue from its `Accepted` on. The sentence "drops its local state" goes | yes | high | |
| R2 | One link; `edge-spool` passes the frames on. `edge-out` loses `wg0` | yes | medium-high | A slow `edge-out` that measurably delays incoming mail |
| R3 | After a lost answer or a restart: the same id again, whatever the time. Against ADR-006, point 4, and as the check of SCR-061 proposed | yes | high | It rests on R4. Without R4 the letter of X-31 is the safer one |
| R4 | `OutStore`; a missing store stops `edge-out`; one operator's command (X-65). It narrows VB-21, second part, for the outgoing side: the loss of the whole store is seen, a copy put back is not always | yes | medium-high | |
| R5 | A journal without addresses and without a key, against ADR-018, point 6, and ADR-015 | yes | medium-high | The reviewer of B6.9 wants it hidden or protected against a forger: then O-26 and VB-22 (the CEO's) must be settled first |
| R6 | The vault gives up the blob at `Accepted` | yes | medium-high | |
| R7 | One transaction for each domain and message; no answer after the final dot is tried again | yes | high for the second, medium for the first | |
| R8 | Pieces with a `Send` first; one submission at a time; the bytes of section 3 | yes | medium-high | Small mail that waits behind large mail in the pilot |
| R9 | X-42 (both sentences) and X-56: yes. X-57: yes, and wider: `KeyExpired` is true after any repeat, as long as the store is the same and was not put back unseen (section 8). X-57 itself calls the letter of X-31 "the safer one" if the record can be lost unseen: that rest is accepted here and left to the runbook. X-58: 2,000 | yes | high; the number medium | |
| R10 | The queue ends one hour before the key does | yes | medium | |
| R11 | The numbers marked *judgment* as start values | yes | medium | The pilot |
| R12 | "An attempt before a notice that is due at the same time": the request owed since T23a (its ruling 4) is this line of the B5.4 text below | yes | high | |

# Changes

The reasons are in the sections named; the tests are the numbers of the next chapter.

### Change 1: B5.4, "Delivery" (sections 1, 2, 5, 8; tests 2 to 7, 14, 15)

**Now** (`spec/SPEC.md:541`): "After a reboot, `edge-out` drops its local state and pulls again. The vault is authoritative until `OutStatus` arrives."

**Proposed:**

> - `edge-out` keeps each accepted submission: the sealed message until every recipient has a final outcome, and a journal until its key has ended, the vault has confirmed the outcome and two days have passed. The journal names recipients by their place in the sealed list and holds no address. Its file name has its number, its account and its submission id, so a damaged journal is reported as lost and not forgotten; damage that cannot be given to an id stops the store. It is synced before `Accepted`, and after each SMTP transaction before the next one. A recipient whose success is recorded is never tried again. After a restart `edge-out` goes on from its journals. It answers a repeated `Submit` from the journal before any other check.
> - The recipients of a message that are due and share a domain go in one transaction. If no answer comes after the final dot, they are tried again; they may then get a second copy.
> - The schedule runs for each recipient, from acceptance. An attempt goes before a notice that is due at the same time. The queue ends after 5 days, or one hour before the submission key does.
> - A bounce or a notice has its delivery id in the journal before it is made, and is stored in the spool before the final outcome is written.
> - If `edge-out` finds no store, it does not run. Only an operator's command makes a new one, and it destroys every submission key.
> - `edge-spool` closes the connection of `edge-out` at each start and end of a link. On each new one `edge-out` sends `OutStore` and then every final outcome that the vault has not confirmed.

### Change 2: B5.4, "Submission states" (sections 6 to 8; tests 3, 7 to 12, 16)

**Now:** `spec/SPEC.md:535`, "`held → queued → sending → delivered | failed | canceled`", and the text that SCR-061 adds (`scr/061-jmap-methods.md:650`). The second stays.

**Proposed, added:**

> The vault holds a submission until the edge has answered `Accepted`. In the transaction that sets `sending` it notes the edge's store. After a lost answer or a restart it asks again with the same id. After `Accepted` it gives up the sealed bytes and their charge. It sends nothing of an account that is not active. A submission is unresolved if its store is no longer the edge's, if that store went back to a lower number, if the edge reports it as lost or contradicts itself, or if 21 days have passed since it was made. An unresolved submission has the state `unknown`, gives up its sealed bytes and their charge, and is never sent again by the vault; a final status still replaces the state. The client says that the message may or may not have gone out, and offers to send it again, with a warning that it may arrive twice; that is a new submission. It never asks a new store about a submission of an old one, and of an answer about such a submission it takes only `Delivered` and `Undelivered`.

**The states, proposed:** "`held → queued → sending → delivered | failed | canceled | unknown`; `unknown → delivered | failed`". SCR-061, section 5, gets the value `unknown` in its list of states. Its rule that a client offers no "send again" for `sending` stays.

**Two sentences of SCR-061, section 5, are replaced:**

- **Now** (`scr/061-jmap-methods.md:329`): "The client makes a new id for the same message only when the old one is `canceled`, or `failed` with `keyExpired` or `refused`."
  **Proposed:** "The client makes a new id for the same message only when the old one is `canceled`, `failed` with `keyExpired` or `refused`, or `unknown`. For `unknown` it first says that the message may arrive twice, and the member chooses."
- **Now** (`:333`): "**`keyExpired`** is given when the key's end has passed and the row is `held` or `queued`, so no edge ever had it."
  **Proposed:** "**`keyExpired`** is given when no edge ever had the message. That is so when the key's end has passed and the row is `held` or `queued`; or when the row was relayed, and the edge's current store, which is the one that it was relayed to and has not gone back, answers `KeyExpired`, because that store has no journal of it."

**`unknown` is not final** in the default list of `EmailSubmission/get` (`:364`, "the 256 that are not final and changed last"): the member still has to act. It does not count against the 2,000 that are `held` or `queued`. *What it costs:* such rows can stay for ever, and more than 256 newer ones push older rows out of the default list; they are then asked for by id.

### Change 3: B5.3, the frames (sections 3 and 4; tests 1 and 17). Protected

**Now** (`:500` and `:512`): "`OutStatus { submission_id: [u8; 16], status: DeliveryStatus },`" and "`Submit { submission_id: [u8; 16], sealed_to_edge: Vec<u8> },`". `DeliveryStatus` is defined nowhere. SCR-036 reserves `0x03` and `0x87`.

**Proposed:** the two become the rows of section 3; `OutStore`, `SubmitPiece`, `SubmitStop` and `OutDone` are added; the table of codes and the order of section 4 follow. In "Semantics", added:

> - submissions: one at a time on a link, repeated with the same id until the edge answers; final statuses are repeated until `OutDone`. Pieces belong to the last `Submit`; pieces without an open body are dropped until the next one.

*Note for the build:* a test of SCR-054 uses `0x09` as a number with no frame (`scr/054-deliver-bytes.md:314`). It takes another free number.

### Change 4: B5.5, the tables (sections 6 and 8; tests 5, 7, 10)

**Now** (`scr/061-jmap-methods.md:643`): in `submission`, "`key_id BLOB NOT NULL CHECK(length(key_id)=32), rcpt_count …`". **Proposed:** `edge_store INTEGER,` between the two, and at the end one more check, `CHECK(state<>'sending' OR edge_store IS NOT NULL)`. In the list of states `'unknown'` is added, and also in the check that a state has no blob: `CHECK(state NOT IN('delivered','failed','canceled','unknown') OR blob_id IS NULL)`.

**Now** (`:648`): a submission "gives both back in the transaction that makes it final." **Proposed:** "gives both back in the transaction that records the edge's `Accepted`, or in the one that makes it final or `unknown`, whichever is first."

**Now** (`:646`): "A row is removed only after the key's end, 21 days after issue." **Proposed, added:** "or when the edge names another store."

**New in `system.db`:**

> ```sql
> CREATE TABLE outbound_store(seq INTEGER PRIMARY KEY, store BLOB NOT NULL CHECK(length(store)=16), accepted INTEGER NOT NULL CHECK(accepted>=0));
> ```
>
> The code of the link writes it. It has one row, the current store; `submission.edge_store` is its `seq`. When another store appears, `seq` goes up by one and `store` and `accepted` are replaced, also if that store was there before. The rows of `submission_key` that were there before are deleted in the same transaction; the current key comes again behind `OutStore`.

### Change 5: B3 and B3.1 (section 2)

| Place | Now | Proposed |
|---|---|---|
| B3, the drawing (`:288`) | `edge-out ◄══ EVP Submit ══ vault-core` | `edge-out ◄──UDS── edge-spool ◄══ EVP Submit ══ vault-core` |
| `edge-out`, network (`:310`, and SCR-059, change 1) | "25 out, DNS, `wg0`, Unix sockets" | "25 out, DNS, Unix sockets" |
| `edge-out`, files | "read-write `/var/spool/inkfoldmail-out` (ciphertext); connect in `/run/inkfoldmail/keyd-out`" | "read-write `/var/spool/inkfoldmail-out` (ciphertext, and journals without addresses); connect in `/run/inkfoldmail/keyd-out` and `spool-out`" |
| `edge-spool`, files (SCR-059) | "make and remove its socket in `/run/inkfoldmail/spool-smtpd`" | "make and remove its sockets in `/run/inkfoldmail/spool-smtpd` and `spool-out`" |
| SCR-059, S1, the table | four rows | a fifth: `/run/inkfoldmail/spool-out`, `edge-spool`, `edge-out` |

### Change 6: B2.3, a new row (section 1; test 13)

> | Journal of outgoing mail: submission id, account, key id, size, times, the count of recipients, the result and reply code for each place in the list, the delivery ids of notices; and the store's name | edge disk, not encrypted | until the key's end (21 days after its issue), the vault's confirmation and two days | the edge; whoever reads its disk |

# Tests that the build cards must carry

1. The ten frames of the example, literal bytes both ways; each limit, one below and one above; codes 0, 9, 15 and 32; a `value` where 0 is due.
2. **Every row V1 to V6, E1 to E6 and S1 to S3 of the table,** by a crash after each write, sync, rename and frame, with a server that counts what it got. The number of copies is that of the table, and no more.
3. The walk of the chapter "The model" over the real state machines: no `keyExpired` with a copy out; every row ends if its store is the same.
4. Two recipients in one domain and one in another; the first domain succeeds, crash, restart: only the second is tried.
5. The same id under two accounts: two submissions.
6. A repeat after the key's end: the recorded outcome, never `KeyExpired`. An id that was never taken: `KeyExpired`.
7. Another store: no `Submit` of an old row leaves; waiting rows are `keyExpired`. **And the order of M1:** the edge accepts and delivers; `Accepted` and `Delivered` are both lost; the vault asks again; the operator makes a new store; the new `OutStore` and the repeated `Submit` cross; the new store answers `KeyExpired`. The row stays `unknown`. The same with `Refused`. The same store with a lower number: nothing leaves, and the operator is told.
8. Cancel at the same moment as `sending`: exactly one wins. After `Later` the next message of the account is still `queued` and can be cancelled.
9. A hold that is one second in the future at the edge: `NotYet`, and later sent once.
10. `Accepted` gives the charge back, once; a repeat of it changes nothing.
11. A suspended account: nothing leaves, and all of it does after the lift.
12. A row that becomes `unknown` gives its charge back once; a later `Delivered` makes it `delivered`; no `Submit` of it carries pieces; cancel is refused.
13. The canary of INV-1 and INV-7: no address, no subject and no text of a reply in any file or log of the edge.

14. A new link, and a new start of `edge-out` on a link: one fresh `OutStore`, then every final code without an `OutDone`. An `Accepted` on the link before does not make the next `OutStore` look lower. A frame that `edge-spool` held is not sent on the new connection. No link: `edge-out` is not let in.
15. A journal with a damaged head: `Lost` for its id, and the highest number is unchanged. A file name of another form, two files with one number: the store stops.
16. A final code for an id that the vault does not have: `OutDone`, a count, a message to the operator. After 2,001 of them the account can still send.
17. `Submit` X, 120 s, `Submit` Y, then the late `Send` for X: no piece of X leaves, and Y is taken whole. Pieces without an open body are dropped, and the next `Submit` works.

# What this does not change

The TLS table and the retry figures of B5.4; the sending rules for incoming mail (SCR-043) and their four places; SCR-057; the arguments of `EmailSubmission` (SCR-061), but for the state `unknown`.

# What this does not decide

The words of the client for `unknown`. The sealed bytes and who opens them (O-23). The checks on who may send. A restored vault. The seal on bounces. The text of a bounce. The figures of the SMTP client (T23, open point 13). `REQUIRETLS` for a single message (T23, open point 5). The auto-hold: B5.4 asks for "passkey re-authentication" (`spec/SPEC.md:569`), and passkeys are deferred from version 1 (H18), so T42 needs its own ruling. Withdrawing a message that the edge has. A second edge.

# Effects elsewhere

- **ADR-018** (Proposed), two more departures. Point 5: "After a rebuild of the edge the counters start at the daily cap, not at zero"; here the counts come from the journals, so after a new store they start at zero. Point 6 limits a second copy to one recipient; here it can be all recipients of one transaction (R7).
- **SCR-004:** `scr/README.md` gave it the `Submit` frame, and X-56 asks for it "through SCR-004". This request takes the frame and X-56; the row of 004 says so now.
- **`CLAUDE.md`,** the rule on account data, names the first four calls only. This branch does not change it; it has to follow before T25b2 is built.
- **ADR-006** points 4, 6, 7 and 8; **ADR-015** and **ADR-018** point 6 (all Proposed): the record without a key, repeats after no answer, `KeyExpired`, the end of the sealed message.
- **`scr/README.md`:** its row for 005 also lists the device's signature and the edge's checks. This is Part 1 and has neither.
- **SCR-059:** a fifth directory. **SCR-055, SCR-061:** the points they left to this request are answered in sections 2, 6 to 8.
- **T14, OP-17:** the store of `edge-out` is one of its own, in `inkfold-mta`. **T17:** `Submit` and `OutStatus` at the vault are T25's. **T23, open point 8** answered; **open point 5** stays open.
- **T26 (push):** nothing. A submission has no `StateChange` (SCR-061), and a bounce is ordinary new mail.

# The model

One submission, one recipient, one frame under way at a time. A state has eight parts: the vault's row, the edge's journal, the copies at the recipient, the frame, whether the key lives, which store the edge has, which one the row was relayed to, and how often the edge stopped between a server's answer and its sync. From `queued`, every possible step is taken in every order: begin, `Submit`, each answer, each commit, a delivery, its sync, `OutDone`, the end of the key, and as faults a lost frame, a stop of the vault, a stop of the edge in that window, and a lost store. The key of an accepted message does not end before its outcome (R10).

| Run | States | More copies than 1 and the stops in the window | `keyExpired` while a copy is out or may go | Never settles |
|---|---|---|---|---|
| The rules | 115 | none | none | none |
| With a store that may be lost | 139 | none | none | 18, all after the loss |
| Fault put in: the vault asks a new store about an old row | 162 | none | **5** | 6, all after the loss |
| Fault put in: the edge forgets before `OutDone` | 366 | **171** | **6** | 12 |

**What it cannot show.** When the store is lost, its frame under way is lost too, so it has no frame that crosses the change. The Fable 5.2 check modelled that: up to three frames under way to the vault and two to the edge gave 268 states, 8 of them `keyExpired` while a copy is out, by the first text of section 6. With the condition that is now in front of that table: 242 states, none.

After a lost store a row is unresolved with no copy out as well as with one. So neither side can tell the member which it was. The scripts are not in the repository; T23c and T25b1 walk the real state machines.

# Not checked

- No code, no real disk, no real server. The model has one message, one recipient, whole frames; it has no pieces, no store that went back, no second account and no restored vault. It was seen to fail with two faults put in: asking a new store about an old row, and forgetting before `OutDone`.
- That a receiving system drops a second copy by its `Message-ID` is *recalled*.
- The memory that opening a large message takes was not measured.
- `edge-spool`'s behaviour with a slow `edge-out` under full incoming load.
- The redesign papers A, B and C were searched for outgoing mail, not read from end to end.

# Draft row for `docs/company/decisions.md`, for the day of the acceptance

| 2026-12-29 | SCR-005, Part 1, accepted: outgoing mail. The vault holds a submission until the edge has it on disk, and the edge holds the queue from then on, with a journal for each recipient that has no address in it and no key. After a lost answer or a restart the vault asks again with the same id; the edge answers a known id from its journal. A second copy is possible only for the recipients of one SMTP transaction whose answer was lost or not yet synced, or if the edge's disk is put back. The edge names its store on every link, so its loss is seen; the vault never sends again what an old store had. `Submit` goes in pieces, after the edge has asked for them, over the one link, and `edge-spool` passes it on. The queue ends after 5 days or an hour before the key does. X-42, X-56, X-57, X-58 and X-65 are ruled with it. | CTO, under the CEO's delegation | The spec lets the edge forget its progress, against the CEO's directive; SCR-061 left the lost answer and the end of an unknown outcome to this request | The vault as the only queue; a second link; an encrypted record; never trying again after a lost answer | The CEO's two answers have rows of their own (`unknown`, and sending while logged out). No real mail before the checks on who may send, a rule for a restored vault (T25d) and the cryptographer's review. Numbers are start values. Not reviewed by a cryptographer |
