# SCR-042: The spool: conditions of the write order, the crash model, and a message delivered twice

- Status: accepted by the CTO under the CEO's delegation on 2026-12-28, after two Fable 5.2 checks (the first text, then the corrected text) and the CTO's read of the whole text. The seven small fixes that followed the second check were read by the CTO only, until the review of the pull request that carries this file. It replaces the `inflight` half of SCR-030, which the CEO accepted; the CEO is told. `spec/SPEC.md` is not edited here
- Date: 2026-12-28
- Author: drafted for the CTO (Opus 5.6); corrected after two Fable 5.2 checks
- Spec sections changed: B5.3, "Spool file" (the path), "Write order", "Spool limits" and "Semantics". It also
  replaces a part of the two sentences of SCR-030
- Protected parts touched: the spool write order and EVP semantics (B0.9)
- Human review needed: none beyond the CTO, who accepts it under the CEO's delegation of 2026-12-28 (`CLAUDE.md`, the
  SCR rule). It replaces half of SCR-030, which the CEO accepted on 2026-12-28. The CEO is told in the row of
  `docs/company/decisions.md` that records the acceptance, and in chat
- Sources: SCR-030; ADR-019 points 3, 4, 6 and 7 (proposed); finding AF-09; O-21 in `spec/crypto.md`; task card T14
  and the code of T14a on branch `34-t14a-spool` at `2861ddb`, and before the change at `6bfd3f5`; the draft of task
  card T07, OP-4, on branch `46-card-t07` at `b861832`; the blob code on branch `35-t16a-blobs` at `4282f8d`; RFC 5321
  sections 4.5.3.2.6 and 6.1

## Summary

SCR-030 is safe only under conditions that B5.3 does not state. This request states them, and it names the crash
model. Under the harder of the two models in use, `take` as T14a first had it can lose an accepted message. The fix,
built in `2861ddb` on a working reading of this request, is to stop moving accepted files: a record stays in `ready`
until its `Ack`. It costs no extra sync. The request also accepts that a message can arrive twice when the sender
never saw the `250`, and adds no reservation of space.

## Decision

Accepted: changes 1 to 5, with option 1 of the crash model (each name alone, no move) and option 1 for the message
delivered twice (accept the copy). No reservation of space here. The CTO's rulings on what the text left open:

- **The look at `ready` after a failed rename fails too.** The spool stops, with no `250` (now in the text of change 2). Stopping never loses
  mail, and the next opening settles what is on the disk. Card T14a builds this with the failed-rename rule.
- **"Still open for the cards", points 1 to 4.** Points 1 and 2 are taken as recommended and go to card T15.
  Point 3 has no recommendation: it is T15's choice, under the condition stated there. Point 4 goes to card T14b.
- **The client that folds copies** (option 5) is an idea for the client cards. It is not accepted here.

Not checked by anyone: a real power cut on a real disk. The file-system statements are recalled, and the model is the
harder one because of that.

## Changes

### Change 1: B5.3, what "at a start" means
- **Now** (SCR-030, accepted): "At a start the spool deletes every file in `tmp` and moves every file in `inflight`
  back to `ready`."
- **Proposed**, in its place:

> At a start the spool deletes every record in `tmp` and syncs `ready`. Anything else in `tmp` is left, counted and
> reported. Nothing is taken at a start. "At a start" means each time `edge-spool` opens the spool: when the process
> starts, and again after a failure has stopped the spool. Every writer and every taken record of the opening before
> has ended by then. A writer's sender gets `250` only if its commit returned success. A writer of the opening
> before stores nothing after the new opening has begun. Only `edge-spool` has the spool directory in its
> file-system view (B3.1).

- **One word of the accepted sentence changes**: "every file in `tmp`" becomes "every record in `tmp`". A record is a
  regular file with the name of a record. Why: the spool deletes only what it made itself, and the code does this
  already. Both readings are safe for mail, since nothing in `tmp` was answered. Cost: the bytes of any other file
  there count against the limit until a person removes it.
- **Why**: with a writer running, the start would delete a file that is about to be answered with `250`. The spool
  stops after a failed directory sync, after a failed removal of a dropped writer, and on a broken lock (`lib.rs`
  235 to 240, 347 and 202). Its handoff says to open it again then. `inflight` goes with change 3.
- **Is the second opening safe?** *Judgment*: yes for accepted mail. Every `250` had its own good sync of `ready`
  before it. What a failed sync covered is a record without a `250`, or a delete after an `Ack`. Both end as a copy,
  not a loss. *Recalled*: after a failed `fsync` Linux can report the next one as good. So nothing may rest on the
  sync of a start alone, and no `250` does.
- **Invariants and tests**: FR-3. Tests: a second opening while the first lives is refused; an opening after a stop;
  a crash at each step of the start; what is no record is left alone.
- **A rule for the sandbox card (T28), not a test of the crate**: only `edge-spool` has the spool directory in its
  view. The lock of the crate binds only programs that ask for it, so the crate cannot prove this.

### Change 2: B5.3, Write order
- **Now** (spec line 490): "**Write order:** write to `tmp` → `fsync` → rename to `ready` → `fsync` the directory
  → only then reply `250`."
- **Proposed**, after it:

> The directory that is synced is `ready`. No record is taken before a sync of `ready` that was made after its
> rename. If the sync fails, or the rename fails and the record is in `ready` all the same or cannot be seen to be
> absent, there is no `250` and the spool stops until it is opened again. The record can then be in `ready`, and is
> delivered. A store never replaces a name in `ready`: the name is looked up, in one step with the rename, before the
> rename is tried. A name in use gets a temporary refusal and no `250`, the writer's file is deleted, and the spool
> goes on.

- **Why**: B5.3 does not say which directory. The sync can be that of the store, or that of the next start. So a
  record that was never answered can still be delivered (rows A3, A4 and A6 below). That is a copy, not a loss.
- **A rename that fails**: it can report an error although it was done (*recalled*). After a failed rename, whatever
  the error, `commit` looks at `ready`. The look decides: if the name is there, or the look itself fails, the spool
  stops, and the sync of the next start then makes the rule true. If the name is absent, the rename did nothing: the
  error is returned and the spool goes on (a full disk stays `NoRoom`, a `452`). If the look before the rename fails, no
  rename is tried and the error is returned. If the delete of a refused writer's file fails, the spool stops, as for
  any dropped writer.
- **Invariants and tests**: FR-3. Tests: `take` waits while the sync of `ready` is blocked; a rename that reports an
  error and was done stops the spool; so does a look that fails; one that failed on a full disk and left no name does
  not; a store onto a name in `ready` is refused and leaves the stored bytes unchanged.

### Change 3: B5.3, the crash model, and no rename out of `ready`
- **Now** (spec line 476): the path has "{tmp,ready,inflight}". Nothing says what `inflight` is for, nor what a
  power cut may do.
- **Proposed**: the path has `{tmp,ready}`, and after the text of change 2:

> - The spool is built for this power cut. A synced file keeps its bytes. A file that was not synced keeps any
>   prefix. In each directory each name is, on its own, in any state it had since that directory was last synced.
>   So after a rename that is not synced, a file can be under both names or under neither. Two names that survive
>   are two links to one file.
> - A file in `ready` is therefore never renamed. A record on its way to the vault stays in `ready`, and
>   `edge-spool` remembers in memory which records are taken. A taken record is not taken again before its delivery
>   has ended. A start forgets what was taken, so every record in `ready` is sent, again if need be, under the same
>   delivery id.
> - After the `Ack` `edge-spool` deletes the file and syncs `ready`. A power cut before that sync returns can bring
>   the record back. It is then sent again under the same delivery id.

- **Why**: "The crash model" below.
- **Invariants and tests**: FR-3. Tests: the crash test of T14a at every step, under the rule "each name alone"; a
  taken record is not listed and not taken twice.

### Change 4: B5.3, Semantics, the message delivered twice
- **Now** (spec line 519): "the vault deduplicates on `(delivery_id, account)` for 30 days".
- **Proposed**, after it:

> - within its 30 days this check catches a record that the edge sends again. It does not catch a message that the
>   sender sends again: the edge gives every accepted transaction delivery ids of its own, which do not depend on
>   the content of the message. So a message that was stored, but whose `250` did not reach the sender, can be
>   delivered twice. This is accepted;

- **The rule in it**: a delivery id never depends on the content of the message. How the id is made stays open: O-21
  in `spec/crypto.md`. AF-09 proposes to derive it "from the message id and the account, under an edge key". It does
  not say which "message id". Under this rule it can only be an id that the edge made for the transaction, never
  the Message-ID header.
- **Why**: "The message delivered twice" below.
- **Invariants and tests**: FR-2 stays as it is. Tests: a crash after the rename and before the reply, then the same
  message again: none is lost, and two copies are allowed. The test "the same bytes in two transactions get different ids"
  belongs to the card that makes delivery ids. No card does yet: T14a makes none, and the draft of T05 (OP-8) only
  carries the id and leaves its making to the caller, T12, which is not written.

### Change 5: B5.3, Spool limits
- **Now** (SCR-030, accepted): "The byte limit counts the lengths of all files in `tmp`, `ready` and `inflight`,
  files that are still being written included."
- **Proposed**, in its place:

> The byte limit counts the lengths of all files in `tmp` and `ready`, files that are still being written included.
> Each piece is counted before it is written, in one step with the check, so writers together do not pass the
> limit. The limit itself keeps no room for the rest of a record that has begun.

- **Why**: "The byte limit" below.
- **Invariants and tests**: INV-5. Test: two writers for the last bytes, one gets them.

## What is built, and what is still owed

*Observed*, read on branch `34-t14a-spool` at `2861ddb`. No test was run for this request. `lib.rs` is in
`crates/inkfold-spool/src/`, and its lines in this request are those of `2861ddb` unless a table says otherwise.

**Built:** changes 1, 3 and 5, and change 2 but for the failed rename. There are two directories, a stored record is
never renamed, taken records are marked in memory, and the fake follows "each name alone". Card T14 and the handoff
follow since `0ee00d2`.

**Still owed on that branch before it merges:**
1. **Code and tests, the failed rename.** Today `commit` returns the error and the spool goes on (`lib.rs` 313 to
   315), so the record can be taken before any sync of `ready`. No mail is lost by it. Owed: the look at `ready`
   after a failed rename, which stops the spool if the name is there or the look fails; and a test that a store
   onto a name in `ready` is refused and leaves the stored bytes unchanged. The look before the rename is built
   (`lib.rs` 229 to 232). The rule is in change 2.
2. **Papers only, the files in `tmp`.** The code does what change 1 now says (`lib.rs` 78 to 82). Point 6 of the
   handoff's open points still reports a difference, and point 7 the failed rename. Both go.

Nothing in the crate can show the order inside the process: `crates/edge-spool/src/main.rs` is an empty `main`.

## The crash model

Two fakes in this project described different disks (*observed*, T07 OP-4 and the code of both):

- **In order** (the spool until `6bfd3f5`, `src/fake.rs` 3 to 8 there): the changes to one name reach the disk in
  order, and "a rename is there as a whole or not at all".
- **Each name alone** (the blob store, `crates/inkfold-store/src/blobs/model.rs` 98 to 106): after a power cut each
  name is in any state it had since its directory was synced. A renamed file can be in both places or in neither.

Both tables are walks by hand over the text and the source, under "each name alone". Nothing was run. "p/a" means
that the name can be present or absent after the cut, each directory on its own.

### Table A: this request

| # | Power cut | On disk after | `250` sent | The start | Result |
|---|---|---|---|---|---|
| A1 | while writing in `tmp`, or before the file sync | `tmp`: p/a, any prefix | no | deletes it | the sender sends again. One copy |
| A2 | after the file sync, before the rename | `tmp`: p/a, whole | no | deletes it | as A1 |
| A3 | after the rename, before the sync of `ready` returns | `tmp`: p/a. `ready`: p/a | no | deletes the `tmp` name, keeps the `ready` name | `ready` absent: as A1. `ready` present: delivered though never answered; the sender sends again; **two copies** |
| A4 | after the sync of `ready`, before the `250` reaches the sender | `ready`: present. `tmp`: p/a | no, or not received | as A3 | delivered; the sender sends again; **two copies** |
| A5 | after the `250` | as A4 | yes | as A3 | delivered once. **Not lost** |
| A6 | no cut: the sync of `ready` fails, or the rename reports an error although it was done, or the look after a failed rename fails | unknown | no | the spool stops; the next opening keeps the file if it is there | one or two copies. No loss |
| A7 | after the take in memory | unchanged | yes | nothing is taken; the record is in `ready` | sent |
| A8 | after `Deliver`, before the `Ack` | unchanged | yes | sent again, same delivery id | the vault stores it once |
| A9 | after the `Ack`, before the delete | unchanged | yes | as A8 | as A8 |
| A10 | after the delete, before the sync of `ready` returns | `ready`: p/a | yes | if present: sent again, same id | the vault knows the id and answers `Ack`; the edge deletes again. One copy, if the vault still holds the id |
| A11 | after that sync | `ready`: absent. `tmp`: p/a | yes | deletes the `tmp` name. It never moves a file to `ready` | done. The record cannot return |
| A12 | during a start | deletions in `tmp` are not synced | – | the next start deletes again | no rename at a start, so nothing to lose |

No accepted message is lost, and no record is stuck on the disk. After the `250` the file has a name in a synced
directory, nothing renames it, and only the delete after the `Ack` removes it. A3 and A12 rest on this
(*recalled*, POSIX): removing one of two links leaves the other.

### Table B: the code of T14a before `2861ddb`

Line numbers in this table are those of `6bfd3f5`. Storing was the same as A1 to A6.

| # | Power cut | On disk after | `250` sent | The start | Result |
|---|---|---|---|---|---|
| B1 | after `take` (`lib.rs` 161: rename, no sync) | `ready`: p/a. `inflight`: p/a | yes | the four cases below | |
| | – `ready` only | | | keeps it | sent |
| | – `inflight` only | | | renames it back (`lib.rs` 83), not synced until 103 to 105 | sent, unless B3 |
| | – neither | | | finds nothing | **accepted message lost** |
| | – both | | | leaves both (`lib.rs` 84 and 97) | **never delivered**: `take` gives `NameTaken` (`lib.rs` 228). Not lost, but a person must act |
| B2 | later, while the record waits for its `Ack` | `inflight` is synced only by a `remove`. A commit of another record syncs `ready`, and then the name is surely absent there | yes | as B1 | "neither" stays possible for the whole wait. A vault that withholds the `Ack` makes it long |
| B3 | after the put-back (`lib.rs` 431) or the move at a start (`lib.rs` 83), before a sync | as B1 | yes | as B1 | **lost** or **stuck**, as B1 |
| B4 | after `remove` returned success (`lib.rs` 400 to 402: delete in `inflight`, sync of `inflight`) | `ready` may not have been synced since the take, so the name can be present there | yes | keeps it | **the record returns after its removal was reported.** Sent again, same id. The card said it does not come back |

Under "in order" all four rows are safe. A sync after the rename in `take` does not repair B1: the power can go
between the two. T07 OP-4 says the same.

What file systems do (all *recalled*, not checked): POSIX does not say what a rename leaves after a power cut. On
ext4 and XFS with journalling a rename is one transaction, so "in order" should hold. For Btrfs this is less sure.
The spec names no file system for the spool, and the spool does not check which one it is on.

### Options

Syncs are counted for one record that is stored, taken once, acknowledged and removed. A message has one record for
each recipient account, so multiply by the accounts. Counted from the code and the design, not measured. Each start
adds one sync for each directory.

| Option | Store | Take | Remove | Sum | Each failed delivery adds |
|---|---|---|---|---|---|
| 1. Each name alone; the record stays in `ready` | file, `ready` | 0 | `ready` | **3** | 0 |
| 2. In order; T14a as it was | file, `ready` | 0 | `inflight` | **3** | 0 |
| 3. Each name alone; move with a second name | file, `ready` | `inflight` | `inflight`, `ready` | **5** | 2 |

1. **Each name alone, and no move (recommended, *judgment*, high confidence).** No accepted message depends on what a
   file system does with a rename. The syncs are as many as before. A crash forgets which records were taken, so they
   are sent again with the same delivery id, as before. Cost: nobody can see on the disk which records are on their
   way.
2. **In order.** T14a goes back to its first form. It rests on the *recalled* behaviour above. The file systems must
   be checked against their documentation before T12c, the operator guide must name the allowed ones, and an operator
   who uses another can lose accepted mail without a sign.
3. **A second name instead of a rename.** Make a hard link in `inflight`, sync `inflight`, then remove the name in
   `ready`. Putting it back does the same the other way. The file always has one safe name. The start must accept a
   record in both places as normal. It keeps `inflight` and gains nothing else.

What would change the recommendation: a need to see on the disk what is on its way.

Neither model covers a disk that reports a sync as done and loses the data.

### What the memory of taken records needs

All seven hold in the code at `2861ddb`, the last as a note for T15.

1. It lives in the open spool, so it is empty at every opening.
2. The check and the mark are one step under the lock, together with the look at `ready`. So two deliverers cannot
   take one record.
3. Only the holder ends a mark: by the removal, or by dropping the record. There is no timer, because a vault in a
   migration withholds the `Ack` on purpose.
4. Dropping a record cannot fail.
5. A removal deletes, syncs `ready`, and only then gives the bytes back.
6. The listing leaves out taken records.
7. The crate sets no bound on it. The bound is "at most 4 frames in flight" (B5.3), which T15 keeps.

## Known limits

- **A holder that hangs.** A deliverer that never ends its record keeps it from being sent until the next opening. It
  was the same with `inflight`.
- **Opened again while the link stays up.** The spool stops and is opened again in the same process, and a `Deliver`
  still waits for its `Ack`. The new opening knows of no taken record, so the record is sent a second time while the
  first is out. The same can happen when the link drops and connects again. It is harmless if the two cards below
  hold their rules.
  - **T15 must**: own the taken records for each connection, and drop them when the connection ends. An `Ack` ends
    the taken record of this opening that has its id. An `Ack` with no matching record is ignored. It never becomes
    a delete by name.
  - **T17 must**: answer a known id with `Ack`, and store nothing. The check and the store are one step (B5.5, commit
    protocol, step 2 has both in one transaction).
- **The vault's check ends after 30 days, and the spool has no greatest age.** B5.3 says "8 GB by default,
  configurable (E-8), or 14 days. Beyond either, reply `452 4.3.1`." The 14 days bound how long the edge goes on
  receiving. The spec gives no age at which a stored record is deleted, and ADR-019 point 7 (proposed) forbids one.
  So a lost `Ack`, or a record that returned (A10), followed by more than 30 days without contact, gives a second
  copy. This is a known cost: a copy, not a loss. ADR-019 point 6 (proposed) removes the 30 days.

## The message delivered twice

The edge renames the file and then crashes, or the connection breaks, before the `250` arrives. The file is in
`ready`, so the start keeps it and it is delivered. The sender saw no `250` and sends again. A failed sync of
`ready` can end the same way.

What the texts say:
- No text of ours promises one copy (*observed*). FR-2 says "seal and deliver to the vault at least once; the vault
  deduplicates", and B5.3 says "at-least-once delivery".
- RFC 5321 section 4.5.3.2.6 (*observed*) on a sender that stops waiting for the `250`: it 'would typically result
  in delivery of multiple copies of the message'. It treats this as known, and asks for a long wait.
- RFC 5321 section 6.1 (*observed*): 'To avoid receiving duplicate messages as the result of timeouts, a
  receiver-SMTP MUST seek to minimize the time required to respond to the final <CRLF>.<CRLF> end of data
  indicator.' It asks for a short gap, not for a check. It also says the server 'MUST NOT lose the message for
  frivolous reasons, such as because the host later crashes'.
- ADR-019 point 4 (proposed) says the same of its commit record: "A crash after that and before `250` can
  therefore deliver a message that the sender then sends again."

### Options

1. **Accept the duplicate (recommended, *judgment*, high confidence).** It costs nothing to build. The recipient
   sometimes sees two copies and never loses one. That SMTP servers generally do this is *judgment*: no text read
   here says so. What would change it: duplicates that members of the real install notice.
2. **The vault compares a hash of the sealed message.** It does not work. The routing record holds the delivery id
   (B5.2 step 4), is the `aad` of the envelope (step 3) and is under the edge signature (step 7). So a hash over the
   whole record or over the envelope differs by construction. A hash over `pkesk` and `seipd` alone does not cover
   the routing record. It differs because each sealing uses new random values (*recalled*; B5.2 does not say it).
3. **The vault compares a tag of Message-ID and envelope.** The vault cannot make it: these values are inside the
   sealed envelope (B5.2 step 3), and INV-3 keeps every unwrapped private key away from the vault. The edge would
   have to make the tag and send it. Costs:
   - a new field in the sealed record, the spool header and the vault's table: the sealing format is protected too;
   - it can lose mail. The sender chooses the Message-ID. Someone who knows or guesses it can send a false message
     first, and the real one is then answered with `250` and dropped;
   - a tag without a key lets the vault test guesses. B5.5 refuses that for content: "There is no content-hash
     deduplication, because it would let the server confirm guessed content." With a key on the edge, the vault
     still learns that two messages are the same.
4. **The edge derives the delivery id from the message**, with a keyed hash. The vault's present check would then
   catch the second copy. The rule of change 4 forbids it. It shows the vault that two deliveries are the same, it
   needs a lasting key and a new use of cryptography, and a message sent twice on purpose arrives once.
5. **The member's client folds the copies.** The envelope it opens holds `message_id` and `content_sha256` (B5.2 step
   3). It needs no new field and shows the vault nothing. Whether the hash is equal for two copies is not stated.
   If it covers the `Authentication-Results` header that the edge adds (step 1), the two can differ.
   The guard: fold only when `message_id` and `content_sha256` are both equal, and hide the copy, never delete it.
   The sender chooses the Message-ID, so a client that folds on it alone lets a stranger hide a real message by
   sending a false one first. This is an idea for the client cards, not a rule of this request.

INV-3 is the invariant that keeps the vault from reading mail. B1.2 has none that says it in those words. If
duplicates turn out to matter, start from option 5 (*judgment*).

## The byte limit

SCR-030 says of many writers passing the limit together that counting "does not prevent it: only a reservation
taken before writing would". That holds for a count made after writing. T14a does better: it adds each piece to the
count and checks the limit in one step before it writes (`lib.rs` 207 to 214 and 280 to 284). Change 5 makes that
the rule. The test `inv_5_one_of_two_writers_gets_the_last_bytes` (`src/tests/rules.rs` 148) is a race that runs 200
times. It can pass on wrong code by luck (*judgment*).

**Guaranteed**, with any number of writers: the counted lengths do not pass the limit by writing.

**Not guaranteed:**
- That a record which has begun can finish. Several writers can each use a part of the last room, and all of them
  can fail. Each sender gets `452` and tries again. No accepted message is lost.
- That the disk holds no more than the limit. A file uses more space than its length. A removal from `tmp` is not
  synced, so a crash can bring the file back until the next start removes it (T14a handoff, open point 3).
- That the spool is below the limit at a start. After the limit was lowered it opens above it and takes nothing new.
- Any number of files. An empty record counts 0. A cap on files is for T14c.

**A reservation of the whole record: not here (recommended, *judgment*, high confidence).** It would refuse early
instead of late. It saves work and protects no accepted message. It needs the size before the data, and
`SIZE` can be missing. ADR-019 point 3 (proposed) already plans it at `RCPT`, for each account, and T14c holds
it. Change 5 does not stand in its way: it says only what this limit promises. What would change it: a measured case
where writers keep failing one another near the limit.

## What this does not change

The order of the steps up to the `250`, the file format, the EVP frames, the 30 days, and every invariant. Of
SCR-030, the deletion of the records in `tmp` and the counting of files being written stay.

## Still open for the cards

What an engineer would still have to guess. The recommendations are *judgment*.

1. **The delete after the `Ack` fails.** The code lets the record be taken again (`lib.rs` 376 to 387), so it is sent
   again under the same id. The proposed text is silent. Recommendation: T15 keeps this, with a wait before the
   next try.
2. **A spool that stops and opens in a loop.** Somebody must wait and raise an alert. No card has this.
   Recommendation: the card that writes the `main` of `edge-spool` (T15).
3. **How T15 holds a taken record across tasks.** By the borrow, as now, or by an `Arc` inside. With an `Arc` the lock
   on the root must live as long as the last writer or taken record (handoff, "For T12 and T15", item 6).
4. **A file system that ignores case.** Two spellings of one name are one file but two marks (handoff, item 8). It
   needs one text form of the name: OP-8 of card T14, for T14b.

## Effects elsewhere

- SCR-030: its section on this request, and its status line, say what is replaced.
- `docs/company/decisions.md`: the row of this acceptance says that it replaces half of SCR-030.
- T07 (draft), lines 169 to 171 and OP-4: the spool's rule becomes "each name alone".
- T16a: no change. Its model is the one chosen here.
- `spec/crypto.md`, O-21: gains the rule of change 4. The way the id is made stays open there.
- T05 (draft), OP-8, asks where the delivery id comes from: the same rule binds the answer.
- T15 and T17: the rules under "Known limits".
- T28: the rule of change 1. Also, `edge-spool` opens the spool before it listens to `edge-smtpd`; that is T15's.
- T44: under this model the names `tmp` and `ready` are safe only once the spool's root was synced. The card that
  makes the directories should sync the root (*judgment*).
- T12: keep the time between the sync of `ready` and the `250` short.
- SCR-004 takes these texts over.

## Outside this request

The commit record of ADR-019 point 4 (proposed) is written under a temporary name and renamed too. A message to
several recipients is not covered here. Card T14c must be held to the same crash model: "each name alone", for the
commit record, for the records it lists, and for the mark of each departure.

## Not measured

Nothing was run. No test was made on a disk that loses power. How often a `250` is lost is not known. The time of a
sync on the edge's disk is not known, nor what it costs that stores and removals sync one directory under one lock.

## Open questions

1. **A backup or a disk search that only reads the spool directory.** Change 1 leaves the directory to `edge-spool`
   alone. Recommendation (*judgment*): run the disk search of INV-1 on a copy of the disk, or with `edge-spool`
   stopped.
