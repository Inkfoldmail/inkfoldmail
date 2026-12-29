# SCR-042: The spool: conditions of the write order, the crash model, and a message delivered twice

- Status: Draft
- Date: 2026-12-28
- Author: drafted for the CTO (Opus 5.6)
- Spec sections changed: B5.3, "Spool file" (the path), "Write order", "Spool limits" and "Semantics". It also
  replaces a part of the two sentences of SCR-030
- Protected parts touched: the spool write order and EVP semantics (B0.9)
- Human review needed: none beyond the CTO, who accepts it after a Fable 5.2 check
- Sources: SCR-030, "Open after the Fable 5.2 review"; ADR-019 points 3, 4 and 6 (proposed); task card T14 and the
  code of T14a on branch `34-t14a-spool` at commit `3ff2c97`; the draft of task card T07, OP-4, on branch
  `46-card-t07` at `b861832`; the blob code on branch `35-t16a-blobs` at `4282f8d`; RFC 5321 sections 4.5.3.2.6 and 6.1

## Summary

SCR-030 is safe only under conditions that B5.3 does not state. This request states them, and it names the crash
model. Under the harder of the two models in use, `take` in T14a can lose an accepted message. The fix is to stop
moving accepted files: a record stays in `ready` until its `Ack`. It costs no extra sync. The request also accepts
that a message can arrive twice when the sender never saw the `250`, and adds no reservation of space.

## Changes

### Change 1: B5.3, what "at a start" means
- **Now** (SCR-030, accepted): "At a start the spool deletes every file in `tmp` and moves every file in `inflight`
  back to `ready`."
- **Proposed**, in its place:

> At a start the spool deletes every file in `tmp`. "At a start" means when `edge-spool` opens the spool, before
> any writer runs and before any record is taken. It does so when the process starts, and again after a failed
> directory sync has stopped the spool. No other process opens the spool directory.

- **Why**: with a writer running, the start would delete a file that is about to be answered with `250`. The second
  opening is not in SCR-030's list. The code needs it: its handoff says to open the spool again after it stopped.
  `inflight` goes with change 3.
- **Invariants and tests**: FR-3. Tests: a second opening is refused; a crash at each step of the start.

### Change 2: B5.3, Write order
- **Now** (spec line 490): "**Write order:** write to `tmp` → `fsync` → rename to `ready` → `fsync` the directory
  → only then reply `250`."
- **Proposed**, after it:

> The directory that is synced is `ready`. No record is taken for delivery before that sync has returned. If the
> sync fails, there is no `250` and the spool stops until it is opened again.

- **Why**: if a file could leave `ready` before the sync, the sync would no longer make it safe there, and `250`
  would be sent for a file that a power cut can lose (under the harder model below). With change 3 no file leaves
  before its `Ack`. The rule then only avoids delivering a record that was never answered. It costs nothing.
- **Invariants and tests**: FR-3. Test: `take` waits while the sync of `ready` is blocked.

### Change 3: B5.3, the crash model, and no move after the `250`
- **Now** (spec line 476): the path has "{tmp,ready,inflight}". Nothing says what `inflight` is for, nor what a
  power cut may do.
- **Proposed**: the path has `{tmp,ready}`, and after the text of change 2:

> - The spool is built for this power cut: a synced file keeps its bytes. In each directory each name is, on its
>   own, in any state it had since that directory was last synced. So after a rename that is not synced, a file
>   can be under both names or under neither.
> - A file that was answered with `250` is therefore never renamed. A record on its way to the vault stays in
>   `ready`, and `edge-spool` remembers in memory which records are taken. After the `Ack` it deletes the file and
>   syncs `ready`.

- **Why**: "The crash model" below.
- **Invariants and tests**: FR-3. Test: the crash test of T14a at every step, under the rule "each name alone".

### Change 4: B5.3, Semantics, the message delivered twice
- **Now** (spec line 519): "the vault deduplicates on `(delivery_id, account)` for 30 days".
- **Proposed**, after it:

> - this check catches a record that the edge sends again. It does not catch a message that the sender sends
>   again: the edge gives the new copy a new delivery id. So a message that was stored, but whose `250` did not
>   reach the sender, can be delivered twice. This is accepted;

- **Why**: "The message delivered twice" below.
- **Invariants and tests**: FR-2 stays as it is. Test: a crash after the rename and before the reply, then the same
  message again: none is lost, and two copies are allowed.

### Change 5: B5.3, Spool limits
- **Now** (SCR-030, accepted): "The byte limit counts the lengths of all files in `tmp`, `ready` and `inflight`,
  files that are still being written included."
- **Proposed**, in its place:

> The byte limit counts the lengths of all files in `tmp` and `ready`, files that are still being written
> included. Each piece is counted before it is written, in one step with the check, so writers together do not
> pass the limit. A record that has begun is not promised room for the rest.

- **Why**: "The byte limit" below.
- **Invariants and tests**: INV-5. Test: two writers for the last bytes, one gets them.

## What the code of T14a does already

*Observed*, read at commit `3ff2c97`. No test was run for this request. `lib.rs` and `fs.rs` are in
`crates/inkfold-spool/src/`.

**The start (change 1).** Done inside the crate.
- `Spool::open` clears `tmp`, returns `inflight`, counts, and syncs the three directories before it returns
  (`lib.rs` 60 to 107). A writer can only be made from an open spool (`lib.rs` 114).
- It locks the root directory first (`fs.rs` 66 to 76). A second opening gives `Locked` (`tests/real_files.rs` 60).
- Writers and taken records borrow the spool (`lib.rs` 280 and 371), so none can outlive it into a second opening.
- Not covered: the lock stops only a program that asks for it. Another program could still change the files. B3.1
  gives this directory to `edge-spool` alone, but the sandbox is not built. `crates/edge-spool/src/main.rs` is
  an empty `main`, so nothing yet shows the order inside the process.

**The sync of `ready` (change 2).** Done.
- `commit` holds one lock over the rename and the sync of `ready` (`lib.rs` 330 to 335). `take` needs the same lock
  (`lib.rs` 156). A failed sync stops the spool (`lib.rs` 233 to 238).
- The test is `fr_3_nobody_takes_a_record_before_its_directory_is_synced` (`src/tests/rules.rs` 93).
- `ready()` lists names without the lock, so a name can show before its sync returns. `take` still waits.

**The crash model (change 3).** Not done. `take` renames from `ready` to `inflight` and syncs nothing (`lib.rs` 155
to 171).

## The crash model

Two fakes in this project describe different disks (*observed*, T07 OP-4 and the code of both):

- **In order** (the spool, `src/fake.rs` 3 to 8): the changes to one name reach the disk in order, and "a rename is
  there as a whole or not at all".
- **Each name alone** (the blob store, `crates/inkfold-store/src/blobs/model.rs` 98 to 106): after a power cut each
  name is in any state it had since its directory was synced. A renamed file can be in both places or in neither.

Each rename of T14a under both models:

| Rename | In order | Each name alone |
|---|---|---|
| store, `tmp` to `ready` | safe with a sync of `ready` | safe with a sync of `ready`. Before the sync the file can be lost, but no `250` was sent. If it is in both places, the start deletes the one in `tmp` |
| take, `ready` to `inflight` | safe with no sync | **can lose an accepted message**: in neither place |
| put back, and the move at a start, `inflight` to `ready` | safe with no sync | **can lose it** in the same way |

Under the harder model a sync after the rename does not repair the last two: the power can go between the rename
and the sync. T07 OP-4 says the same. The other result, the file in both places, is bad too: T14a leaves such a
record where it is, and it "can be neither taken nor stored" (`lib.rs` 34 to 36). It is not lost, but it is not
delivered until a person looks.

What file systems do (all *recalled*, not checked): POSIX does not say what a rename leaves after a power cut. On
ext4 and XFS with journalling a rename is one transaction, so "in order" should hold. For Btrfs this is less sure.
The spec names no file system for the spool, and the spool does not check which one it is on.

### Options

Syncs are counted for one record that is stored, taken once, acknowledged and removed. A message has one record for
each recipient account, so multiply by the accounts. Counted from the code and the design, not measured.

| Option | Store | Take | Remove | Sum | Each failed delivery adds |
|---|---|---|---|---|---|
| 1. Each name alone; the record stays in `ready` | file, `ready` | 0 | `ready` | **3** | 0 |
| 2. In order; T14a as it is | file, `ready` | 0 | `inflight` | **3** | 0 |
| 3. Each name alone; move with a second name | file, `ready` | `inflight` | `inflight`, `ready` | **5** | 2 |

1. **Each name alone, and no move (recommended, *judgment*, high confidence).** No accepted message depends on what
   a file system does with a rename. The syncs are as many as today. The list of taken records is short: B5.3 has
   "at most 4 frames in flight". A crash forgets the list, so the records are sent again with the same delivery id,
   as today. Cost: T14a changes before it merges, and nobody can see on the disk which records are on their way.
2. **In order.** No change to the code. It rests on the *recalled* behaviour above. The file systems must be checked
   against their documentation before T12c, the operator guide must name the allowed ones, and an operator who uses
   another can lose accepted mail without a sign.
3. **A second name instead of a rename.** Make a hard link in `inflight`, sync `inflight`, then remove the name in
   `ready`. Putting it back does the same the other way. The file always has one safe name. The start must accept a
   record in both places as normal. The sync of `ready` at the end is there so that a removed record does not come
   back; without it the sum is 4 and the vault's check catches the copy. It keeps `inflight` and gains nothing
   else.

What would change the recommendation: a need to see on the disk what is on its way.

Neither model covers a disk that reports a sync as done and loses the data.

## The message delivered twice

The edge renames the file and then crashes, or the connection breaks, before the `250` arrives. The file is in
`ready`, so the start keeps it and it is delivered. The sender saw no `250` and sends again. A failed sync of
`ready` can end the same way: the file may be there at the next start.

What the texts say:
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
2. **The vault compares a hash of the sealed message.** It does not work. The new copy has a new delivery id, which
   is in the routing record (B5.2 step 4), so the whole record always differs. The encrypted parts differ too,
   since each sealing uses new random values (*recalled*; B5.2 does not say it).
3. **The vault compares a tag of Message-ID and envelope.** The vault cannot make it: these values are inside the
   sealed envelope (B5.2 step 3), and INV-3 keeps every unwrapped private key away from the vault. The edge would
   have to make the tag and send it. Costs:
   - a new field in the sealed record, the spool header and the vault's table: the sealing format is protected too;
   - it can lose mail. The sender chooses the Message-ID. Someone who knows or guesses it can send a false message
     first, and the real one is then answered with `250` and dropped;
   - a tag without a key lets the vault test guesses. B5.5 refuses that for content: "There is no content-hash
     deduplication, because it would let the server confirm guessed content." With a key on the edge, the vault
     still learns that two messages are the same.
4. **The edge derives the delivery id from the message.** A keyed hash over the received bytes, the envelope and the
   account. The vault's present check then catches the second copy, with no new field. Costs:
   - a new key in `edge-keyd` that must survive restarts, and a new use of cryptography (B6, B6.9 review);
   - the vault learns that two deliveries are the same;
   - a message sent twice on purpose, byte for byte, arrives once;
   - it misses a second copy with any changed byte;
   - it goes against the random id that O-21 in `spec/crypto.md` recommends.

INV-3 is the invariant that keeps the vault from reading mail. B1.2 has none that says it in those words. Options 3
and 4 break no invariant as written, if the tag has a key. They show the vault more than it sees today. If
duplicates turn out to matter, start from option 4 and not from option 3 (*judgment*).

## The byte limit

SCR-030 says of many writers passing the limit together that counting "does not prevent it: only a reservation
taken before writing would". That holds for a count made after writing. T14a does better: it adds each piece to the
count and checks the limit in one step before it writes (`lib.rs` 205 to 212 and 298 to 301; test
`inv_5_one_of_two_writers_gets_the_last_bytes`, `src/tests/rules.rs` 148). Change 5 makes that the rule.

**Guaranteed**, with any number of writers: the counted lengths do not pass the limit by writing.

**Not guaranteed:**
- That a record which has begun can finish. Several writers can each use a part of the last room, and all of them
  can fail. Each sender gets `452` and tries again. No accepted message is lost.
- That the disk holds no more than the limit. A file uses more space than its length. A removal from `tmp` is not
  synced, so a crash can bring the file back until the next start removes it (T14a handoff, open point 3).
- That the spool is below the limit at a start. After the limit was lowered it opens above it and takes nothing new.

**A reservation of the whole record: not here (recommended, *judgment*, high confidence).** It would refuse early
instead of late. It saves work and protects no accepted message. It needs the size before the data, and
`SIZE` can be missing. ADR-019 point 3 (proposed) already plans it at `RCPT`, for each account, and T14c holds
it. A second one in the store would count the same bytes twice. What would change it: a measured case where writers
keep failing one another near the limit.

## What this does not change

The order of the steps up to the `250`, the file format, the EVP frames, the 30 days, and every invariant. Of
SCR-030, the deletion of `tmp` and the counting of files being written stay.

## Effects elsewhere

- **T14a (not merged).** With change 3: `take` marks a name in memory instead of renaming; dropping a taken record
  clears the mark; `remove` deletes from `ready` and syncs it; the listing leaves out taken names; `inflight`, its
  recovery and `in_two_places` go; the fake uses the harder rule. The card names `inflight` and changes too.
  No spool exists anywhere yet, so nothing is migrated.
- T07 (draft), OP-4: with option 1 both owners use "each name alone", and the fake needs only that rule.
- T16a: no change. Its model is the one chosen here.
- T15 or T28: `edge-spool` opens the spool before it listens to `edge-smtpd`, and the sandbox keeps other processes
  out of the directory.
- T12: keep the time between the sync of `ready` and the `250` short.
- ADR-019 (proposed): a message to several recipients is not covered here. Its commit record needs the same rule:
  not renamed once `250` was sent. SCR-004 takes these texts over.

## Not measured

Nothing was run. No test was made on a disk that loses power. How often a `250` is lost is not known. The time of a
sync on the edge's disk is not known.

## Open questions

1. A backup or a disk search that only reads the spool directory. Change 1 says no other process opens it.
   Recommendation (*judgment*): keep the strict sentence, and run the disk search of INV-1 with `edge-spool`
   stopped, or on a copy of the disk.
