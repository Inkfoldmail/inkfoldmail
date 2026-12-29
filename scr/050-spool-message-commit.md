# SCR-050: One message to several recipients is stored whole or not at all

- Status: accepted by the CTO under the CEO's delegation, 2026-12-29, after one Fable 5.2 check, one second read by Opus 5.6 and the CTO's read of the whole text
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.3, "Spool file", "Write order" and "Spool limits"; B5.1, two sentences after the cap on sealed
  size. It adds to texts that SCR-042 and SCR-044 gave B5.3. `spec/SPEC.md` is not edited here
- Protected parts touched: B0.9, "the spool write order and EVP semantics (B5.3)". EVP itself does not change
- Human review needed: the CTO accepts it under the CEO's delegation (`CLAUDE.md`, the SCR rule), after a Fable 5.2 check
  and a second read by Opus 5.6, which the CEO lets stand in until Fable 5.2 is available again (row of 2026-12-29). The CEO allowed row D12 on
  2026-12-29. The CTO reads the operator's step in D16 as the same case, told to the CEO on 2026-12-29. It uses a hash without a key, to find damage only: **not reviewed by a cryptographer** (B6.9)
- Sources: B0.9, B1.2, B5.1, B5.2 and B5.3; SCR-029 (row 34), SCR-030, SCR-042, SCR-043, SCR-044; finding AF-10; ADR-019
  points 4, 5 and 9 (proposed); the CTO's rulings for this request, 2026-12-29 (its scope, the split, X-32, and those
  under "Ruled by the CTO"); X-32 (`docs/company/decisions.md`, line 25, and the CEO's answer in the row of 2026-12-29, "**X-32, for a message to several people:**", on branch
  `43-scr-account-db` at `f4e67b1`, not yet on `main`); the CEO's directive of 2026-12-28 (lines 27 and 45); task card
  T14, OP-10 and OP-11; `crates/inkfold-spool` on `main` at `89eb5b7`, unchanged at `34b1170`, where the check read it; the Fable 5.2
  check of this request, 2026-12-29 ("the check" below); the second read, by Opus 5.6, 2026-12-29 ("the second read" below)

## Summary

B5.3 stores one file at a time. A message to several recipients is several files, and no accepted text says when they
count as stored together. This request adds one small file, the **list**. It is written before the first record becomes
visible, and it is removed after the last one is safe. Its removal is the commit. While a list is on the disk, no `250` was
sent for its message, so a start takes that message back. After the commit nothing is left but ordinary records. A
message with one recipient is stored in the same order as before; new for it is that a deletion that fails after a failed step stops the spool.

*Observed* marks what was read in a source. *Worked out* marks a sum or a step of logic. *Judgment* marks an opinion.
*Recalled* marks memory. *Modelled* marks a result of a model under "What was run"; where it is the check's
and not the drafter's, the text says so. N is the number of records of a message.

## What the texts promise about `250`

**The spec makes one promise, in one direction.**

- B5.3, line 490: "**Write order:** write to `tmp` → `fsync` → rename to `ready` → `fsync` the directory → only then reply
  `250`."
- SCR-042, change 1: "A writer's sender gets `250` only if its commit returned success."

So after a `250` every recipient's record is safe. The spec does **not** promise the reverse, that without a `250`
nothing is delivered. SCR-042, change 4, accepts the opposite for one record: "a message that was stored, but whose `250` did
not reach the sender, can be delivered twice. This is accepted".

**The CEO's directive asks for more** (*observed*, `docs/company/directives/2026-12-28-architecture-decision.md`):

- Line 27: "Publish one durable commit covering all accepted recipients before returning final SMTP success. Delivery workers
  may consume only committed work."
- Line 45, demonstration 2: "Interrupt a two-recipient write at every commit boundary. A definitive rejection must leave no
  delivery work. An acknowledged message must recover both recipients."

The designs are measured against both. **For the spec's sentence alone, design A below is enough and is the smallest. It
fails the directive.** The recommendation is the smallest design that keeps both.

**One wish that no design here can keep:** "no `250`, so never handed to a worker". A commit must be on the disk before the reply, so there is always a
moment at which the message is stored and the sender does not know it. In the recommended design it fails in three places (the
check, *modelled*), each time for the whole message and never for a part:

1. A power cut after the list is removed, with the removal on the disk (row D6). For one record SCR-042 accepts it as row A3.
2. A power cut after the commit and before the `250` arrives (row D7). SCR-042 accepts it as row A4.
3. No power cut: removing the list reports an error although it was done, or the last sync fails. The spool stops, and the next opening
   finds no list and keeps the records (row D15). It is the case of SCR-042's row A6, for several records.

What does hold: after a refusal with the spool still running, nothing is left to deliver.

## The designs compared

All are held to SCR-042's crash model, "each name alone": a synced file keeps its bytes; a file that was not synced keeps any
prefix; each name is, on its own, in any state it had since its directory was last synced.

"Told nothing" means that the connection broke. The sender then tries again, with new delivery ids.

### What the vault's duplicate check does, in every design

The vault knows a record by `(delivery_id, account)` (B5.3, line 519). It absorbs what **the edge** sends again: after a lost
`Ack`, a lost link or a restart, the id is the same. It does not absorb what **the sender** sends again: "the edge gives every
accepted transaction delivery ids of its own" (SCR-042, change 4). So no design may lean on it for a sender's second try.

### A. No commit record: each record alone

*Order:* for each recipient: write in `tmp`, sync the file, rename, sync `ready`. `250` after the last.

| Point | The start finds | The sender was told | Result |
|---|---|---|---|
| Crash before the first rename | nothing in `ready` | nothing | one copy each, from the retry |
| Crash after some records are stored | those records, and delivers them | nothing | **part of the message is delivered**. The retry gives those recipients a second copy. If the sender gives up, the others get none |
| Crash after the last sync, before the `250` arrives | all | nothing | two copies each |
| Crash after the `250` | all | `250` | one copy each |
| No crash: a later record fails, for example no room | the earlier records, perhaps delivered already | a refusal | **work left after a refusal**; each retry can add a copy (AF-10) |

*A variant, A2:* write and sync all files, rename all under the lock, sync `ready` once, and undo the renames on an error. It
cures the last row. It is **not** one atomic step: before the sync any part of the names can be on the disk, so the second row stays.

*Accepted sentences touched:* A: none. A2: card T14, line 134, for the undo.

### B. A commit record, written last (ADR-019, point 4)

*Order:* write and sync N files; rename them; sync `ready`; write and sync the commit record in `tmp`; rename it to `ready`; sync
`ready`; `250`. A record that no commit record lists is not delivered.

| Point | The start finds | The sender was told | Result |
|---|---|---|---|
| Crash before the first sync of `ready` returns | any part of the records, no commit record | nothing | removed; one copy each, from the retry |
| Crash before the second sync of `ready` returns | all records; the commit record present or absent | nothing | absent: removed. Present: all delivered, two copies each |
| Crash after the `250` | all, and the commit record | `250` | one copy each |
| Crash after the `Ack` and removal of one record | the commit record lists a record that is absent | `250` | **delivered or lost? It cannot tell** without a durable mark for each departure |
| The commit record is damaged later | records that nothing lists | `250` | **accepted mail that is stuck** (kept, not delivered), or an exception to the CEO's rule (X-32) |
| A record that was stored alone, as merged code does | a record that nothing lists | `250` | **hidden**, unless each message with one recipient gets a commit record too |

*Why it does not fit.* Accepted text and merged code deliver a record that nothing lists. SCR-042, change 3: "every record
in `ready` is sent". B turns this default round, and with it the meaning of a commit for one record. It touches that
sentence for every record; SCR-042, change 1, "Anything else in `tmp` is left"; SCR-044, decision 4, by which a commit record in
`ready` is a foreign file today; and card T14, lines 134, 136 ("The syncs of one record are 3"), 144 and 146.

### C. One atomic step for all records

- **One file with all records.** It breaks "One file per `(delivery_id, account)`" (B5.3, line 474) and the bytes of SCR-044. One
  recipient's `Ack` could not remove one recipient's record.
- **One directory for each message, renamed from `tmp` to `ready`.** *Order:* make the directory; write and sync N files in it; sync
  it; sync `tmp`; rename it; sync `ready`; sync `tmp`; `250`.

| Point | The start finds | The sender was told | Result |
|---|---|---|---|
| Crash before the rename | the directory in `tmp` | nothing | removed; one copy each |
| Crash after the rename, before both syncs return | the name in either place, in both or in neither | nothing | all or none. **In both, emptying the one in `tmp` empties the one in `ready`**, so the start needs a rule for it |
| Crash after the `250` | the directory in `ready` | `250` | one copy each |
| After an `Ack` | the directory with one record less | `250` | needs a sync of that directory, and its removal when it is empty |

  The merged layout does not allow it. The file layer has no call that makes, renames or removes a directory, and a directory in
  `ready` is foreign to `ready()` and `take`. It changes the path that SCR-044 fixes and "A record is a regular file with
  the name of a record" (SCR-042, change 1), and the crash model says nothing about directories.

### D. A list, written first (recommended)

This is AF-10's own proposal: "write all to `tmp`, record an intent that lists them, then rename. On restart an unfinished
intent removes its files." The order is in the next section and the crash table follows it.

### Side by side

Syncs are counted, not measured. "Later" is what the removals after the `Ack`s add.

| | A | A2 | B | C, directory | **D** |
|---|---|---|---|---|---|
| Syncs up to `250`, N records | 2N | N + 1 | N + 3 | N + 4 | **N + 4** |
| For N = 2 | 4 | 3 | 5 | 6 | **6** |
| For N = 1 | 2 | 2 | 4 | 5 | **2, as today: no list** |
| Later | N | N | N, and a mark for each departure | at least N | **N** |
| Keeps the spec's promise about `250` | yes | yes | yes | yes | **yes** |
| No work left after a refusal without a stop | **no** | yes | yes | yes | **yes** |
| All or none after every crash | **no** | **no** | yes | yes, with the extra rule | **yes** |
| Damage to its extra file can strand accepted mail | no such file | no such file | **yes** | no such file | **no** |
| Changes how one record is stored | no | no | **yes** | **yes** | **no** |
| New bytes | none | none | a file | none | a file |

**Recommendation: D** (*judgment*, high confidence). It costs two syncs more than A for two recipients, and fewer than A from five
recipients on (*worked out*: N + 4 < 2N). What would change it: the CEO saying that a part of a message may be delivered
after a crash. Then A2 is the smallest, with no new file.

## The recommended design in exact terms

### 1. The list

- **Place and name:** in `tmp`, the name of the message's first record with `.vsi` in place of `.vsp`:
  `tmp/<delivery_id>-<account>.vsi`. A list is not a record. It is never in `ready`.
- **Bytes:** `"VSI1" | entry × N | blake3`. An entry is the 16 bytes of `delivery_id` and the 16 bytes of `account`, as in the header of
  SCR-044, decision 1. The entries stand in the order in which the records were made. The last 32 bytes are BLAKE3, without
  a key or a context, over every byte before them.
- **Length:** 36 + 32N bytes. For N = 2: 100. For N = 100: 3,236. There is no count: the length gives it.
- **A reader takes a `Budget`, and a list is whole only if all of this holds,** checked in this order. Its length is 36 + 32N with N from
  2 to 100; this is decided before a byte is read. Its magic is `VSI1`. Its hash is right. Its first entry is the pair in
  its name. Anything else is **not whole**. So is a list whose read gives fewer or more bytes than the length that was seen
  before; the reader asks for one byte past that length, to see that the file ends there.
- **The budget.** The opening makes the budget of each list itself: the length that was seen, at most 3,236. The one byte asked for past the end is
  not charged. A list never ends in `OverBudget`.
- **A list that cannot be read** (the disk reports an error) is neither whole nor not whole. The opening fails with that error and
  leaves the list where it is. See section 4.

An example, with made-up ids. The entries are the pair of SCR-044's example and a second pair. 100 bytes, with the name
`000102030405060708090a0b0c0d0e0f-a0a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf.vsi`.

| Offset | Bytes | Field |
|---|---|---|
| 0 | `56 53 49 31` | magic |
| 4 | `00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f` | first `delivery_id` |
| 20 | `a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af` | first `account` |
| 36 | `10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f` | second `delivery_id` |
| 52 | `b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 ba bb bc bd be bf` | second `account` |
| 68 | `ea 8c 3d d8 93 dc a9 a2 0b a6 b3 7b 38 d9 df c5 25 b1 b6 2a 4f 52 fd 36 ad cc 2d f0 4f b8 f5 78` | hash |

### 2. The order of a store

**The call.** The caller hands over one record after another and then asks for the commit. The 101st record is refused when it is begun, an empty
message at the commit. N is known only at the commit, and with N = 1 no list is made. The commit of a single record is no longer public: a
message with one record goes through the same call. The names of the calls are the card's.

**N = 1:** the order of SCR-042, change 2, unchanged. No list is made.

**N from 2 to 100:**

| Step | What | Syncs |
|---|---|---|
| 1 | For each record: under the lock, and in one step with the making of its file in `tmp`, look up its name in `tmp` and in `ready`; it must be absent in both, as today. Then write it whole (SCR-044), sync the file | N |
| 2 | Make the list in `tmp`, write it, sync the file | 1 |
| 3 | Sync `tmp` | 1 |
| 4 | Take the lock that `take` and `remove` use. Look up all N names in `ready`; each must be absent | |
| 5 | Rename the N records to `ready`, one after another | |
| 6 | Sync `ready` | 1 |
| 7 | Remove the list | |
| 8 | Sync `tmp`. **When this returns, the message is stored** | 1 |
| 9 | Free the lock, report success, and only then `250` | |

The sync of each record's file is SCR-042's. Each of the others is needed (*modelled*: each was left out in turn, and the walk found the failure
named here):

- without the sync of the list's file in step 2, or without step 3, a part of the message can be in `ready` with no whole list, and is delivered;
- without step 6 before step 7, the same;
- **without step 8, the list can come back after the `250`, and the next start deletes accepted mail.** The implementation must not
  save this one.

**The look in step 1 is part of the commit.** A list may name only records that this store made. Without that look a list could name a
record that was accepted earlier, and a crash would make the start delete it (*modelled*: with the look no state loses it). From
step 1 on the file in `tmp` keeps the name, so no other store can bring it into `ready`.
**The look and the making of the file are one step.** If another store could finish between them, the list would name that store's accepted record (the second read,
*modelled*: accepted mail lost).

The lock is held from the look of step 4 to step 9, or to the end of the undo. Under it no other store looks up, makes or renames a name, and no record is taken or removed. So no record is taken, and `ready()` gives no name, between the first rename and the
commit. `ready()` can still give a name that is gone again, and `take` then answers "not there", as it can today.

### 3. When a step fails

**Undo** means, in this order: delete from `ready` the records that this store renamed; if there was one, sync `ready`; remove
the list, whenever its creation was tried; sync `tmp`; delete the message's other files in `tmp`. The caller gets the refusal only after that. **If
any step of the undo fails, the spool stops.** From the look of step 4 on, the undo is under the lock,
and the lock is freed only when it has ended. **The order binds.** Without the lock, or with the files in `tmp` deleted before the list is gone, another store of the same
name can get its `250` while the list is still there, and a start deletes that record (the second read, *modelled*).

*Whenever its creation was tried:* a creation can report an error although it was done, and then an empty list is there. It deletes
nothing at a start, but messages with that first name would be refused until then (the check, *modelled*). So the undo looks for the
list and removes it if it is there. A list that is absent is no failure of the undo.

| Failure | What the spool does |
|---|---|
| Step 1 (a name in use is one case), or the cap of section 5 | deletes the message's files in `tmp`; refusal. No list exists yet, so nothing is synced. If a deletion fails, the spool stops, also after a failed write or file sync, where merged code goes on today. The same if the caller gives the message up before its commit. A file whose creation reported an error although it was done is not looked for: it stays until the next start, and its name is refused until then, as in merged code |
| Step 2 | undo; refusal |
| Step 3 | the spool stops |
| Step 4: a name is in use, or a look fails | undo; refusal. The undo does not touch the file that has the name. After step 1 such a file can only come from another program, which SCR-042, change 1, rules out ("Only `edge-spool` has the spool directory in its file-system view"). A crash before the undo has ended makes the start delete it |
| Step 5: a rename fails | looks at `ready`, as SCR-042, change 2, says. The name is surely absent: undo; refusal. It is there, or the look fails: the spool stops |
| Step 6, 7 or 8 | the spool stops |

The sync of `tmp` in the undo is needed too. Without it the list can come back after its names were used again and answered with
`250`, and a start then deletes that mail (*modelled*). Ids are not meant to be used twice, but the store does not rest on that.

After a stop there is no `250`, and the next opening settles the message by section 4.

### 4. What a start does

"At a start" is each opening (SCR-042, change 1). In `tmp`, before anything can be taken:

1. Go through `tmp`. For each regular file with the name of a list:
   - **whole:** delete from `ready` each listed record that is there; sync `ready`, **always, also when nothing was deleted**; then
     remove the list. Only a regular file is deleted. Anything else under a listed name is left and counted;
   - **not whole:** remove the list, delete nothing from `ready`, and count it in the report.

   Delete every record in `tmp`, as today.
2. **Go through `tmp` again, for lists and for records, until a pass removes nothing.** A listing can miss names while its directory
   changes (`src/lib.rs`, line 92), and a missed list is a message that is not taken back.
   A pass that removed a list is not idle.
3. Count the bytes. Sync `tmp` and `ready`, **always.** Only after both syncs does the opening return.

**Any other error of the disk while a list is settled makes the opening fail too.** The list is removed only after all its records are gone and `ready` is
synced.

**The implementation must not save any of these syncs.** Rows S1 to S3, after the crash table, show what each one prevents.

The report gains two counts: records taken back from `ready`, and lists that were not whole. `removed` still counts records in `tmp`
only. The report names no id (INV-7).

**Why it may delete from `ready`.** The `250` waits for a sync of `tmp` that was made after the list was removed. From then on no
crash can bring the list back. An undo and a start sync `tmp` too after they remove a list, before any of its names can be used again.
So a list on the disk means that no `250` was sent for a record it names, and what a start deletes was never promised (*worked out*;
*modelled* by the check).

**Why a list that is not whole deletes nothing.** Step 5 comes after the list and its name are synced. So a list that a crash cut
short has nothing in `ready`. This is the ordinary case. The other case is a list whose bytes changed after a good sync; see "X-32".

**When a list cannot be read, every opening fails** (ruled by the CTO). *The cost:* the edge takes no mail, and delivers none from its spool,
until a person acts. One file of at most 3,236 bytes can cause this. *The operator's step:* the alert names the file, and the operator removes it by hand
while the spool is not open. **That removal is row D12:** the records it named, if they are in `ready`, are delivered. No new command
is made for it. The alert is the one that SCR-042, "Still open for the cards", point 2, leaves to card T15. The list's file name goes
only to the operator's alert, never to a log and never into the crate's errors or `Debug` texts (ruled by the CTO). How the crate passes it on is the build card's.

### 5. The cap of 512 MiB (card T14, OP-11)

**"Sealed bytes" are the four parts: the sum of the four `lens` of a record. The sum over all records of a message is at most
536,870,912.** It is checked in 64-bit numbers as each record is begun, before its file is made. The record that would pass it
ends the whole message with "no room", which is row 34 of SCR-029: `452 4.3.1`, at the end of the message.

- *Why the parts* (ruled by the CTO): B5.1 says "the sum of sealed bytes for one message across its recipients ≤ 512
  MiB". `lens` counts what sealing made, and it is known before the first byte is written. The header and the trailer are the spool's.
- *The other reading,* the length of the files, differs by at most 65,573 bytes for each record: 6,557,300 for 100
  (*worked out*). No stored byte depends on the choice.
- The byte limit of the spool still counts whole files, and it counts the list too (SCR-042, change 5: "all files in `tmp` and `ready`"). The list is
  charged before it is written. Its bytes are given back after the sync of `tmp` that follows its removal.

### 6. The number of records

A message without a record, or with more than 100, is the caller's mistake (`BadRecord`), and nothing is stored. 100 follows from two
sentences: B5.1 (line 392), "up to 100 recipients accepted per message", and B5.2 (line 454), "one `SealedRecord` per recipient account". An
address belongs to one account (B5.5, the table `address`, line 596), so a message has at most as many records as recipients.

## The crash table of the recommended design

Records A and B. "p/a": present or absent after the cut, each name on its own. The rows on a store and on a start were
*modelled*; D9 and D12 were modelled by the check, which found that the table agrees with its model row for row.

| # | The crash falls | On the disk | Told | The start | Each recipient gets |
|---|---|---|---|---|---|
| D1 | in step 1 | `tmp`: records p/a, any prefix | nothing | deletes them | one copy, from the retry |
| D2 | in step 2, or before the sync of step 3 returns | the list p/a, any prefix. Nothing in `ready` | nothing | removes the list and the records in `tmp` | one copy |
| D3 | after step 3, before the first rename | the list, whole. Nothing in `ready` | nothing | as D2 | one copy |
| D4 | in step 5, or before the sync of step 6 returns | the list, whole. A and B p/a in `ready` and in `tmp` | nothing | takes back what is in `ready` | one copy |
| D5 | after step 6, before step 7 | the list, whole. A and B in `ready` | nothing | takes back both | one copy |
| D6 | after step 7, before the sync of step 8 returns | the list p/a. A and B in `ready` | nothing | the list is there: takes back both. Not there: keeps both | there: one copy. Not there: **two copies**, both recipients alike |
| D7 | after step 8, before the `250` arrives | no list. A and B in `ready` | nothing | keeps both | **two copies**, as SCR-042, row A4 |
| D8 | after the `250` | as D7 | `250` | keeps both | one copy. **Not lost** |
| D9 | after the `Ack` for A, in its removal | A p/a, B in `ready`, no list | `250` | keeps what is there | one copy: A goes again with the same id, and the vault knows it (SCR-042, row A10) |
| D10 | in an undo | the list, until `ready` is synced without the records; then the list p/a | nothing: the refusal comes after the undo | takes back what is there | one copy |
| D11 | in a start | the list, until `ready` is synced without the records | nothing | the next start does it again | as before that start |
| D12 | in steps 5 to 8 with the list still on the disk, **and** the list's bytes then change after their good sync | a list that is not whole; A and B p/a in `ready` | nothing | removes the list and counts it; keeps the records | **both, one or none of the records are delivered without a `250`.** Nothing accepted is lost |

Without a crash:

| # | What happens | Told | Result |
|---|---|---|---|
| D13 | a refusal, and the undo is whole | a refusal | nothing is left to deliver, now or after any later crash |
| D14 | the spool stops in step 1, 3, 5 or 6, or in an undo | no `250` | the next opening takes back what is left of the message |
| D15 | the spool stops in step 7 or 8 | no `250` | as D6: all or none |
| D16 | a start cannot read a list | nothing new | every opening fails until a person removes the file; then D12 |

**What a start with one sync or one pass less would do.** The check found these three (*modelled*; the last step of S2 is *worked out*). Section 4 and the proposed text rule them out.

| # | The saving | The steps | The end |
|---|---|---|---|
| S1 | the start does not sync `tmp` at its end | A message of A and B; power cut after its list is written. The start removes the list, and the opening returns. A record with the name of A is stored alone, with `250`. Power cut: the list is back | the next start **deletes an accepted record.** Without a name used again: a part of a message is delivered and the rest is taken back |
| S2 | the start goes through the lists once | `tmp` holds two lists, and the second one's records C and D are in `ready`. The first list is settled and removed, and the listing then skips the second | the opening returns with C and D ready to be taken. C is delivered and removed; the next start deletes D: **a part is delivered** |
| S3 | the start syncs `ready` only if it deleted something | The rename of B fails and did nothing. In the undo, the removal of A reports an error although it was done: the spool stops. It is opened again with no power cut: A is not seen, so no sync, and the list is removed. Power cut before the last syncs: A is back, the list is gone | the next start finds no list and **delivers A alone.** The same if a start fails after its deletions and another follows at once |

**No row of the design (D1 to D16) loses a recipient for whom a `250` was sent. No row but D12, and D16 which ends in it, delivers a part of a message.**

**D15 and the directive's line 45,** "A definitive rejection must leave no delivery work". The spool stops in step 7 or 8, the sender gets,
say, a `451`, and the next opening can deliver both records. *The CTO's reading of a CEO text, not the CEO's words, told to the CEO on 2026-12-29:* a definitive
rejection is a permanent reply. A `451` is not one, and the sender tries again. So D15 is the accepted case of SCR-042's row A6, for several records.
Which reply a stopped spool gives is not decided here. It is OP-24 of card T12, which recommends "A temporary `451` for every failure of ours".

## X-32: records kept after damage

X-32 proposed that the edge delivers "records kept after a damaged commit record". `docs/company/decisions.md`, line 25, calls that an exception to the CEO's
rule "delivery workers may consume only committed work", which "**awaits the CEO's yes.**" Until then the CTO's working reading for this request was the "no" of ADR-019, point
5: kept, not delivered.

- **Its main case cannot arise here.** X-32 is about records whose sender may have had a `250`. In this design no file but the
  record itself is left after the `250`, so damage to a list never touches accepted mail.
- **What is left is D12:** a crash inside steps 5 to 8, and then a change to the bytes of a list that had a good sync. No crash alone gives it (the check,
  *modelled*). What it can do: **both, one or none of the message's records are delivered without a `250`. Nothing accepted is lost.** The start counts the list in its report.
  The count is the same for a list that an ordinary crash cut short, and it is lost if that opening fails after it removed the list. So a person cannot rely on it to learn of D12.
- **This departs from the working reading above.** The records are kept, but they are delivered: the list was the only thing that named them all, so the spool cannot tell
  them from the others in `ready`. Holding them would mean holding every record in the spool. It is what the exception of X-32 proposes, here only for records whose
  sender had no `250`.
- **It is an exception to the CEO's rule, and the CEO allowed it on 2026-12-29** ("yes allow the account database pool and the rare disk damage case"). The row in
  `docs/company/decisions.md` names this case: the edge crashes while it stores a message to several people, and the disk then damages the small file that lists its
  records. It says: "No accepted mail is lost; the worst case is a duplicate or a partial delivery." It does not accept this request.
- **The operator's step of D16 ends in the same delivery.** The CEO's row does not name it. *The CTO's reading, not the CEO's words, told to the CEO on 2026-12-29:* an operator who removes a list that the disk cannot read
  is the same case.
- *If "kept, not delivered" is to be enforced later,* the way to take is this one (the check's way (e)): write the list under a temporary name, sync
  it, rename it inside `tmp`, and then do step 3. A list under its final name was then synced before it got the name, so "final name and not
  whole" is always damage and never an ordinary crash (*worked out*, not modelled). It needs a rename inside `tmp`, which `src/fs.rs` does not have, a rule at a
  start for the temporary name, and no sync more. It only finds the damage. Which records to hold stays unknown, so the choice is then to refuse to open or to deliver.
- *Not taken now either* (the check's way (a)): refuse to open if a list is not whole and the record that its name gives is in `ready`. It is a few lines, but it misses the case in which
  that record is absent and another one is there.
- If this request is changed to design B, the CEO's answer does not cover its damaged commit record, and the question of X-32 is open for it.

## Accepted sentences that change

For one record the file, the order, `take`, `remove` and the 3 syncs do not change. Two things do: its commit goes through the message's call, and a deletion that fails in step 1 stops
the spool. For a message of several records:

| Sentence | Change | Why |
|---|---|---|
| SCR-042, change 1 (line 46): "At a start the spool deletes every record in `tmp` and syncs `ready`. Anything else in `tmp` is left, counted and reported." | A start first settles the lists in `tmp`, and it syncs `tmp` too, always. Merged `recover` and card T14, line 148 ("it syncs both directories"), do so already; the accepted sentence does not say it | Without the first nobody undoes a store. Without the second: S1 |
| SCR-042, change 2 (line 76): "The record can then be in `ready`, and is delivered." | Records that a list names are taken back, not delivered | The CEO's "only committed work" |
| SCR-042, change 3 (line 104): "so every record in `ready` is sent" | The same exception | The same |
| Card T14, lines 125 to 126: "A removal that fails is an error the caller sees, or stops the spool where no caller is left" | In a message's store it always stops the spool, for one record too | Ruled by the CTO: one rule for every undo |
| Card T14, line 134: "deleted by `remove` and by nothing else" | Also by an undo and by a start that finds a whole list | No `250` was sent for these records |
| Card T14, line 136: "The syncs of one record are 3" | Stays true for a message with one record. A message of N takes 2N + 4 with its removals: N + 4 up to the `250`, and N later | The list |
| Card T14, line 144: "every record in `ready` can be taken" | After the lists are settled | The same |
| Card T14, line 146: "anything else it finds (another ending, a directory, a link) is left alone" | But a list in `tmp` | The same |
| SCR-044, decision 4 (line 150), on a file in `tmp` that is no record: "A start leaves it, counts it and reports it." | Not for a file with the name of a list | "No other text is the name of a record" stays true: a list is no record |

## Proposed text

**B5.3, after the text of SCR-042, change 2:**

> **A message with several records.** All records of a message are stored together or not at all. A message has 1 to 100
> records. For one record the order above is the whole order. For more: write and sync every record's file in `tmp` → write
> and sync a list of the records in `tmp` → `fsync` `tmp` → rename every record to `ready` → `fsync` `ready` → remove the list →
> `fsync` `tmp` → only then reply `250`. The message is stored when that last sync returns. No record of it is listed or taken
> before. Each name is looked up in `tmp` and in `ready` in one step with the making of its file in `tmp`, so a list names only
> records that this store made. All names are looked up in `ready` again before the first rename is tried. The time from that look until the
> message is stored, or its undo has ended, is one step: no other store looks up, makes or renames a name in it, and no record is taken
> or removed. The 101st record is refused when it is begun, and a message without a record at its commit.
>
> If a step fails and the spool does not stop, the store is undone before the refusal is given, in this order: the renamed records are deleted
> from `ready`; `ready` is synced if a record was renamed; the list, whenever its creation was tried, is looked for and removed if it is there; `tmp` is synced; and the
> message's other files in `tmp` are deleted. If no list was tried, the undo is only the deletion of the message's files in `tmp`. A message
> that its caller gives up before the commit is undone in the same way. A record's file whose creation reported an error is not looked for: if it is there, the next
> start deletes it. The spool stops
> if a step of the undo fails, if a sync of a directory fails, if the list cannot be removed, or if a rename fails and the record is
> in `ready` all the same or cannot be seen to be absent.
>
> The list is `tmp/<delivery_id>-<account>.vsi`, with the ids of the first record = `"VSI1" | entries | blake3`. An entry is the 16 bytes
> of a `delivery_id` and the 16 bytes of its `account`, in the order in which the records were made. The hash is the
> 32 bytes of BLAKE3, without a key or a context, over every byte before it. A list is whole if its length is 36 + 32 × n
> bytes with n from 2 to 100, its magic and its hash are right, and its first entry has the ids of its name. The length is
> checked before a byte is read. A read that gives fewer or more bytes than that length makes the list not whole. An error of the disk
> does not. The list counts towards the byte limit: it is charged before it is written, and its bytes are given back after the sync of `tmp` that
> follows its removal.
>
> At a start the spool settles the lists in `tmp` before anything is taken. For a whole list it deletes the listed records from `ready`, regular files only,
> syncs `ready`, always, also when it deleted nothing, and then removes the list: no `250` was sent for them. A list that is not whole is
> removed and reported, and nothing is deleted from `ready` because of it. If a list cannot be read, or the disk reports any
> other error while a list is settled, the opening fails. The list is removed only after all its records are gone and `ready` is synced. Lists and records in `tmp` are gone through again until a pass removes nothing. The opening returns only after
> `tmp` and `ready` were synced, always, also when nothing was removed.

**B5.3, in the text of SCR-042, change 1,** the first two sentences become:

> At a start the spool settles the lists in `tmp`, deletes every record in `tmp`, and syncs `tmp` and `ready`. Anything else in `tmp` is
> left, counted and reported.

**B5.3, in the text of SCR-042, change 2,** "The record can then be in `ready`, and is delivered." becomes:

> The record can then be in `ready`, and is delivered, unless a whole list in `tmp` names it at the next start.

**B5.3, in the text of SCR-042, change 3,** "so every record in `ready` is sent" becomes:

> so every record that is in `ready` after the lists are settled is sent

**B5.1, after "above either cap reply `452 4.3.1`":**

> The sealed bytes of a record are the sum of its four `lens` (B5.3). The cap on a message is checked before the file of
> the record that would pass it is made, and then nothing of the message is stored.

## Tests that the build card must carry

In the fake disk of the crate (`src/fake.rs`), which needs no new operation: a list uses `create`, `write`, `sync`, `open`, `remove` and
`sync_dir`. The fake's test helpers do grow: to hold one chosen directory sync (test 6), to change a file in `tmp`, and to change its length between the look
and the read (test 11). Names can be improved; cases cannot be dropped. After each case the next opening is checked with every state
that `all_crashes` gives.

1. **Every step, two records** (demonstration 2): store A and B as one message, take A, remove A, take B, remove B. An error or a
   crash, before or after, at every operation; after an error also at every later one; and again at every operation of every start.
   Expected: success reported and not removed: both there, every byte. Refused with the spool running: neither there. Told
   nothing, or stopped: both or neither. Never one of the two, unless its `remove` was called.
2. **Every step, three records,** one fault for each run. The same expectations.
3. **Two messages at once,** the second with one record, with their steps mixed. Each keeps its own expectations. Also with a shared name, once the first and once the second name
   of the message: the other store has one record, or is a second message. Also with an undo after the first rename. A power cut after every step. Expected: a record that was
   reported stored is there, with every byte.
4. **Names used again.** A message of A and B fails at each step of its store in turn and is undone. Then A alone is stored and
   reported stored. Crash. Expected: A is there. The same after a start that took A and B back, and after a start that found the list and
   nothing in `ready` (S1). **The fake keeps its unsynced history from that start into the store of A:** a fresh fake disk made from a crash state
   after the start would hide the missing sync.
5. **The fake catches a missing sync.** Built by hand as in `fr_3_the_fake_catches_a_success_before_the_sync_of_ready`: everything
   up to step 7 without step 8. Expected: at least one crash state in which the start deletes a record. After the sync: none.
6. **The order,** with syncs blocked: while the sync of step 6 waits, and again while that of step 8 waits, `take` of A does not
   return. After success it does.
7. **Refusals,** each followed by a disk with nothing of the message on it, no byte of it in use, and a store that works: no room at the second record; no room at the
   list; a full disk at the second rename; a creation of the list that reports an error and was done, after which a message with the same
   first name is stored; a caller that gives the message up after its first record; a name in use in `ready` for the second record. **That
   last one also with a crash at every operation:** the record that was accepted before stays, with every byte, in every state.
8. **Stops:** a failed sync in steps 3, 6 and 8; a second rename that reports an error and was done; a look that fails after a failed
   rename; a failed removal of the list; each step of the undo; a deletion in step 1 that fails: after a failed
   write, after a failed file sync, of a record that was finished before, and when the caller gives the message up, each also with one record. Expected for each stop: `Stopped`, then after opening both records or neither.
9. **One record makes no list:** the operations and the 2 syncs are those of today. Two records take 6 syncs up to the commit, three
   take 7.
10. **The list's bytes** are the 100 bytes of the example. A round trip for n from 2 to 100.
11. **A list that is not whole:** every cut of the example; every byte changed; one byte more; n = 1 and n = 101 with a right hash; a
    list that gets shorter or longer between the look at its length and its read; a whole list under the name of its second record. With A and B in `ready`: both stay and are listed, the list goes, the report counts 1 (D12). The same with only A, only B
    and neither. A list of 3,236 bytes, whole and with one byte more, never ends in `OverBudget`.
12. **A whole list** with A and B in `ready`; with only B; with neither; with a directory under the name of A. The directory is left alone and counted.
    `removed` counts the records in `tmp` and not the list.
    A third record that is not listed stays, with every byte.
13. **An error of the disk** at each read of a list: the opening fails, and the list and the records are still there. The next opening fails
    in the same way. With the list removed by hand it succeeds, and the records in `ready` are listed (D16).
    Also an error at each look at a listed record, at each deletion, at the sync of `ready` and at the removal of the list: the opening fails, and the next one without an error leaves
    neither record.
14. **What is no list:** a file `x.vsi`, a directory with a list's name in `tmp`, and a list in `ready` are left and counted.
15. **`inv_5`: the cap,** on the count alone, with lengths and no written parts: seven records whose `lens` sum to 75,497,472 each and an eighth of 8,388,608 are accepted, and with one byte more in
    the eighth it is "no room" before the eighth file is made (SCR-044, decision 7, caps one record). No record: `BadRecord` at the commit. The 101st record: `BadRecord` when it is begun, before its file is made.
    The list at the byte limit: no room for one byte of it is a refusal, and after a store its bytes are given back, not before the sync of step 8.
16. **`inv_5`: the reader** reads nothing of a file longer than 3,236 bytes. A fuzz target for the list.
17. **`inv_7`:** no error, report or `Debug` text shows an id of a list. The name of a list that cannot be read comes out only by the way the card gives it.
18. **`real_files.rs`:** two records as one message, opened again, both read back; and a list placed by hand is settled.
19. **Two lists at one start** (S2): `tmp` holds the lists of (A, B) and of (C, D), and no record of the first; `ready` holds C and D. Expected: after one
    opening neither list is there and `ready` is empty. Also with the two in the other order, and with a fault at every operation of that start.
20. **A start without a power cut between** (S3): a store of A and B that stops, at each step where it can, and also a start that fails at each of its operations; then a
    start on the same fake, with its unsynced history kept; then a power cut before or after each operation of that start; then a start. Expected: both or neither, never
    one. `check_every_start` (`src/tests/crash.rs`) cannot show this, because it makes each state a synced disk before the next start.

Every test of T14a and T14b stays. Four of them build the report field by field, and gain the two new counts with the value 0
(`src/tests/rules.rs`, lines 245 and 313; `src/tests/format.rs`, line 651; `tests/real_files.rs`, line 141). That weakens nothing.

Tests that begin, drop, forget or store a record through the public `RecordWriter` do the same with a message of one record instead, with every assertion kept (`tests/real_files.rs`; the helpers of
`src/tests/format.rs` if that call goes). `a_file_that_cannot_be_cleaned_up_is_reported_and_stays_counted` (`src/tests/errors.rs`) shows a spool that goes on after a failed deletion. It tests the private
raw writer, and it stays: the stop is made by the message's store. The raw writer must therefore tell it, inside the crate, whether the
deletion failed. What the raw writer's own caller gets does not change.

## Values this request proposes

All are **proposed here, judgment**.

| Value | Why |
|---|---|
| The ending `.vsi` | One letter from `.vsp`, and it cannot be the name of a record |
| The list's name is that of the first record | It is unique without a new id, since that name is free in `tmp` and `ready` |
| Its place, `tmp` | `ready` keeps records only, and a listing of `ready` never meets it |
| The magic `VSI1`, and no version field | The file lives for one store. Another form takes another magic, and an older program then treats it as not whole: a copy at worst |
| An entry of 32 bytes, with no count | The length gives the count, so two numbers cannot disagree |
| A plain BLAKE3 of 32 bytes | The same as SCR-044, decision 3. The crate is there already |
| n from 2 to 100, so at most 3,236 bytes; the `Budget` of a list is the length that was seen | 100 follows from B5.1 and B5.2 (section 6). The bound holds before a byte is read |
| "Sealed bytes" are the four `lens` | Section 5. Ruled by the CTO |
| `BadRecord` for no record and for more than 100; "no room" for the cap | Kinds that exist |
| A read of another length is "not whole" | It deletes nothing from `ready`, which is the safe side for accepted mail |
| Two counts in the report of a start | So that a person can see that a start had work to do. They do not tell damage from an ordinary crash ("X-32") |

No limit and no waiting time is new.

## What it costs

- **Time.** For N = 2, 6 syncs before the `250`, where storing each record alone takes 4. Two syncs are made under the lock, where one is
  today. No time was measured.
- **A start can now delete from `ready`.** This is the most dangerous line of the design. It rests on step 8, on the look in step 1, on the sync of `tmp` at
  the end of an undo and of a start, and on the hash.
- **One list that cannot be read keeps the edge from opening its spool** until a person acts (D16).
- **A disk that lies.** Neither model covers a disk that reports a sync as done and loses it (SCR-042). Here such a disk can bring a list
  back after a `250`, and the start deletes accepted mail. Without a list it could lose the renames all the same.
- **Metadata at rest.** For the length of a store, or until the next start, a list shows which accounts got one message. SCR-002,
  which is not written, should name it.
- **Someone who can write the spool** can place a list and have records deleted. They can delete the records themselves too.

## What this does not decide

- The share of an account and of a sender network, a cap on the number of files, and the reservation at `RCPT` (T14c2).
- What a sender network holds after a restart (VB-19).
- A lost or older spool volume (VB-21). An old copy of the volume can hold an old list.
- Staging, and where a sealed record waits before its file is begun (T14, OP-14; SCR-044, decision 6). No plaintext reaches the disk
  (INV-1).
- How a delivery id is made (O-21). The list holds one id for each record and does not ask that they be equal or different.
- The reply for a stopped spool, whether it is temporary, and the reply for a name in use (T12, OP-24), and how `edge-smtpd` asks `edge-spool` for a commit (T12, OP-25).
- What ends a record that is never acknowledged (T14, OP-13), and the 14 days (OP-12).
- The hand-over list and the second store of ADR-019, points 7 and 9.

## Open points of card T14 that this closes

| Point | State after acceptance |
|---|---|
| OP-10, several recipients | Closed. It no longer waits for SCR-004 |
| OP-11, the caps | In part: the cap on a message and what "sealed bytes" are. The shares stay open, for T14c2 |
| OP-12 to OP-15 | Not touched |

## The split of T14c (text for `plan/tasks/T14.md`)

> **T14c1: one commit for a message.** Builds SCR-050 in `crates/inkfold-spool/`: the store of 1 to 100 records as one message, the
> list, the undo, the start, and the cap of 512 MiB on a message. The card names the calls: record after record, then the commit; the
> commit of a single record is no longer public. The card says how the name of a list that cannot be read reaches the operator's alert without being in an error or a log. *Waits for:* SCR-050 accepted. *Owns:* that crate, the lines of
> its new fuzz target in `xtask/src/gates.rs` and `xtask/gates.txt`, and `plan/status/T14c1.md`. No new crate. *Acceptance:* the tests
> of SCR-050, the CEO's demonstration 2 first among them.
>
> **T14c2: shares.** Outline only. The share of a sender network and of an account, their replies, a cap on the number of files, and
> the reservation of space at `RCPT`. *Waits for:* a change request of its own (OP-11), and VB-19.
>
> Staging (OP-14) and the 14 days (OP-12) are in neither part. **No binary may answer `250` for real mail on T14c1 alone:** what T12c4 waits for beside it
> stays as its card says.

## Effects elsewhere

- **ADR-019** (proposed). Point 4's commit record and its marks of departure are replaced by the list. Point 5's exception loses its main
  case ("X-32" above). Point 9 has a second store confirm "the sealed records and the commit record", and the working
  reading X-60 puts the hand-over list "beside the commit records": both need new words, since no commit record exists.
- **SCR-004** (not written) takes this text over, and no longer owes the commit of a message.
- **T12c4.** Its deliverable 26, "One commit for all recipients, then `250`", has its meaning here. Its "commit all" is one call for a message.
- **T15.** The window still sees single records, and `ready()` gives committed ones only. Its alert for a spool that does not open names the list that cannot be read
  (section 4).
- **T28.** No new system call. `edge-spool` now also reads files in `tmp` and syncs `tmp` outside a start.
- **`docs/plan.md`:** the row of T14c becomes two.

## What was run, and what was not checked

- **Run:** a model of this design in a short script outside the repository. It follows the crash rules of `src/fake.rs` and puts an error or a
  crash, before or after, at every operation of a store, a second fault after every error, and a fault at every operation of every
  start that follows, until no state is new. Two records: 3,301 runs. Three records with one fault: 121 runs. A name that `ready` holds
  already, with one fault: 58 runs. The outcomes
  were those of the table. A and A2 were run too and gave the failures named above. The syncs of steps 2, 3, 6 and 8, the
  undo's sync of `tmp` and the start's sync of `ready` were each left out in turn, and each time the model found a failure.
- **Run by the check,** with a model of its own that also has the merged lock, `take`, `remove`, `ready()` and the listing by position. No violation in D, beyond D12, for: two records, stored,
  taken and removed, with two faults (373 runs, 3,330 starts, with the undo's new rule for the list); three records; a store beside an accepted record; names used again; **two messages at once,**
  in every order of their steps with a power cut after every operation; and **the removal after an `Ack`.** It also modelled **damage to a list,** whose
  result is D12. It left out each sync in turn, those of a record's file, of the undo and of the end of a start among them. Each is needed; the undo's sync of `tmp` only if a name is used again. It found S1 to S3 in
  the words of the first text, and not in the design.
- **After the check the drafter's model was run again** with the undo's new rule for the list ("whenever its creation was tried"): the 3,301 and the 121 runs, no violation. The 58 runs and the other left-out syncs were not
  repeated by the drafter.
- **Limits of the check's model,** as it states them: at most three records; orders of two messages carry no error but one forced stop; its forced undo never reached the undo, which the second read found, repaired
  and ran without a violation, with one error at any operation as well; no byte limit; the
  counting pass of a start is not modelled.
- **Run by the second read,** with a copy of the check's model, repaired and widened, and run again after ruling 10: no lost accepted record and no part delivered in D as the rules now read, beyond D12, for two records with two errors (365 runs, 3,311 starts), three records with two errors, names used
  again, two lists at one start, and one error at any operation in every order of two stores, shared names included (111,478 runs, 140,558 starts). With damage to a list it found 42
  violations, all of them a part delivered without a `250`, and no accepted record lost. It found that the first proposed text left out the lock and the order of the undo, and that accepted mail is lost without them. *Its limits:* at most four
  records and two messages, two errors for one caller and one for two; no byte limit, no counting pass, no short or long read.
- **Not run by anyone:** B, C and way (e) under "X-32", which are worked out by hand; any code of the project. The models are not the crate: the tests above are the proof.
- **The hash of the example** was computed by the drafter twice, by a script written from the algorithm and by the crate `blake3` 1.8.9. The two
  agree, and the script also gives both trailers of SCR-044. The check computed it once more, with code of its own, and got the same.
- No file system was tested, and no disk that loses power. That a failed `fsync` can be followed by one that reports success is
  *recalled* in SCR-042. The design stops after the first failure, so no `250` rests on the second.
- No cryptographer has read this. The second read (Opus 5.6) read the whole text after the check's fixes went in. It then read the
  changes that followed, and asked for six replacements. The CTO has read the whole text with those six in it. No other agent has.

## Ruled by the CTO

All on 2026-12-29, 1 to 7 after the check, 8 to 13 after it or after the second read. They took effect when this request was accepted.

1. **Design D, as drafted.**
2. **The check's three must-fixes are applied:** the start's sync of `tmp` is in the proposed text; lists and records are gone through again until a pass removes nothing; the start's
   syncs are made always. Tests 4, 19 and 20 cover them.
3. **D12 stays as drafted,** for a list whose bytes changed after a good sync. Neither way (a) nor way (e) of the check is taken now. Way (e) is
   the one to take if "kept, not delivered" is later to be enforced. D12 departs from the working reading of X-32 and from the CEO's rule on committed work, and **the CEO allowed it on 2026-12-29.**
4. **A list that cannot be read makes every opening fail.** The cost and the operator's step are in section 4. Nothing else is made for it. That the
   operator's removal is the case the CEO allowed is the CTO's reading, not the CEO's words, told to the CEO on 2026-12-29.
5. **"Definitive rejection" is read as a permanent reply** (the directive, line 45). This is the CTO's reading of a CEO text, told to the CEO on 2026-12-29. With it D15 is the
   accepted case of SCR-042's row A6, for several records.
6. **The check's should-fixes 3 to 6 are applied:** a short or long read; the citations; the undo's rule for the list; and what was run.
7. **Whether the reply after a stop must be temporary is not decided here.** It is OP-24 of card T12.

8. **"Sealed bytes" are the four `lens` of a record** (section 5).
9. **The file name of a list goes only to the operator's alert,** never to a log or the crate's errors. How it is passed on is the build card's.
10. **A deletion that fails in step 1 stops the spool,** also after a failed write or file sync, where merged code goes on today.
11. **The 14 days (OP-12) are in neither part of T14c.**
12. **The call:** record after record, then the commit; N = 1 makes no list; the commit of a single record is not public.
13. **The details the second read asked for:** the opening makes each list's budget; the list is charged before it is written and given back after the sync that follows its removal; any other error of
    the disk while a list is settled fails the opening; only regular files are deleted; `removed` counts records in `tmp` only; the undo syncs `ready` only if a record was renamed.

## Order of merging

The CEO's rows of 2026-12-29 on X-32 and on reviews by Opus 5.6 are on branch `43-scr-account-db` (pull request 59). This file goes to `main` after them.

## Draft row for `docs/company/decisions.md`

> | 2026-12-29 | SCR-050 accepted: a message with several records is stored whole or not at all. All records are written and synced in `tmp`; a list of them (`.vsi`, 36 + 32 bytes for each record, with a plain BLAKE3) is made safe in `tmp`; the records are renamed and `ready` is synced; the list is removed and `tmp` is synced, and only then `250`. A list found at a start means that no `250` was sent: its records are taken back from `ready`. A list that is not whole deletes nothing. A list that cannot be read keeps the spool from opening until an operator removes it. One record is stored in the same order as before; new for it is that a deletion that fails after a failed step stops the spool. The 512 MiB of B5.1 count the four `lens` of each record. T14c is split: T14c1 is this commit, T14c2 the shares. | CTO, under the CEO's delegation | B5.3 commits one file at a time, so a failure between two recipients delivers a part of a message, and the retry duplicates it (AF-10). The CEO's directive asks for one durable commit and for workers that consume only committed work. Protected part (the spool write order of B5.3; B0.9). Two models of the crash rules, the drafter's and the check's, the second of them repaired and widened by the second read, were run over the design; the crate was not. One Fable 5.2 check ("accept after the listed fixes"); it found three gaps in the words of the start, now closed. One second read by Opus 5.6, which the CEO allowed on 2026-12-29 until Fable 5.2 is available; its fixes: the lock and the order of the undo are in the proposed text, D12 is stated as an exception to the CEO's rule, the test of the cap can be built, and the open details are fixed. The CTO read the whole text after the last fixes and found nothing against it. Known limit: if a list is damaged after a crash inside a store, both, one or none of its records are delivered although no `250` was sent; nothing accepted is lost. That is an exception to the CEO's rule "Delivery workers may consume only committed work", of the kind X-32 proposes; the CEO allowed it on 2026-12-29 (the row "X-32, for a message to several people"). The CTO's reading, not in that row: an operator who removes a list that the disk cannot read is the same case (told to the CEO on 2026-12-29). The CTO's reading of the directive, not the CEO's words: a "definitive rejection" is a permanent reply (told to the CEO on 2026-12-29). | No commit record (keeps the spec's sentence on `250`, not the directive). A commit record written last, as ADR-019 point 4 proposes (damage to it strands accepted mail, it needs a mark for each departure, and it changes how one record is stored). One directory or one file for each message (the merged layout does not allow it). | — |
