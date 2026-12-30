# SCR-097: The store of `edge-out` on disk: its files, their bytes, and the order of its syncs

- Status: accepted by the CTO under the CEO's delegation, 2026-12-29, after a Fable 5.2 check and two delta checks. O2 is not part of it and stays open. Not reviewed by a cryptographer.
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO
- Spec sections changed: B3.1 (one cell); B4 (one cell); B5.3 (when `Accepted` and `Lost` are said, in the text of SCR-005); B5.4 ("Delivery", as SCR-005 leaves it); B7 (one sentence); B2.3 (the row that SCR-005 adds)
- Accepted requests changed: SCR-005, section 1 (what `Lost` covers, and the "three times"), section 3 (code 8), section 4 ("Taking a message"), section 5 (the line before the final dot, and recipients inside the install), section 9 (two limits), rows E1 and E3 of its table, its test 15, and its changes 1, 5 and 6. Each is quoted under "Changes"
- Protected parts touched (B0.9): "the spool write order and EVP semantics (B5.3)", because this request changes when `Accepted` and `Lost` are said; and "protocol compatibility rules (B7)", as SCR-044 touched them for the spool file. No frame, no invariant and nothing in `edge-spool` changes
- Human review needed: the CTO's is given, on 2026-12-29; the Fable 5.2 check of head `75cb891` and the delta checks of heads `39ef81e` and `7c67b4e` are on pull request 165. The CEO is told of O2 before it is ruled. Still owed before real mail (B6.9): a cryptographer's review of the checksums, which are a hash without a key, to find damage only
- Sources: `spec/SPEC.md` B0.9, B1.2, B2.3, B3.1, B4, B5.3, B5.4, B7; SCR-005 (accepted), sections 1, 4, 5, 8, 9; SCR-037, SCR-042, SCR-044, SCR-050 (accepted); card T23. **Not on `main`, and named so where used:** SCR-090 (accepted, branch `167-spool-sync-tmp` at `c8657e1`, pull request 141); card T23c as built (`queue.rs` and `plan/status/T23c.md`, pull request 151 at `e00a487`). Line numbers are those of `main` at `431bd9d`

*Worked out* is a sum or a step of logic. *Judgment* has no source. *Not known* means that no text read here says it. *By script* means a short script outside the repository. It has a BLAKE3 of its own, which was first checked against the last 32 bytes of the spool's fuzz seed `list-of-2`.

## Summary

SCR-005 says what `edge-out` keeps across a restart, and in which order it becomes safe. It gives no bytes, and card T23d is held for them. This request fixes four files: the **store file** (the store's name), the **parcel** (the sealed message, unchanged), the **journal** (a head and lines of one length, one line for each fact) and the **mark** (the time at which damage was found). It says which sync comes before which answer and what a start does with each file. The CTO ruled O1 and O3 to O17; the rulings are at the end. O2, a delivery id for recipients inside the install, is taken out and stays open: version 1 stores none.

## What must be stored, and why

| What | Asked for by | Where it is |
|---|---|---|
| The store's 16 random bytes | SCR-005, section 8: "a file with 16 random bytes, made with the store" | Store file |
| The highest number | SCR-005, section 8 (`OutStore.accepted`) | The names of the journals **and the marks**: it is the highest of both. Nowhere else. **A journal or a mark counts only after step 8 of section 3 has returned,** or, at a start, after step 7 of section 4 |
| Number, account, submission id | SCR-005, section 1, also in the *name*: "The id survives damage inside the file" | Name and head |
| Key id, size, number of recipients | SCR-005, section 1 | Head |
| When it was accepted | `Queue`: "Every time is an age: the time since the message was accepted"; the daily count of section 9 | Head |
| When the key ends | `Queue::new(recipients, key_ends)`; the life of the journal | Head |
| The hash of the parcel | New here. A damaged parcel must be seen (row S3; T23c, handoff, point 7) | Head |
| `Fact::Attempted`: age, and each result with its code | T23c; SCR-005, section 5: "appended and synced in one write" | One line |
| `Fact::ClockSetBack`: age | T23c | One line |
| `Fact::Reserved`: delivery id, which report, for a bounce its recipients | T23c; SCR-005, section 5: "chosen and synced in the journal first" | One line |
| `Fact::Stored`: delivery id | T23c | One line |
| `Fact::Ended`: one of three ends | T23c; codes 5, 6 and 8 of `OutStatus` | One line |
| The vault's `OutDone` | SCR-005, section 1 (the end of the journal); card T23d, deliverable 3. It is no `Fact` of T23c | One line |
| The final dot is about to be sent | Ruled, O1 (a) | One line |
| A delivery id for recipients inside the install | SCR-005, section 5; "owed" in T23c's handoff; open point O2 | **Not stored in version 1** |
| The time at which damage was found | Card T23d, deliverable 2 | Mark |

**Worked out from the facts at each start, so not stored:** the count of attempts for each recipient, the end of its last attempt, `went_unanswered` ("the journal needs no byte for it", T23c's handoff, point 8), the last notice, and who is still waiting. If SCR-095 (a number reserved, no text) gives `Undelivered` a value for "may have arrived", the facts for it are here.

**Deliberately not stored:** an address, a domain, a server's name or the text of its reply (R5); the opened message, in any form (INV-1); a private key (INV-2); a submission that was answered `Later`, `NotYet`, `KeyExpired` or `Refused` ("A refusal leaves no trace"); the next time of an attempt, which `step` works out.

## The rules

### 1. Directory and names

```
/var/spool/inkfoldmail-out/          (B3.1)
  store                              the store file
  tmp/                               what is being written; `tmp/store` while the store is made
  ready/                             parcels, journals, marks
```

**A name is `<number>-<submission id>-<account>` and an ending:** the number as 16 lower-case hexadecimal digits, the id as 32, the account in the 8-4-4-4-12 form, and `.vop` (parcel), `.voj` (journal) or `.vol` (mark). The files of one submission differ only in the ending. *Worked out:* 16 + 1 + 32 + 1 + 36 + 4 = 90 characters. The forms of the two ids are those of SCR-044, decision 4. The number starts at 1; `OutStore.accepted` is 0 for a store that has accepted nothing. **The store file has the name `store` in `tmp` too,** as every other file here has one name in both places.

"One id" below is the pair of submission id and account, since "the same id under two accounts" is "two submissions" (SCR-005, test 5).

`tmp` and `ready` are on one file system, as for the spool. One process holds the store, by the lock on the directory that `inkfold-spool` uses. Other entries beside `store`, `tmp` and `ready` are not looked at.

### 2. The bytes

Integers are big-endian at their width. Ids are their bytes, an account in the order of its text form. A checksum is BLAKE3 without a key and without a context string, 32 bytes, as in SCR-044, decision 3. It finds damage and no forger (SCR-005, section 1), and the program never uses it as an id or to find equal content (what a reader of the disk can do with it: section 7). The first four bytes are a magic and no version; the fifth is `ver`, `0x01`, in every version.

**Store file, 53 bytes**

| At | Bytes | Field |
|---|---|---|
| 0 | 4 | `"VOS1"` |
| 4 | 1 | `ver` |
| 5 | 16 | the store's name, 16 random bytes that the caller gives |
| 21 | 32 | hash of bytes 0 to 20 |

Its reader looks at the magic, then `ver`, then the length, then the hash. Another `ver` is an unknown version; a file of another length, or with a wrong magic or hash, is damaged.

It has a checksum because a changed name would read as another store, and then the vault gives up every submission key and every open row (SCR-005, section 8).

**Parcel:** the sealed bytes as the pieces brought them, 1 to 75,497,472, and nothing else. Its length and its hash are in the head of its journal.

**Journal, head, 162 bytes**

| At | Bytes | Field | Refused if |
|---|---|---|---|
| 0 | 4 | `"VOJ1"` | other |
| 4 | 1 | `ver` | other (section 4) |
| 5 | 8 | number | not that of the name, or 0 |
| 13 | 16 | submission id | not that of the name |
| 29 | 16 | account | not that of the name |
| 45 | 32 | key id | |
| 77 | 4 | size of the parcel | 0, or above 75,497,472 |
| 81 | 8 | accepted at, in seconds since 1970 UTC | |
| 89 | 8 | the key ends at, the same | before "accepted at" |
| 97 | 1 | recipients | 0, or above 100 |
| 98 | 32 | hash of the parcel | |
| 130 | 32 | `H0`, the hash of bytes 0 to 129 | wrong |

**Journal, line, 257 bytes.** Line *n* stands at 162 + 257 × (*n* − 1).

| At | Bytes | Field |
|---|---|---|
| 0 | 1 | kind |
| 1 | 8 | age in whole seconds since "accepted at" |
| 9 | 16 | delivery id |
| 25 | 200 | 100 slots of 2 bytes; slot *p* is for the recipient at place *p* |
| 225 | 32 | `Hn`, the hash of `H(n−1)` followed by bytes 0 to 224 of this line |

| Kind | Fact | Age | Id | Slots |
|---|---|---|---|---|
| 1 | `Attempted` | when it ended | 0 | results, at least one |
| 2 | `ClockSetBack` | the age | 0 | 0 |
| 3 | `Reserved`, notice after 1 day | 0 | yes | 0 |
| 4 | `Reserved`, notice after 3 days | 0 | yes | 0 |
| 5 | `Reserved`, bounce | 0 | yes | names, at least one |
| 6 | `Stored` | 0 | yes | 0 |
| 7, 8, 9 | `Ended`: delivered, undelivered, lost | 0 | 0 | 0 |
| 10 | `OutDone` heard | 0 | 0 | 0 |
| 11 | the final dot is about to be sent (O1) | 0 | 0 | names, at least one |
| 12 | **reserved for O2.** Version 1 never writes it, and its reader refuses it as it refuses every number that is not in this table | | | |

- *A name* is `0x0001`; every other slot of such a line is 0.
- *A result* has its class in the upper 4 bits and the reply code in the lower 12: `0x1` delivered, `0x2` failed for good, `0x3` failed for now, `0x4` no answer after the final dot. The code is 100 to 999, or 0 for none. Delivered always has a code; "no answer" never has one. Slot 0 means "not in this transaction".
- A field that the table gives as 0, and each slot at or above the number of recipients, must be 0.
- **One fact is one line,** also with 100 recipients, so no fact can be there in part.
- **Ages are whole seconds, rounded down.** The caller gives `apply` the fact as the store reads it back, so a running queue and one built again after a restart are equal. The places come back in ascending order, which is the order in which `step` gives those of a bounce.

**Mark, 45 bytes:** `"VOL1"`, `ver`, the time at which the damage was found (8 bytes, seconds since 1970 UTC), and the hash of these 13 bytes. **The name of a mark decides, whatever its bytes:** the answer for its id is `Lost`. The bytes give only the time. A mark of another length, or with a wrong magic or hash, is a damaged mark (section 4). Another `ver` in a mark keeps the store closed (section 4, step 3).

**The version of a journal is that of its head.** A new kind of line needs a new `ver`, and the request that brings one says how waiting files of version 1 are read. So SCR-005's journals stay readable across an update, for as long as they are kept.

### 3. Which sync before which answer

| Before this | These are safe, in this order |
|---|---|
| `Accepted` goes out, or a first attempt | **1** parcel written in `tmp`, synced · **2** renamed into `ready` · **3** `ready` synced · **4** `tmp` synced · **5** journal (its head) written in `tmp`, synced · **6** renamed · **7** `ready` synced · **8** `tmp` synced |
| The final dot of a transaction (O1) | line 11, file synced |
| The next transaction, or any next step of this message | line 1, file synced |
| A bounce or a notice is made | line 3, 4 or 5, file synced |
| Line 6 | the spool's answer `Stored` |
| A final code goes to the vault | line 7, 8 or 9, file synced; for a damaged journal, its mark, by steps 5 to 8 |
| The parcel is removed | line 7, 8 or 9 synced, or the mark safe. Then `ready` is synced |
| Anything that rests on a line which this start has read: an answer, a next step, a removal | one sync of that journal, once after each start |
| The end of a journal | section 5 |

**`Accepted` waits for step 8.** SCR-005, section 4, has "The journal in `ready` is the moment of acceptance. Only after its directory sync …". Here one condition is added: in `ready` *and no longer in `tmp`* (section 4, step 4).

**Why a sync after each start.** After a failed sync of a line the store stops, and it can be opened again without a power cut. The start then reads a line that is whole and was never known to be safe. A final code, or the removal of a parcel, could rest on it, and a later power cut could take the line away. If this sync fails, the store stops. *Its limit:* SCR-042, change 1 (`scr/042-spool-write-order-conditions.md:62`), doubts that a sync after one that failed can be trusted. *Not known* here.

**The checks on the whole body** (SCR-005, section 4, rows 6 to 8) stand between step 1 and step 2. The caller reads the parcel back from `tmp`, by the rule of section 4: the last piece only behind the right hash. The fields of the head that come from inside the body or from the key (recipients, the key's end) and "accepted at" are given with the commit, which begins with step 2. After `Refused` or `NotYet` the file in `tmp` is deleted, as after a failure of step 1, so "A refusal leaves no trace" holds.

**Making the store,** by a call of its own that takes the lock:

1. **If `tmp/store` is there,** an earlier call was not finished. If `ready` has any entry, or `tmp` any other, the call refuses. Else it takes the old one back, in the order of section 4, step 4: `store` is deleted, if it is there, and the root synced ("the root" is the directory above `tmp` and `ready`, `/var/spool/inkfoldmail-out`); then `tmp/store` is deleted and `tmp` synced.
2. If `tmp/store` is not there, but a `store`, or any entry in `tmp` or `ready`, the call refuses and changes nothing.
3. `tmp` and `ready` are made if they are not there, and the root is synced.
4. `tmp/store` is written and synced, renamed to `store`, the root is synced, and then `tmp`.

*Worked out:* a name `tmp/store` proves that the last sync of step 4 had not returned and that no start had finished its step 7, so nothing was accepted under this store. If one of the last two syncs reports an error, the call reports it, and the store can be used only after a start whose step 7 succeeded.

**Steps 4 and 8 are new, and change SCR-005.** They are SCR-090's finding, in a second place. Under the crash model of SCR-042 a file can be under both names after a power cut; the start deletes the one in `tmp`; and where the two are one file with one link, that frees the file in `ready`. *Worked out:* without step 8 an accepted journal can be lost. Without step 4 the parcel can be freed under a journal that is there, and a message that never left is reported `Lost`. That makes 6 syncs for each message instead of 4.

**What POSIX says,** read on 2026-12-29 (The Open Group, Issue 8). `fsync` "shall request that all data for the open file descriptor named by fildes is to be transferred to the storage device". For directories the page has advice under "Application usage" only. `rename` says nothing of a crash. `write` says nothing of what an unsynced write leaves behind. So this request rests on the model of SCR-042, change 3, and on nothing else: "A synced file keeps its bytes. A file that was not synced keeps any prefix." SCR-042 states it for whole files. Here it is also taken for a file that grows: the synced part stays, and of the new bytes any prefix can be there. *Not known:* which file systems keep to that.

**When a step fails**

| Step | What follows |
|---|---|
| 1, a limit, or a check on the whole body | the file in `tmp` is deleted; `Later`, or the answer of the check. If the deletion fails, the store stops |
| 2 or 6 reports an error | look at `ready`, as SCR-042, change 2. Surely absent: as 1, or as 5. There, or the look fails: the store stops |
| 5 | the file in `tmp` and the parcel in `ready` are deleted and `ready` is synced; `Later`. The number was never given out and is used again. If any of it fails, the store stops |
| 3, 4, 7, 8, a write or sync of a line, the sync of a journal after a start, a removal | the store stops |

A stopped store takes nothing, gives nothing and starts no attempt until it is opened again. `edge-out` answers `Later` 600 meanwhile (SCR-005, section 4, line 3).

### 4. What a start does

In this order. **Until step 4 nothing is changed.**

1. Lock the directory. **If `tmp/store` is there: the error "the store was not finished",** whatever else is there. Then read `store`. **Missing: the error "no store". Damaged, or another `ver`: an error of its own.** None of these makes a new store (SCR-005, section 8) or changes a file. The way out of the first is the call that makes a store (section 3).
2. `tmp` and `ready` are there and on one file system; else an error.
3. List `ready` and `tmp`. **The store does not open** if one of them cannot be listed, or both together have more entries than the caller's bound (section 6). Nor does it open if `ready` has an entry of another form or that is no regular file, two different ids with one number, or one id with two numbers (SCR-005, section 1). Nor if a mark, **or a journal that has no mark,** has the right magic and another `ver` (O6), or the disk reports an error when it is read (O5). These five bytes are looked at here, before anything is changed. **Two journals are not looked at: one that has a mark, and one whose name is also in `tmp`,** since step 4 takes it back unread. It was never accepted.
4. In `tmp`, for each regular file with the name of a submission (section 1):
   - **a parcel or a journal: if `ready` has the same name, delete it there first and sync `ready`;** then delete it in `tmp`;
   - **a mark: delete it in `tmp` only.** A mark in `ready` is never taken back.

   Go through `tmp` again until a pass removes nothing. Anything else is left and counted (O8).
   *Why a parcel and a journal from `ready` too:* a name still in `tmp` proves that step 4 or 8 of section 3 had not returned, so no `Accepted` was sent, no attempt was made and no `Lost` was said. SCR-050 uses its list in the same way. If only the name in `tmp` were deleted, the file in `ready` could be freed with it (above). The next step would find a damaged journal and say `Lost`, for good, of a message that was never accepted.
   *Why not a mark:* `Lost` may have been said already, when the mark was one that replaces another. If the deletion in `tmp` frees the file, the name in `ready` stays and still decides; step 5 finds a damaged mark and replaces it.
   **The rule behind this step and step 1** (that of SCR-090): a start never deletes a name if that could free a file on which the open store or an answer rests. So no start deletes `tmp/store`: it could be the same file as `store`.
5. Each mark is read, and a damaged one is replaced (below). Each journal without a mark is read, by the table below. A damaged one gets a mark.
6. For each parcel, look at the exact names of its journal and its mark. *The look, and not the list:* a list that missed a name would delete an accepted message.
   - Its submission is ended or marked: the parcel is deleted. If it is ended, its journal is synced first (section 3).
   - Neither a journal nor a mark, and its number is above that of every journal and every mark: it is deleted. It was never accepted.
   - Neither, and its number is not above all of these: its journal is gone. **It gets a mark, so the answer is `Lost`** (O10), and then it is deleted.
7. Count bytes and entries. Sync the root, `tmp` and `ready`, always. **Before that has returned, nothing is answered, no number is given out and no body is taken.** The root is in it because a power cut while the store was made can leave the name `store` without a sync that holds it.

**An error in steps 4 to 7 keeps the store closed:** a deletion, a cut, a mark or a sync that fails, or a disk error while a journal or a mark is read. By then `tmp` can be cleaned, and nothing that was accepted is changed. The next start does the same again.

A start does not read the parcels, which together can be 2 GiB. A parcel is checked when it is read: its length first, then its hash as the pieces pass, and **the last piece comes out only if the hash is that of the head** (SCR-044, decision 5). A parcel that is missing or does not fit is *damaged*. The caller then records `Ended(Lost)`, unless `step` already knows the end.

**The reader of a journal, in this order.** The first line that fits decides.

| Found | Result |
|---|---|
| An error of the disk | says nothing about the file: the store does not open, and the operator is told which file (O5) |
| Shorter than 162 bytes, or longer than 4,210,850 (16,384 lines, section 6) | damaged |
| A wrong magic | damaged |
| Another `ver` | unknown version: found in step 3 already, so the store does not open and no file is changed, and the operator is told which file (O6) |
| A wrong `H0`, or a field that the head's table refuses | damaged |
| A whole line with a wrong hash, **also the last one** (O3) | damaged. If it is the last one, it is counted by itself and the operator is told |
| A line with a right hash that breaks a rule of section 2 (kind 12 is one), that `Queue::apply` refuses, or that breaks the order below | damaged |
| After the last whole line, 1 to 256 bytes | a torn line: cut off, and the file synced, before anything else is appended |

*The order:* after a line 7, 8 or 9 only one line 10 may come, and it comes nowhere else. **The next line after a line 11 is a line 1** with a result for each recipient that it names; it can have results for others, whom the server refused before the dot. A caller that finds the parcel damaged while a line 11 is open writes this line 1 first, and then line 9.

**The `Budget`.** One for each file, made by the store from the length of the file, and never more than the largest that the file may have: 53, 45 or 4,210,850 bytes. That is how the start of `inkfold-spool` makes the one for a list (`settle` in `lib.rs`). A journal is charged 162 bytes before its head is read, and 257 before each line. One line is held at a time. A budget that is used up is an error of its own, says nothing about the file, and keeps the store closed. *Worked out:* it cannot come from a file whose length was judged first. A parcel is bounded by the `size` in its head.

**Cutting a torn line loses nothing that anybody was told:** every answer and every next step waits for the sync of its line. If the cut is broken off, the next start cuts again.

**A damaged journal** is never deleted for that, repaired or appended to. The mark is written once, by steps 5 to 8 of section 3, and wins from then on: the journal is not read again, and the answer is `Lost`, for good. The `OutDone` of a marked journal is kept in memory only. *What it loses:* after a restart the edge says `Lost` once more, and the vault answers `OutDone` once more (SCR-005, section 6).

**A damaged mark is replaced** by a new one with the present time, which keeps the file longer. It takes the same steps 5 to 8, and **its rename is the only one that replaces a name in `ready`**: so there is the old mark or the new one at every moment, and never none. With none, the journal would be read again after `Lost` was said. If that rename reports an error, a look at `ready` cannot tell the two apart, so the store stops, or stays closed.

**The operator's mark for one journal.** With O5 and O6, one file keeps the store closed. The way out short of a new store:

- With the store closed, the operator names one submission, as the alert gives it. The call takes the lock and refuses if `tmp/store` is there or `store` cannot be read. It deletes a mark of this name in `tmp`, if one is there, and gives the submission a mark by steps 5 to 8, with the present time. If there is a mark in `ready` already (one with another `ver`, or one that the disk cannot read), it is replaced as a damaged one is. No other file is changed.
- It refuses a submission of which `ready` has no journal and no mark, and a journal without a mark that reads without a fault, so that a wrong name costs nothing. It also refuses a journal whose name is in `tmp` too: that one does not keep the store closed, and the next start takes it back.
- From then on the journal is not looked at in step 3 and not read, and the answer for its id is `Lost`. *What it loses:* every result in that journal. The member sees "unknown" for the whole message, also if it was delivered. A journal that is in `ready` only counts as accepted here, as at every start, also if a power cut came before step 8 had returned.
- **The mark can outlive its journal, and its number is not used again,** because marks count for the highest number.
- The command around this call is T24f's. The other causes of step 3 (a name of another form, two ids with one number, one id with two numbers) cannot be given to an id. For them SCR-005, section 1, stays: the store stops.

### 5. The end of a file

| File | Until |
|---|---|
| Parcel | its submission has a line 7, 8 or 9, or a mark, also if the journal has only the mark |
| Journal | **all** of: line 10; the key's end; two days since "accepted at"; its number is not the highest of the journals and marks; its parcel is removed and that removal is synced (else a parcel that comes back would be read as O10) |
| Damaged journal and its mark | **all** of: `OutDone` heard since the last start; 21 days (1,814,400 s) since the time in the mark; its number is not the highest, reckoned in the same way |

These are the times of SCR-005, section 1. A key ends 21 days after its issue, so a message sealed to a key a few days old has a journal for less than 21 days after it was accepted. One that waits for `OutDone` stays longer.

Removal: a journal first, then `ready` is synced, then its mark, then `ready` again. In the other order a power cut leaves a damaged journal without its date, and the 21 days begin again. A mark without a journal is still `Lost` for its id. A file that comes back after a power cut is removed again by the same rule.

A removed file is not an erased one: whether its bytes can still be found on the disk is *not known*. What protects a parcel then is that it is sealed, and that `edge-keyd` destroys the key.

### 6. Limits

**The reader's bound is fixed here and is no value of the caller: 16,384 lines, so 162 + 257 × 16,384 = 4,210,850 bytes** (O11). A longer journal is damaged. *Worked out:* 100 recipients in 100 domains with 65 attempts each (card T23, the walk) are 13,000 lines 1 and 11. Two notices need 4 lines, 100 bounces 200, the end and line 10 two more: 13,206. The 3,178 that are left are for a clock that is set back, which nothing else bounds, and so that a later release need not raise the number. A program with a lower bound would mark a longer journal, for good. So a higher bound needs a new `ver`, as a new kind of line does.

**The last three places are kept** for a line 1, an end and line 10. When only they are left, `append` takes nothing else, and the caller ends the message: with `Lost`, unless `step` already knows the end.

The caller gives these limits:

| Limit | At the limit |
|---|---|
| The bytes of all parcels, the bytes of one account's, the journals of one account without a line 10 (all in SCR-005, section 9) | a new submission is refused with `Later` |
| The bytes of all journals | the same |
| A number of lines of one journal, not above 16,384 | appends stop as at the fixed bound, with the same three places kept. It never makes a journal damaged |
| The entries of `ready` and `tmp` together | the same as for bytes. Each submission is reckoned with three entries, so the store does not reach the bound by its own work. A start that finds more does not open and changes nothing; with a higher value it opens |

Parcels are counted by the `size` of the `Submit` before the first piece is written. At a limit for bytes or entries the store refuses a new submission and nothing else. **A line for a submission that was accepted is never refused for a limit of bytes.**

*Worked out:* 162 + 257 × 15 = 4,017 bytes, so a journal of up to 15 lines fits the 4 KiB block with which SCR-005, section 9, reckons. A message to one domain, taken at the first attempt, has 4 lines (11, 1, 7, 10).

### 7. The invariants

| Invariant | How it stands |
|---|---|
| INV-1 | A parcel is what the client sealed. The store takes sealed pieces and has no call for an opened message. The journal has no text field |
| INV-2, INV-10 | No private key. The store holds only what `Submit` brought and what the edge did with it |
| INV-5 | Every reader charges a `Budget` before it reads. Lengths are judged before bytes, and the entries of a directory are bounded |
| INV-7 | A file name holds an account id. So no log, error or `Debug` text shows a name; an alert to the operator may, by a call of its own, as `ListName::for_operator_alert` in `inkfold-spool` |
| INV-9, INV-13, INV-16 | Not touched |

**What is on the disk without encryption** goes beyond the row of B2.3 that SCR-005 adds in three points: the hash of the sealed bytes, which stays after the parcel is gone; the second at which damage was found; and the age of every attempt, which with "accepted at" is a time. Whether the hash lets a reader of the disk find two equal messages depends on whether a sealed submission is randomised: *not known*, O-23 is open. A fourth point, which places are inside the install, is not stored in version 1 (O2).

## Example (*by script*)

Number 301, submission id `00…0f`, account `a0…af`, key id `40…5f`, two recipients, accepted at 1,798,761,600, the key ends 20 days later. The sealed bytes are the three bytes `61 62 63`, in place of a real parcel. Line 1 is that of O1 (a). Place 0 is delivered with 250 and place 1 refused with 550, both 2 s after acceptance; the bounce has the id `c0…cf`.

The name: `000000000000012d-000102030405060708090a0b0c0d0e0f-a0a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf.voj`

The head:

```
56 4f 4a 31  01  00 00 00 00 00 00 01 2d                              magic, ver, number
00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f                       submission id
a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af                       account
40 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f
50 51 52 53 54 55 56 57 58 59 5a 5b 5c 5d 5e 5f                       key id
00 00 00 03                                                           size
00 00 00 00 6b 36 ec 80   00 00 00 00 6b 51 4a 80   02                accepted, key's end, recipients
6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85      hash of the parcel
d977faac77fa1b3506b891ecddcfb48c5d7085f942e90848f10027ae0bbfefb2      H0
```

The lines. Every byte that is not shown is 0.

| Line | Kind | Other bytes | Hash | File length after it |
|---|---|---|---|---|
| 1 | `0b` | slots 0 and 1: `00 01`, `00 01` | `16eb1866f7706eb62780bc324f6626761af1858e077fdc35c76e1edd35c501ac` | 419 |
| 2 | `01` | age `00 00 00 00 00 00 00 02`; slots 0 and 1: `10 fa`, `22 26` | `c2d9a06164caed231a69a6223532f46848c36dcb4ee381f6c0dd73c322105914` | 676 |
| 3 | `05` | id `c0…cf`; slot 1: `00 01` | `752803329294fbc07fa20e31f7230bca4aa6892e0f8f823b3ca2fe0b41e0c55d` | 933 |
| 4 | `06` | id `c0…cf` | `2ecc19372aeed6c7696d4f9cd9c3c6bd5d18283e97708ddaafa982a93b4e3134` | 1,190 |
| 5 | `08` | | `b42a8bff368211d5dcf8703017f5f16892d92aa2d914f00e503461d69533aeef` | 1,447 |
| 6 | `0a` | | `b14ebbbbf4ecb81cf9ec110824e7365b8306c333f316865f479075c1d1aa6af4` | 1,704 |

A mark, found one day after acceptance: `56 4f 4c 31 01 00 00 00 00 6b 38 3e 00`, then `194016e1204c89d728d873ce0779297414f00b35b1b7520422500d5eabe4356b`.

A store file with the name `e0…ef`: `56 4f 53 31 01`, `e0…ef`, then `2d966ccab2691c98334e5de49dbdcdf2f4fed5e3dc0f270d83e68eefff561f4f`.

## Alternatives

| Alternative | Why not |
|---|---|
| **The file of `inkfold-spool` as it is** (`.vsp`) | It is written once and never changed; a journal grows. Its header has `routing`, `edge_sig`, a seal epoch and four parts, none of which a submission has. B4 lets no first-party crate into `inkfold-mta`, and SCR-005 ("T14, OP-17") rules a store of its own. Taken over: the two directories, the lock, the rename rules, the text form of ids, plain BLAKE3, "damaged is kept" |
| **One append-only log for all submissions** | Fewer files and syncs. But damage in the middle costs every later submission and not one, the id would not survive in a name (against SCR-005, section 1), and old records leave only by rewriting the log, which needs a commit of its own |
| **SQLite** | The spec gives it to the vault only: B4 names `rusqlite` for `inkfold-store` and `inkfold-tenancy`, B5.5 is the vault, and `xtask/layers.txt` has it for these two and `inkfold-authsvc`. It would bring C code into the process that talks to every mail server, and SCR-005 rules files. It would also give atomic changes and a tested recovery: *judgment*, the only alternative worth reopening if T23d turns out larger than M |
| **A parcel with a header and a trailer of its own** | A parcel is never used without its journal, so the head can carry both |
| **Short lines, several to a fact** (64 bytes, up to 11 results) | About a quarter of the bytes for a small message. But a fact could then be there in part, and a bounce with half of its list is a wrong bounce. It needs a count or an end mark, and a rule for each cut |
| **Lines of variable length** | Smallest. But a damaged length hides every line behind it, and the card asks for a fixed one |
| **The parcel written straight into `ready`,** with no rename | Saves the syncs of steps 3 and 4 in part, and a start deletes a parcel without a journal anyway. It departs from the order that SCR-005 has, for a gain that nobody measured. Worth a look if 6 syncs are too slow |

## Changes

### Change 1: SCR-005, section 4, "Taking a message"

- **Now** (`scr/005-outbound.md:168`): "The parcel goes to `tmp`, is synced, renamed into `ready`, and the directory is synced; then the journal in the same way."
- **Proposed:** "The parcel goes to `tmp`, is synced, renamed into `ready`, and `ready` and then `tmp` are synced; then the journal in the same way."
- **Now** (the same line): "**The journal in `ready` is the moment of acceptance.**"
- **Proposed:** "**The journal in `ready`, and no longer in `tmp`, is the moment of acceptance.** A start that finds a file under both names deletes it in `ready`, syncs `ready`, and then deletes it in `tmp`."
- **Now** (the same line): "At a start a parcel without a journal is deleted, and so is all of `tmp`."
- **Proposed:** "At a start every file in `tmp` that has the name of a submission is deleted. Anything else in `tmp` is left, counted and reported, and an unfinished store file keeps the store closed. A parcel without a journal or a mark is deleted if its number is above that of every journal and every mark. Else its journal is gone: it gets a mark, and the answer is `Lost`."
- **Why:** sections 3 and 4 above; O8; O10.

### Change 2: B5.4, "Delivery", added behind the text of SCR-005, change 1

> - The store of `edge-out` is `/var/spool/inkfoldmail-out/{store,tmp,ready}`. `store` = `"VOS1" | ver 0x01 | name | blake3`. In `ready` each submission has `<number>-<submission_id>-<account>` with `.vop` for the sealed message, unchanged, and `.voj` for the journal; `.vol` marks a journal that was found damaged. The number has 16 lower-case hexadecimal digits, the two ids have the form of the spool's names.
> - The journal is a head of 162 bytes, `"VOJ1" | ver 0x01 | number u64 | submission_id | account | key_id | size u32 | accepted u64 | key_ends u64 | recipients u8 | blake3(sealed message) | blake3(the 130 bytes before)`, and lines of 257 bytes, `kind u8 | age u64 | delivery_id | 100 × u16 | blake3(the hash before | these 225 bytes)`. Integers are big-endian. One fact is one line. Kinds, results and refusals are those of SCR-097.
> - `Accepted` waits for: the sealed message synced in `tmp`, renamed, `ready` synced, `tmp` synced, and then the same four for the journal. Every line is synced before anything that follows from it. A line that names the recipients of a transaction is synced before its final dot; if a start finds it without a result, they count as "no answer".
> - A line that is not whole at the end of a journal is cut off at a start. Any other damage gives `Lost` and a mark with its time, `"VOL1" | ver 0x01 | found u64 | blake3`. So does a journal of more than 16,384 lines, and a parcel whose journal is gone.
> - If the disk reports an error while a journal is read at a start, or a journal has an unknown version, the store does not open. An operator's command can give that one journal a mark; the answer is then `Lost`.
> - An unfinished store does not open. A start syncs `/var/spool/inkfoldmail-out`, `tmp` and `ready` before anything is answered.

### Change 3: B7, one sentence

- **Now** (`spec/SPEC.md:992`): "Envelope and routing decoders reject unknown versions."
- **Proposed**, after it and after what SCR-044 adds: "So does the reader of `edge-out`'s store: with an unknown version there, `edge-out` does not run and changes no file. A journal that is still in `tmp` too was never accepted; it is taken back unread."
- **Named with it:** SCR-005, test 15 (change 9 below).

### Change 4: B2.3, the row of SCR-005, change 6

- **Now** (`scr/005-outbound.md:433`): "the result and reply code for each place in the list, the delivery ids of notices; and the store's name"
- **Proposed:** "the result and reply code for each place in the list, the delivery ids of notices, the time of each attempt, the hash of the sealed message (whether it shows two equal messages is not known before O-23 is settled), the time at which damage was found; and the store's name".
- **B3.1, the row of `edge-out`** (SCR-005, change 5): "(ciphertext, and journals without addresses)" becomes "(ciphertext, journals without addresses, their marks and the store's name)".
- **SCR-005, section 1** (`scr/005-outbound.md:59`), **now:** "its size, three times, its number". **Proposed:** "its size, three times (accepted, the key's end, and in a mark the time at which damage was found), the age of each attempt, its number".
- **The same cell, now:** "The journal with the highest number always stays". **Proposed:** "The journal or the mark with the highest number always stays". The mark can outlive its journal, and its number must not be given out again.
- **Why:** O9 (a); section 7. The ages of the attempts are times on the disk too.

### Change 5: SCR-005, section 5, the line before the final dot (O1)

- **Now** (`scr/005-outbound.md:178`): "**The results of a transaction are appended and synced in one write before the next transaction begins.**"
- **Proposed**, before it: "**Just before the final dot of a transaction, a line with its recipients is appended and synced.** If a start finds this line without a result behind it, the edge records "no answer" for them, at the present age."
- **Now** (`:369`, the text for B5.4): "It is synced before `Accepted`, and after each SMTP transaction before the next one."
- **Proposed:** "It is synced before `Accepted`, before the final dot of each SMTP transaction, and after each before the next one."
- **Row E1** (`:289`), **now:** "Edge stops before or during an attempt, before the final dot | no | no | `sending`". **Proposed**, in the last cell: "`sending`. If the line before the dot was synced already, its recipients count as "no answer": they wait by the schedule, and if a later attempt is refused, the edge says that they may have the message, although no copy went out".
- **Row E3** (`:290`), **now**, last cell: "`delivered` in the end". **Proposed:** "`delivered` in the end; or, if a later attempt is refused, that the message may have arrived. The retry waits by the schedule, also after a stop".

### Change 6: SCR-005, section 5, recipients inside the install (what version 1 does without, O2)

- **Now** (`scr/005-outbound.md:187`): "The same rule holds for the notices after 1 and 3 days and for recipients in the install itself."
- **Proposed:** "The same rule holds for the notices after 1 and 3 days. For recipients in the install itself it waits for open point O2 of SCR-097: until that is ruled, the journal has no delivery id for them, and each stop at the wrong moment can bring them the message once more."
- **Why:** version 1 stores no such id. **The price is one more copy inside the install at each stop at that moment, not one in all:** a stop leaves no trace, the copy is made again under another id, and the vault cannot see that they are one.

### Change 7: SCR-005, what `Lost` covers, and two limits (O4, O10)

- **Now** (`scr/005-outbound.md:109`, code 8): "Final. The edge took it and can no longer say what happened (damaged parcel or journal)"
- **Proposed:** "Final. The edge took it and can no longer say what happened (damaged parcel or journal, a journal that is gone or full, or one that the operator gave up)"
- **Section 9, two new rows** behind `:271`:

> | Lines of one journal | 16,384 | SCR-097, section 6. The last three are kept for a result, the end and `OutDone`; a message that reaches them ends as `Lost` |
> | Bytes of all journals, and entries of the store's directories | owed by the CTO | At the limit `Later` for a new submission |

### Change 8: SCR-005, section 1, a journal that cannot be read (O5)

- **Now** (`scr/005-outbound.md:63`): "If the head or a middle line cannot be read, the edge still knows the id and answers `Lost`, and still knows its highest number."
- **Proposed:** "If the head or a whole line is damaged, the edge still knows the id and answers `Lost`, and still knows its highest number. An error that the disk reports says nothing about the file: the store does not open, and the operator is told which file. The operator can give that one journal a mark, and then the answer is `Lost`."

### Change 9: SCR-005, test 15 (O6)

- **Now** (`scr/005-outbound.md:452`): "A journal with a damaged head: `Lost` for its id, and the highest number is unchanged."
- **Proposed:** "A journal with a damaged head, in any byte but the fifth: `Lost` for its id, and the highest number is unchanged. Another fifth byte is an unknown version: the store does not open, until the operator gives that journal a mark."

### Change 10: B4, the row of `inkfold-mta`

- **Now** (`spec/SPEC.md:362`): "hickory, rustls"
- **Proposed:** "hickory, rustls, blake3"
- **Why:** the checksums of section 2. The line `allow inkfold-mta blake3` of `xtask/layers.txt` has its source here, as that of `inkfold-spool` has it in SCR-037, group E. It is still no first-party crate.

## Tests that the build card must carry

1. The example, both ways, byte for byte. Every kind of line of version 1 once, kinds 0, 12 and 13 refused, and each limit of a field, one below and one above.
2. A journal cut to every length: whole lines stay and a torn one is cut. In the head it is damage. Every byte of the example changed: damaged, except the fifth, which is an unknown version.
3. Behind right hashes, each fault alone: a field that must be 0; a slot above the recipients; each wrong result; ids that are not those of the name; two lines exchanged; a line after the end; a fact that `apply` refuses.
4. A power cut and an error before and after each operation of sections 3, 4 and 5, under "each name alone": nothing that was called accepted is lost, no recorded success is forgotten, `Lost` is never taken back, **and never said of a message for which no `Accepted` could have gone out**. Once more with the rule that removing one of two names frees the file, as SCR-090's tests have it. Without step 4 or step 8 a test fails.
5. Damage found, restart after 20 days, and again after 21: the date did not move, and the files go only after an `OutDone`.
6. SCR-005, tests 5, 6, 13 and 15 (as change 9 has it), as far as they are about files.
7. INV-5: the budget to the byte. INV-7: a marker in each id shows in no error and no `Debug` text.
8. **Making the store:** a power cut and an error at each step, then a start and a second call, under both rules of test 4. With `tmp/store` there the store does not open and no file changes. A start syncs the root: without that sync a test loses `store` after an `Accepted`.
9. **The operator's mark:** a journal that the disk cannot read, one with another fifth byte, and the same two for a mark: closed; after the call open, `Lost` for this id only, every other file unchanged. The call refuses a journal that reads well. **And this order:** a power cut leaves the journal of number N under both names, and its fifth byte is another one. The operator's call refuses it; the start takes it back and opens; the next message takes N, and the start after that opens. Then the same with a mark of N in `ready` already (put there by the test): the start takes the journal back, the mark of N stays alone, `highest` is N, the next message takes N + 1, and the start after that opens. In neither case do two ids have one number.
10. **A line whose sync failed,** the store opened again, a final code asked for, then a power cut: the code was not said before the journal's own sync.
11. **A mark** of every length from 0 to 46, a mark replaced with a power cut at each step, a mark under both names: `Lost` at every start, and the journal is never read again.
12. **The bound:** 16,384 lines are read and 16,385 are damaged. At the last three places only a line 1, an end and line 10 are taken. A lower value of the caller stops appends and marks nothing.
13. **O10:** a parcel without a journal below another journal's number gets a mark, and one above every number is deleted. A mark without a journal counts as a number here. `highest` does not show a number before its step 8.
14. An error at each deletion and each sync of a start: the store stays closed.

## What this does not change

The frames and codes of SCR-005, its order of refusals, its times and limits; the schedule and the queue of T23a and T23c; the file, the order and the bytes of the inbound spool (SCR-042, 044, 050, 056, 090); every invariant.

## What this does not decide

The sealed bytes and who opens them (O-23). The text of a bounce. The operator's commands, for a new store and for the mark of one journal, and what the first does with the old directory (T24f). The delivery id of recipients inside the install (O2). The clock that jumps (T23c's handoff, "Before real mail", point 2): the store takes the time that it is given, and a clock far ahead removes journals too early. The values of the limits. Withdrawing a message. How long a start takes with the 84,000 journals that SCR-005, section 9, reckons with.

**What it cannot see:** a disk put back to an older copy (SCR-005, section 8); a journal that vanished with its name (section 1 there), unless its parcel is still there and a later journal too (O10); a file that a fault cut exactly between two lines, which forgets the lines behind it.

## Effects elsewhere

- **T23c** (pull request 151): nothing. A fact for recipients inside the install comes with the ruling on O2, and T23d does not wait for it. Ages in whole seconds are the caller's, not a change of `queue.rs`.
- **T24b** (not released): a call-back just before the final dot, which can stop the transaction. The write of line 11 may start while the body goes, as long as the dot waits for its sync.
- **T24c** (not released): asks this store for lines 1, 3, 4 and 9 of SCR-005, section 4, and gives it the limits. `Accepted` waits for step 8. After a stop it opens the store again, or exits. **It still owes the wait after a start** (`plan/status/T23c.md:53`, pull request 151): a stop before line 11 leaves no trace, so without that wait such an attempt is made again at every start.
- **T24d, T24f:** the caller settles an open line 11 after a start. T24f has the command around the operator's mark, and its runbook says what to do with a store that does not open. T24d, for mail inside the install, waits for O2, and cannot yet record the success of such a copy (see there).
- **T25:** no change. The vault sees the codes of SCR-005 and no byte of this.
- **T42:** counts the day from the heads (time, account, recipients). A journal whose head is damaged is missing from the count.
- **The operator's disk:** the 2 GiB of parcels (SCR-005, section 9) and the journals. *Worked out:* 84,000 journals of up to 15 lines are 344 MB, as SCR-005 has it. Section 6 bounds longer ones. The guide has to name this directory beside the spool, and which file systems are allowed is owed for both (T14, OP-16; SCR-090).
- **T28:** `edge-out` needs create, append, `ftruncate`, `fsync`, `rename` and `unlink` in this directory.
- **SCR-095:** no byte changes if a final code is added, but a new kind of `Ended` line needs its number here first.

## Ruled by the CTO, 2026-12-29

After the Fable 5.2 check of head `75cb891`. Its six must-change and nine should-change points are all accepted and worked in. The delta check of head `39ef81e` left one point owed (a mark counts for the highest number), which is worked in as well. All points but O2 are ruled. The last column is the ruling.

| # | Question | Options | Ruling |
|---|---|---|---|
| **O1** | **Is there a line 11, synced just before the final dot?** T23c's handoff leaves "a wait after a start, or a fact when an attempt begins". Without it a stop between the dot and the sync leaves no trace: the message goes out again at every start without a wait, and if a later attempt is refused, the member sees "failed" for a message that may have arrived, against the CEO's decision of 2026-12-29 | **(a)** Line 11. After a start the caller records `Attempted` with "no answer" for the recipients of an open line 11, at the present age: the schedule then makes it wait, and `went_unanswered` is true. No change to `queue.rs`. It also shows a full disk *before* the message is sent. Cost: one more sync for each transaction, while the server waits. (b) The same line at the start of the transaction: it covers a stop at any step, but calls recipients "may have it" who cannot. (c) No line; a wait after each start | **(a).** Change 5. It does not end the crash loop: a stop before line 11 still leaves no trace, and the wait after a start stays owed by T24c |
| **O2** | **A delivery id for recipients inside the install** | See "Still open" | **Not ruled; taken out of this request.** Version 1 stores none, kind 12 is reserved and refused, and change 6 has the price |
| **O3** | A **whole last line with a wrong hash**: torn or damaged? | **(a)** Damaged, so `Lost`. In SCR-042's model a power cut leaves a prefix, so such a line was synced once and may record a success. On a disk that breaks the model, a message in work at the power cut becomes "unknown". (b) Torn, so cut. A synced success that was damaged later is forgotten, and that recipient gets a second copy, against row S3 | **(a).** Such lines are counted and the operator is told. To be looked at again when the allowed file systems are named (T14, OP-16) |
| **O4** | **The longest journal, and the bytes of all journals.** SCR-005 bounds neither, and `ClockSetBack` has no bound at all | *Worked out:* 100 recipients in 100 domains with 65 attempts each (card T23, the walk) need 13,000 lines for the attempts and 206 others: 13,206 lines (section 6). **(a)** A bound on lines, not below that. The last three places are kept for a line 1, an end and line 10; a message that reaches them ends as `Lost`. The caller also gives a limit on the bytes of all journals, at which new submissions get `Later`. (b) No bound: a member with many dead domains can fill the disk. (c) Shorter lines | **(a), with the bound of the reader fixed in this request** and not a value of the caller (section 6). Change 7 |
| **O5** | **The disk reports an error while a journal is read at a start** | **(a)** The store does not open, and the operator is told which file. SCR-044: such an error "says nothing about the file". (b) The journal counts as damaged: mail goes on, but `Lost` is for good, and an error that passes would make many messages "unknown". SCR-005's "cannot be read" can be taken so | **(a), with the operator's mark for one journal** as the way out (section 4). Change 8. Its cost: one bad sector stops outgoing mail until somebody acts |
| **O6** | **An unknown `ver` in a journal** | **(a)** The store does not open. After an update that is taken back, (b) would make every newer journal `Lost` for good. (b) Damaged, as SCR-005, test 15, can be read: "a damaged head: `Lost`". With (a), damage to exactly this byte stops the store | **(a), with the same way out.** Changes 3 and 9 |
| **O7** | **The fake file system.** The card asks for "the fake files that T14a uses". They are private test code of `inkfold-spool`, B4 allows `inkfold-mta` no first-party crate, and they know no append and no cut | **(a)** `inkfold-mta` gets a copy of the file seam and of the fake, with these two operations. (b) A crate of its own for both users: a new row in B4. (c) `inkfold-spool` opens its seam: two owners for a finished crate | **(a).** The copy is taken after pull request 141, and tests in the copy pin the rows of the model, so that the two fakes cannot drift apart. Each daemon has its own copy of the socket code already (card T15g, ruling 8) |
| **O8** | **What a start deletes in `tmp`.** SCR-005 says "all of `tmp`"; SCR-042 lets the spool delete only what it made | **(a)** As SCR-042 (change 1 here). (b) The letter of SCR-005 | **(a).** Change 1 |
| **O9** | **"Three times"** (SCR-005, section 1) are not named there | **(a)** Accepted, the key's end, and the time of damage: the rules need these three and no other. The third is in the mark. (b) Also the time of the end: it would go into the age of lines 7 to 9, which is 0 now | **(a).** The ages of the attempts are times on the disk as well, and change 4 says so |
| **O10** | **A parcel without a journal, whose number is not above every journal's and mark's.** A crash cannot leave that, since bodies come one at a time and a failed one gives its number back. So its journal is gone | (a) Delete it, as SCR-005 says for every parcel without a journal. **(b)** Give it a mark: the name still has the id, and the edge says `Lost` instead of taking the message a second time | **(b).** Section 4, step 6; changes 1 and 7 |
| **O11** | The value of the reader's bound | (a) 13,208 lines, the lowest that the check allowed. **(b)** A round figure well above the 13,206 counted | **(b): 16,384 lines,** so that a later raise does not cost a new `ver` |
| **O12** | The caller's values: bytes of all journals, and entries | None is named here | **Confirmed: owed before T24c** |
| **O13** | The name of the store file in `tmp` | **(a)** `store`, the same in both places as for every other file. (b) A name of its own | **(a)** |
| **O14** | How a damaged mark is replaced, and a mark with another `ver` | **(a)** By a rename onto the old one; another `ver` closes the store, and the operator's mark replaces it. (b) Another `ver` in a mark counts as `Lost` too: an older program then overrides a newer mark | **(a)** |
| **O15** | One `Budget` for each file or one for the start | **(a)** One for each file, made by the store. (b) One from the caller for the whole start: if it is too small, the store stays closed | **(a)** |
| **O16** | Where the checks on the whole body stand | **(a)** Between steps 1 and 2, on the file in `tmp`. (b) Between steps 4 and 5: a refusal then has to delete in `ready` | **(a)** |
| **O17** | Whether the operator's mark refuses a journal that reads well | **(a)** Yes. (b) No: a wrong name then costs a message its results | **(a)** |
| | **When a journal may go** (section 5) | Only after the removal of its parcel is synced, because of O10 (b) | **Confirmed** |

**What would change a ruling.** O1: a server that does not bear the wait of one sync before the dot, or a measured cost; (b) if a stop before the dot turns out to be common. O3: a disk in the pilot that leaves whole lines with wrong bytes after a power cut. O4: a pilot in which messages reach the bound. O5: such an error that stays, seen in the pilot. O6: a rule that an edge is never taken back to an older program. O7: a third user of the seam, then (b). O8 and O9: an accepted text that says otherwise. O10: a way in which a crash can leave such a parcel.

## Still open

### O2: a delivery id for recipients inside the install

It changes what a thief of the edge's disk learns, so the CEO is told first. SCR-005, section 5, wants the id chosen and synced before the copy is made. The files of the inbound spool are named `<delivery_id>-<account>`, so a stored id can be joined with them while the copy waits there. SCR-005's row for B2.3 names only "the delivery ids of notices".

| Option | What a thief of the edge's disk learns | Price |
|---|---|---|
| (a) One id in the journal for all such recipients of a message, with their places | For the life of the journal (to the key's end or longer): that this message of account A, of this size and second, had recipients inside the install, at which places, and their delivery id. While the copies wait in the inbound spool, the names there say exactly which accounts got it: A wrote to B. After the copies are gone the id joins nothing that is on this disk | An exact link for the time the copy waits. The row of B2.3 says it |
| (b) An id worked out from the submission id under a key | The same places if the line still names them, and no join through the id unless the thief also has the key | Where that key would live is not designed, and it is new cryptography |
| **(c) No id. What version 1 does until this is ruled** | No id to join. What is left is the coincidence of times and sizes: a journal of A, and a moment later a file for B. In an install of two accounts that is nearly the same knowledge | **One more copy inside the install at each stop at that moment** |

The check recommends (a), said plainly in B2.3 (*judgment*, medium), because (c) hides little in a small install. The request that settles it defines kind 12 and the fact of T23c. T23d does not wait for it.

**Three notes of the delta check,** for that request or for T24d:

- **The price of (c) is one more copy at each stop at that moment, not one in all.** Without an id, and without a line before the copy is made, a stop leaves no trace.
- **T24d cannot yet record the success of such a copy.** A result "delivered" always has a reply code (section 2), and no text gives the code for a copy that was handed to the spool.
- **That code can tell.** If it differs from the code of a real server, the journal shows which places are inside the install, which section 7 calls not stored in version 1.

## Row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| (date) | **SCR-097 accepted: the store of `edge-out` on disk.** A store file, a parcel (the sealed bytes, unchanged), a journal (a head of 162 bytes, and lines of 257 bytes, one for each fact, each with a running BLAKE3 without a key) and a mark with the time at which damage was found. `tmp` is synced after each rename, so `Accepted` costs 6 syncs, and a start takes back what is still in `tmp`. A torn last line is cut off; other damage is `Lost`. O1 (a): a line is synced before the final dot. O3 (a), O4 (a) with the reader's bound fixed at 16,384 lines, O5 (a) and O6 (a) with an operator's mark for one journal, O7 (a), O8 (a), O9 (a), O10 (b). O2 is open: no delivery id is stored for recipients inside the install, so each stop at that moment can bring them one more copy. O11: 16,384. O12 to O17 as in the table | CTO, under the CEO's delegation | SCR-005 gives no bytes, and card T23d waits for them | The spool's file; one log; SQLite; short lines | Not reviewed by a cryptographer. No disk was tried and no power was cut |

## Not checked

- No code was written or run, and no power was cut. The crash steps are walked by hand, not modelled.
- That the example's facts are taken by `Queue::apply` was read in `queue.rs` here. The check ran them in a scratch copy of `queue.rs`, not in the crate's own tests.
- What any named file system does with an append, a cut or a rename at a power cut.
- The time of 6 syncs for each message and of one sync before the final dot, and of a start with many journals.
- The example's hashes come from one script. The check computed all ten again with another BLAKE3 and found them equal.
- The rules that came with the rulings (making the store again, the operator's mark, a mark that is replaced, the sync of a journal after a start) were walked by hand only.
