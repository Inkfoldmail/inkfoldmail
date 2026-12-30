# SCR-097: The store of `edge-out` on disk: its files, their bytes, and the order of its syncs

- Status: proposed
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO
- Spec sections changed: B3.1 (one cell); B5.4 ("Delivery", as SCR-005 leaves it), B7 (one sentence), B2.3 (the row that SCR-005 adds)
- Accepted requests changed: SCR-005, section 4 ("Taking a message": two more syncs, and what is deleted in `tmp`) and changes 5 and 6 (a cell of B3.1, the row of B2.3)
- Protected parts touched (B0.9): "protocol compatibility rules (B7)", as SCR-044 touched them for the spool file. No frame, no invariant and nothing in `edge-spool` changes
- Human review needed: the CTO, after a Fable 5.2 check. The checksums are a hash without a key, to find damage only: **not reviewed by a cryptographer** (B6.9, owed before real mail)
- Sources: `spec/SPEC.md` B0.9, B1.2, B2.3, B3.1, B5.3, B5.4, B7; SCR-005 (accepted), sections 1, 4, 5, 8, 9; SCR-042, SCR-044, SCR-050 (accepted); card T23. **Not on `main`, and named so where used:** SCR-090 (accepted, branch `167-spool-sync-tmp` at `c8657e1`, pull request 141); card T23c as built (`queue.rs` and `plan/status/T23c.md`, pull request 151 at `e00a487`). Line numbers are those of `main` at `431bd9d`

*Worked out* is a sum or a step of logic. *Judgment* has no source. *Not known* means that no text read here says it. *By script* means a short script outside the repository. It has a BLAKE3 of its own, which was first checked against the last 32 bytes of the spool's fuzz seed `list-of-2`.

## Summary

SCR-005 says what `edge-out` keeps across a restart, and in which order it becomes safe. It gives no bytes, and card T23d is held for them. This request fixes four files: the **store file** (the store's name), the **parcel** (the sealed message, unchanged), the **journal** (a head and lines of one length, one line for each fact) and the **mark** (the day on which damage was found). It says which sync comes before which answer and what a start does with each file. Ten points are open for the CTO, at the end. Two of them (O1, O2) decide whether two kinds of line exist.

## What must be stored, and why

| What | Asked for by | Where it is |
|---|---|---|
| The store's 16 random bytes | SCR-005, section 8: "a file with 16 random bytes, made with the store" | Store file |
| The highest number | SCR-005, section 8 (`OutStore.accepted`) | The names of the journals. Nowhere else |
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
| The final dot is about to be sent | Open point O1 | One line |
| A delivery id for recipients inside the install | SCR-005, section 5; "owed" in T23c's handoff; open point O2 | One line |
| The day on which damage was found | Card T23d, deliverable 2 | Mark |

**Worked out from the facts at each start, so not stored:** the count of attempts for each recipient, the end of its last attempt, `went_unanswered` ("the journal needs no byte for it", T23c's handoff, point 8), the last notice, and who is still waiting. If SCR-095 (a number reserved, no text) gives `Undelivered` a value for "may have arrived", the facts for it are here.

**Deliberately not stored:** an address, a domain, a server's name or the text of its reply (R5); the opened message, in any form (INV-1); a private key (INV-2); a submission that was answered `Later`, `NotYet`, `KeyExpired` or `Refused` ("A refusal leaves no trace"); the next time of an attempt, which `step` works out.

## The rules

### 1. Directory and names

```
/var/spool/inkfoldmail-out/          (B3.1)
  store                              the store file
  tmp/                               what is being written
  ready/                             parcels, journals, marks
```

**A name is `<number>-<submission id>-<account>` and an ending:** the number as 16 lower-case hexadecimal digits, the id as 32, the account in the 8-4-4-4-12 form, and `.vop` (parcel), `.voj` (journal) or `.vol` (mark). The files of one submission differ only in the ending. *Worked out:* 16 + 1 + 32 + 1 + 36 + 4 = 90 characters. The forms of the two ids are those of SCR-044, decision 4. The number starts at 1; `OutStore.accepted` is 0 for a store that has accepted nothing.

"One id" below is the pair of submission id and account, since "the same id under two accounts" is "two submissions" (SCR-005, test 5).

`tmp` and `ready` are on one file system, as for the spool. One process holds the store, by the lock on the directory that `inkfold-spool` uses. Other entries beside `store`, `tmp` and `ready` are not looked at.

### 2. The bytes

Integers are big-endian at their width. Ids are their bytes, an account in the order of its text form. A checksum is BLAKE3 without a key and without a context string, 32 bytes, as in SCR-044, decision 3. It finds damage and no forger (SCR-005, section 1), and it is never an id or a way to find equal content. The first four bytes are a magic and no version; the fifth is `ver`, `0x01`, in every version.

**Store file, 53 bytes**

| At | Bytes | Field |
|---|---|---|
| 0 | 4 | `"VOS1"` |
| 4 | 1 | `ver` |
| 5 | 16 | the store's name, 16 random bytes that the caller gives |
| 21 | 32 | hash of bytes 0 to 20 |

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
| 12 | `Reserved`, recipients inside the install (O2) | 0 | yes | names, at least one |

- *A name* is `0x0001`; every other slot of such a line is 0.
- *A result* has its class in the upper 4 bits and the reply code in the lower 12: `0x1` delivered, `0x2` failed for good, `0x3` failed for now, `0x4` no answer after the final dot. The code is 100 to 999, or 0 for none. Delivered always has a code; "no answer" never has one. Slot 0 means "not in this transaction".
- A field that the table gives as 0, and each slot at or above the number of recipients, must be 0.
- **One fact is one line,** also with 100 recipients, so no fact can be there in part.
- **Ages are whole seconds, rounded down.** The caller gives `apply` the fact as the store reads it back, so a running queue and one built again after a restart are equal. The places come back in ascending order, which is the order in which `step` gives those of a bounce.

**Mark, 45 bytes:** `"VOL1"`, `ver`, the time at which the damage was found (8 bytes, seconds since 1970 UTC), and the hash of these 13 bytes.

**The version of a journal is that of its head.** A new kind of line needs a new `ver`, and the request that brings one says how waiting files of version 1 are read. So SCR-005's journals stay readable across an update, for as long as they are kept.

### 3. Which sync before which answer

| Before this | These are safe, in this order |
|---|---|
| `Accepted` goes out, or a first attempt | **1** parcel written in `tmp`, synced · **2** renamed into `ready` · **3** `ready` synced · **4** `tmp` synced · **5** journal (its head) written in `tmp`, synced · **6** renamed · **7** `ready` synced · **8** `tmp` synced |
| The final dot of a transaction (O1) | line 11, file synced |
| The next transaction, or any next step of this message | line 1, file synced |
| A bounce, a notice or local mail is made | line 3, 4, 5 or 12, file synced |
| Line 6 | the spool's answer `Stored` |
| A final code goes to the vault | line 7, 8 or 9, file synced; for a damaged journal, its mark, by steps 5 to 8 |
| The parcel is removed | line 7, 8 or 9 synced, or the mark safe. Then `ready` is synced |
| The end of a journal | section 5 |

**`Accepted` waits for step 8.** SCR-005, section 4, has "The journal in `ready` is the moment of acceptance. Only after its directory sync …". Here one condition is added: in `ready` *and no longer in `tmp`* (section 4, step 4).

**Making the store:** `tmp` and `ready` are made and the directory above them is synced; the store file is written in `tmp` and synced, renamed to `store`, and then `/var/spool/inkfoldmail-out` itself and `tmp` are synced. Until that has returned there is no store, and the call can be made again.

**Steps 4 and 8 are new, and change SCR-005.** They are SCR-090's finding, in a second place. Under the crash model of SCR-042 a file can be under both names after a power cut; the start deletes the one in `tmp`; and where the two are one file with one link, that frees the file in `ready`. *Worked out:* without step 8 an accepted journal can be lost. Without step 4 the parcel can be freed under a journal that is there, and a message that never left is reported `Lost`. That makes 6 syncs for each message instead of 4.

**What POSIX says,** read on 2026-12-29 (The Open Group, Issue 8). `fsync` "shall request that all data for the open file descriptor named by fildes is to be transferred to the storage device". For directories the page has advice under "Application usage" only. `rename` says nothing of a crash. `write` says nothing of what an unsynced write leaves behind. So this request rests on the model of SCR-042, change 3, and on nothing else: "A synced file keeps its bytes. A file that was not synced keeps any prefix." SCR-042 states it for whole files. Here it is also taken for a file that grows: the synced part stays, and of the new bytes any prefix can be there. *Not known:* which file systems keep to that.

**When a step fails**

| Step | What follows |
|---|---|
| 1, or a limit | the file in `tmp` is deleted; `Later`. If the deletion fails, the store stops |
| 2 or 6 reports an error | look at `ready`, as SCR-042, change 2. Surely absent: as 1, or as 5. There, or the look fails: the store stops |
| 5 | the file in `tmp` and the parcel in `ready` are deleted and `ready` is synced; `Later`. The number was never given out and is used again. If any of it fails, the store stops |
| 3, 4, 7, 8, a write or sync of a line, a removal | the store stops |

A stopped store takes nothing, gives nothing and starts no attempt until it is opened again. `edge-out` answers `Later` 600 meanwhile (SCR-005, section 4, line 3).

### 4. What a start does

In this order. **Until step 4 nothing is changed.**

1. Lock the directory. Read `store`. **Missing: the error "no store". Damaged, or another `ver`: an error of its own.** Neither makes a new one (SCR-005, section 8).
2. `tmp` and `ready` are there and on one file system; else an error.
3. List `ready`. **The store does not open** if it cannot be listed, or has an entry of another form or that is no regular file, two different ids with one number, or one id with two numbers (SCR-005, section 1); or if a journal or a mark has the right magic and another `ver` (O6). These five bytes of every file are looked at here, before anything is changed.
4. In `tmp`, for each regular file with a name of section 1: **if `ready` has the same name, delete it there first and sync `ready`;** then delete it in `tmp`. Also delete an unfinished store file. Go through `tmp` again until a pass removes nothing. Anything else is left and counted (O8).
   *Why from `ready` too:* a name still in `tmp` proves that step 4 or 8 of section 3 had not returned, so no `Accepted` was sent, no attempt was made and no `Lost` was said. SCR-050 uses its list in the same way. If only the name in `tmp` were deleted, the file in `ready` could be freed with it (above). The next step would find a damaged journal and say `Lost`, for good, of a message that was never accepted.
5. Each journal without a mark is read, by the table below. A damaged one gets a mark.
6. A parcel is deleted if its submission is ended or marked, or if a look at the exact names finds neither a journal nor a mark. *The look, and not the list:* a list that missed a name would delete an accepted message.
7. Count bytes and entries. Sync `tmp` and `ready`, always.

A start does not read the parcels, which can be 2 GiB. A parcel is checked when it is read: its length first, then its hash as the pieces pass, and **the last piece comes out only if the hash is that of the head** (SCR-044, decision 5). A parcel that is missing or does not fit is *damaged*. The caller then records `Ended(Lost)`, unless `step` already knows the end.

**The reader of a journal, in this order.** The first line that fits decides.

| Found | Result |
|---|---|
| An error of the disk | says nothing about the file (O5) |
| Shorter than 162 bytes, or longer than the caller's bound on lines allows (O4) | damaged |
| A wrong magic | damaged |
| Another `ver` | unknown version: found in step 3 already, so the store does not open and no file is changed (O6) |
| A wrong `H0`, or a field that the head's table refuses | damaged |
| A whole line with a wrong hash, **also the last one** (O3) | damaged |
| A line with a right hash that breaks a rule of section 2, that `Queue::apply` refuses, or that breaks the order below | damaged |
| After the last whole line, 1 to 256 bytes | a torn line: cut off, and the file synced, before anything else is appended |

*The order:* after a line 7, 8 or 9 only one line 10 may come, and it comes nowhere else. After a line 11 comes a line 1 with a result for each recipient that it names.

**The `Budget`.** The caller sets it in bytes. 162 are charged before the head is read, and 257 before each line. One line is held at a time. A budget that is used up is an error of its own and says nothing about the file.

**Cutting a torn line loses nothing that anybody was told:** every answer and every next step waits for the sync of its line. If the cut is broken off, the next start cuts again.

**A damaged journal** is never deleted for that, repaired or appended to. The mark is written once, by steps 5 to 8 of section 3, and wins from then on: the journal is not read again, and the answer is `Lost`, for good. A damaged mark is replaced by a new one with today's date, which keeps the file longer. The `OutDone` of a marked journal is kept in memory only. *What it loses:* after a restart the edge says `Lost` once more, and the vault answers `OutDone` once more (SCR-005, section 6).

### 5. The end of a file

| File | Until |
|---|---|
| Parcel | its submission has a line 7, 8 or 9, or a mark |
| Journal | **all** of: line 10; the key's end; two days since "accepted at"; its number is not the highest |
| Damaged journal and its mark | **all** of: `OutDone` heard since the last start; 21 days (1,814,400 s) since the time in the mark; its number is not the highest |

These are the times of SCR-005, section 1. A key ends 21 days after its issue, so a message sealed to a key a few days old has a journal for less than 21 days after it was accepted. One that waits for `OutDone` stays longer.

Removal: a journal first, then `ready` is synced, then its mark, then `ready` again. In the other order a power cut leaves a damaged journal without its date, and the 21 days begin again. A mark without a journal is still `Lost` for its id. A file that comes back after a power cut is removed again by the same rule.

A removed file is not an erased one: whether its bytes can still be found on the disk is *not known*. What protects a parcel then is that it is sealed, and that `edge-keyd` destroys the key.

### 6. Limits

The caller gives all of them: the bytes of all parcels, the bytes of one account's, the journals of one account without a line 10 (all in SCR-005, section 9), and the two of O4. Parcels are counted by the `size` of the `Submit` before the first piece is written. At a limit the store refuses a new submission and nothing else. **A line for a submission that was accepted is never refused for a limit of bytes.**

*Worked out:* 162 + 257 × 15 = 4,017 bytes, so a journal of up to 15 lines fits the 4 KiB block with which SCR-005, section 9, reckons. A message to one domain, taken at the first attempt, has 4 lines (11, 1, 7, 10).

### 7. The invariants

| Invariant | How it stands |
|---|---|
| INV-1 | A parcel is what the client sealed. The store takes sealed pieces and has no call for an opened message. The journal has no text field |
| INV-2, INV-10 | No private key. The store holds only what `Submit` brought and what the edge did with it |
| INV-5 | Every reader charges a `Budget` before it reads. Lengths are judged before bytes |
| INV-7 | A file name holds an account id. So no log, error or `Debug` text shows a name; an alert to the operator may, by a call of its own, as `ListName::for_operator_alert` in `inkfold-spool` |
| INV-9, INV-13, INV-16 | Not touched |

**What is on the disk without encryption** goes beyond the row of B2.3 that SCR-005 adds in three points: the hash of the sealed bytes, which stays after the parcel is gone; the day on which damage was found; and, with O2, which places are inside the install, with their delivery id. The third is the one that matters (O2).

## Example (*by script*)

Number 301, submission id `00…0f`, account `a0…af`, key id `40…5f`, two recipients, accepted at 1,798,761,600, the key ends 20 days later. The sealed bytes are the three bytes `61 62 63`, in place of a real parcel. Line 1 follows O1 (a). Without that kind of line, every hash after `H0` is another one. Place 0 is delivered with 250 and place 1 refused with 550, both 2 s after acceptance; the bounce has the id `c0…cf`.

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
- **Proposed:** "At a start a parcel without a journal or a mark is deleted, and so is every file in `tmp` that has a name of the store. Anything else in `tmp` is left, counted and reported."
- **Why:** section 3 above; O8.

### Change 2: B5.4, "Delivery", added behind the text of SCR-005, change 1

> - The store of `edge-out` is `/var/spool/inkfoldmail-out/{store,tmp,ready}`. `store` = `"VOS1" | ver 0x01 | name | blake3`. In `ready` each submission has `<number>-<submission_id>-<account>` with `.vop` for the sealed message, unchanged, and `.voj` for the journal; `.vol` marks a journal that was found damaged. The number has 16 lower-case hexadecimal digits, the two ids have the form of the spool's names.
> - The journal is a head of 162 bytes, `"VOJ1" | ver 0x01 | number u64 | submission_id | account | key_id | size u32 | accepted u64 | key_ends u64 | recipients u8 | blake3(sealed message) | blake3(the 130 bytes before)`, and lines of 257 bytes, `kind u8 | age u64 | delivery_id | 100 × u16 | blake3(the hash before | these 225 bytes)`. Integers are big-endian. One fact is one line. Kinds, results and refusals are those of SCR-097.
> - `Accepted` waits for: the sealed message synced in `tmp`, renamed, `ready` synced, `tmp` synced, and then the same four for the journal. Every line is synced before anything that follows from it.
> - A line that is not whole at the end of a journal is cut off at a start. Any other damage gives `Lost` and a mark with its date, `"VOL1" | ver 0x01 | found u64 | blake3`.

### Change 3: B7, one sentence

- **Now** (`spec/SPEC.md:992`): "Envelope and routing decoders reject unknown versions."
- **Proposed**, after it and after what SCR-044 adds: "So does the reader of `edge-out`'s store: with an unknown version there, `edge-out` does not run and changes no file."

### Change 4: B2.3, the row of SCR-005, change 6

- **Now** (`scr/005-outbound.md:433`): "the result and reply code for each place in the list, the delivery ids of notices; and the store's name"
- **Proposed:** "the result and reply code for each place in the list, the delivery ids of notices, the hash of the sealed message, the day on which damage was found; and the store's name". With O2 also: "which places are inside the install, and the delivery id of their copy".
- **B3.1, the row of `edge-out`** (SCR-005, change 5): "(ciphertext, and journals without addresses)" becomes "(ciphertext, journals without addresses, their marks and the store's name)".

## Tests that the build card must carry

1. The example, both ways, byte for byte. Every kind of line once, and each limit of a field, one below and one above.
2. A journal cut to every length: whole lines stay and a torn one is cut. In the head it is damage. Every byte of the example changed: damaged, except the fifth, which is an unknown version.
3. Behind right hashes, each fault alone: a field that must be 0; a slot above the recipients; each wrong result; ids that are not those of the name; two lines exchanged; a line after the end; a fact that `apply` refuses.
4. A power cut and an error before and after each operation of sections 3, 4 and 5, under "each name alone": nothing that was called accepted is lost, no recorded success is forgotten, `Lost` is never taken back, **and never said of a message for which no `Accepted` could have gone out**. Once more with the rule that removing one of two names frees the file, as SCR-090's tests have it. Without step 4 or step 8 a test fails.
5. Damage found, restart after 20 days, and again after 21: the date did not move, and the files go only after an `OutDone`.
6. SCR-005, tests 5, 6, 13 and 15, as far as they are about files.
7. INV-5: the budget to the byte. INV-7: a marker in each id shows in no error and no `Debug` text.

## What this does not change

The frames and codes of SCR-005, its order of refusals, its times and limits; the schedule and the queue of T23a and T23c; the file, the order and the bytes of the inbound spool (SCR-042, 044, 050, 056, 090); every invariant.

## What this does not decide

The sealed bytes and who opens them (O-23). The text of a bounce. The operator's command for a new store, and what it does with the old directory (T24f). The clock that jumps (T23c's handoff, "Before real mail", point 2): the store takes the time that it is given, and a clock far ahead removes journals too early. The values of the limits. Withdrawing a message. How long a start takes with the 84,000 journals that SCR-005, section 9, reckons with.

**What it cannot see:** a disk put back to an older copy (SCR-005, section 8); a journal that vanished with its name (section 1 there; but see O10); a file that a fault cut exactly between two lines, which forgets the lines behind it.

## Effects elsewhere

- **T23c** (pull request 151): nothing for O1. For O2 a fact of its own is owed there, before T23d is released. Ages in whole seconds are the caller's, not a change of `queue.rs`.
- **T24b** (not released): with O1, a call-back just before the final dot, which can stop the transaction.
- **T24c** (not released): asks this store for lines 1, 3, 4 and 9 of SCR-005, section 4, and gives it the limits. `Accepted` waits for step 8. After a stop it opens the store again, or exits.
- **T24d, T24f:** with O1, the caller settles an open line 11 after a start. The runbook of T24f has to say what an operator does with a store that does not open.
- **T25:** no change. The vault sees the codes of SCR-005 and no byte of this.
- **T42:** counts the day from the heads (time, account, recipients). A journal whose head is damaged is missing from the count.
- **The operator's disk:** the 2 GiB of parcels (SCR-005, section 9) and the journals. *Worked out:* 84,000 journals of up to 15 lines are 344 MB, as SCR-005 has it. O4 is about longer ones. The guide has to name this directory beside the spool, and which file systems are allowed is owed for both (T14, OP-16; SCR-090).
- **T28:** `edge-out` needs create, append, `ftruncate`, `fsync`, `rename` and `unlink` in this directory.
- **SCR-095:** no byte changes if a final code is added, but a new kind of `Ended` line needs its number here first.

## Open for the CTO

| # | Question | Options | Recommendation |
|---|---|---|---|
| **O1** | **Is there a line 11, synced just before the final dot?** T23c's handoff leaves "a wait after a start, or a fact when an attempt begins". Without it a stop between the dot and the sync leaves no trace: the message goes out again at every start without a wait, and if a later attempt is refused, the member sees "failed" for a message that may have arrived, against the CEO's decision of 2026-12-29 | **(a)** Line 11. After a start the caller records `Attempted` with "no answer" for the recipients of an open line 11, at the present age: the schedule then makes it wait, and `went_unanswered` is true. No change to `queue.rs`. It also shows a full disk *before* the message is sent. Cost: one more sync for each transaction, while the server waits. (b) The same line at the start of the transaction: it covers a stop at any step, but calls recipients "may have it" who cannot. (c) No line; a wait after each start | (a). *Judgment*, high for a line, medium for its place |
| **O2** | **Recipients inside the install** need a delivery id before their copy is made (SCR-005, section 5), and no step gives one yet. The files of the inbound spool are named `<delivery_id>-<account>`. So while the copy waits there, whoever reads the edge's disk can join the two and see that account A wrote to account B. SCR-005 names only "the delivery ids of notices". This is more than the CEO was told ("no addresses") | **(a)** Line 12: one id for all such recipients of a message, which is enough because the spool and the vault know a record by id *and* account. The B2.3 row says it. (b) An id worked out from the submission id under a key: nothing on the disk joins them, but it is new cryptography. (c) No id: a stop can bring the copy twice | (a), told to the CEO, and shown to the reviewer of B6.9. *Judgment*, medium. T23c's new fact comes before the release |
| **O3** | A **whole last line with a wrong hash**: torn or damaged? | **(a)** Damaged, so `Lost`. In SCR-042's model a power cut leaves a prefix, so such a line was synced once and may record a success. On a disk that breaks the model, a message in work at the power cut becomes "unknown". (b) Torn, so cut. A synced success that was damaged later is forgotten, and that recipient gets a second copy, against row S3 | (a). *Judgment*, medium-high |
| **O4** | **The longest journal, and the bytes of all journals.** SCR-005 bounds neither, and `ClockSetBack` has no bound at all | *Worked out:* 100 recipients in 100 domains with 65 attempts each (card T23, the walk) need 13,000 lines for the attempts and up to 208 others: 13,208 lines, 3,394,618 bytes. **(a)** The caller gives a bound on lines, not below 13,208, that a later release may only raise. The last three places are kept for a line 1, an end and line 10; a message that reaches them ends as `Lost`. The caller also gives a limit on the bytes of all journals, at which new submissions get `Later`. (b) No bound: a member with many dead domains can fill the disk. (c) Shorter lines | (a). The two values are the CTO's; I name none |
| **O5** | **The disk reports an error while a journal is read at a start** | **(a)** The store does not open, and the operator is told which file. SCR-044: such an error "says nothing about the file". (b) The journal counts as damaged: mail goes on, but `Lost` is for good, and an error that passes would make many messages "unknown". SCR-005's "cannot be read" can be taken so | (a). *Judgment*, medium. Its cost: one bad sector stops outgoing mail until somebody acts |
| **O6** | **An unknown `ver` in a journal** | **(a)** The store does not open. After an update that is taken back, (b) would make every newer journal `Lost` for good. (b) Damaged, as SCR-005, test 15, can be read: "a damaged head: `Lost`". With (a), damage to exactly this byte stops the store | (a). *Judgment*, medium-high |
| **O7** | **The fake file system.** The card asks for "the fake files that T14a uses". They are private test code of `inkfold-spool`, B4 allows `inkfold-mta` no first-party crate, and they know no append and no cut | **(a)** `inkfold-mta` gets a copy of the file seam and of the fake, with these two operations. (b) A crate of its own for both users: a new row in B4. (c) `inkfold-spool` opens its seam: two owners for a finished crate | (a). *Judgment*, medium-high. Each daemon has its own copy of the socket code already (card T15g, ruling 8) |
| **O8** | **What a start deletes in `tmp`.** SCR-005 says "all of `tmp`"; SCR-042 lets the spool delete only what it made | **(a)** As SCR-042 (change 1 here). (b) The letter of SCR-005 | (a). *Judgment*, high |
| **O9** | **"Three times"** (SCR-005, section 1) are not named there | **(a)** Accepted, the key's end, and the day of damage: the rules need these three and no other. The third is in the mark. (b) Also the time of the end: it would go into the age of lines 7 to 9, which is 0 now | (a). *Judgment*, medium |
| **O10** | **A parcel without a journal, whose number is not above every journal's.** A crash cannot leave that, since bodies come one at a time and a failed one gives its number back. So its journal is gone | (a) Delete it, as SCR-005 says for every parcel without a journal. **(b)** Give it a mark: the name still has the id, and the edge says `Lost` instead of taking the message a second time | (b), as one more line of step 6. *Judgment*, medium. The text above has (a), the accepted rule |

**What would change a recommendation.** O1: a server that does not bear the wait of one sync before the dot, or a measured cost; (b) if a stop before the dot turns out to be common. O2: the reviewer of B6.9 or the CEO wants the link hidden, then (b). O3: a disk in the pilot that leaves whole lines with wrong bytes after a power cut. O4: a pilot in which messages reach the bound. O5: such an error that stays, seen in the pilot. O6: a rule that an edge is never taken back to an older program. O7: a third user of the seam, then (b). O8 and O9: an accepted text that says otherwise. O10: a way in which a crash can leave such a parcel.

## Row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| (date) | **SCR-097 accepted: the store of `edge-out` on disk.** A store file, a parcel (the sealed bytes, unchanged), a journal (a head of 162 bytes, and lines of 257 bytes, one for each fact, each with a running BLAKE3 without a key) and a mark with the day on which damage was found. `tmp` is synced after each rename, so `Accepted` costs 6 syncs, and a start takes back what is still in `tmp`. A torn last line is cut off; other damage is `Lost`. O1 to O10 are ruled: (rulings) | CTO, under the CEO's delegation | SCR-005 gives no bytes, and card T23d waits for them | The spool's file; one log; SQLite; short lines | Not reviewed by a cryptographer. No disk was tried and no power was cut |

## Not checked

- No code was written or run, and no power was cut. The crash steps are walked by hand, not modelled.
- That the example's facts are taken by `Queue::apply` was read in `queue.rs`, not run.
- What any named file system does with an append, a cut or a rename at a power cut.
- The time of 6 syncs for each message and of one sync before the final dot, and of a start with many journals.
- The example's hashes come from one script. The reviewer should compute them again.
