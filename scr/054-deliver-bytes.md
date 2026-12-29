# SCR-054: The bytes of `Deliver`

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29**, after an independent check (Opus 5.6), a delta read by the same checker, and the CTO's own read of the whole text. Not reviewed by a cryptographer
- Date: 2026-12-29. Amended by the CTO on 2026-12-29: two sentences at the end of the list in decision 5
- Author: an agent (Opus 5.6), for the CTO
- Spec sections changed: B5.3 (the frame list, the `len` limits, "Semantics", one sentence at the spool file)
- Protected parts touched: B0.9, "the spool write order and EVP semantics (B5.3)". Not touched by this request: the sealing format (B5.2), the spool's
  write order and its bytes (SCR-056 changes the order inside the file)
- Human review needed: the CTO, after the check that `CLAUDE.md` asks for on a protected part
- Sources: `spec/SPEC.md` B1.3, B5.2, B5.3, B5.5, B7; SCR-036, SCR-038, SCR-043, SCR-044, SCR-050, SCR-051 Parts 1 and 2, SCR-052, SCR-055 and SCR-056 (accepted); SCR-047 (accepted, on branch
  `82-t05b-routing-record`). **Not authority, named as such:** AF-03, ADR-005, ADR-010, ADR-019 (proposed); SCR-051 Part 3 (a draft when this was written, accepted later the same day). **The order of the parts follows SCR-056, as the CTO ruled**

*Worked out* means computed by `example.py` beside this file. *Measured* means run with the real `Window` (`window-run/`, results in `window-run.txt`). *Judgment* means no source gives it.

## Summary

SCR-036 reserved `0x02` for `Deliver` and left open "whether a record travels in one frame of up to 72 MiB or in pieces" (line 420). This
request answers: **in pieces.** One `Deliver` frame carries the small fields, the signature and the four lengths. `DeliverPiece`
frames carry the four parts, joined in the order of the spool file (SCR-056), 65,536 bytes at a time. The record is whole when the announced bytes are in;
there is no end frame. `DeliverStop` says that the rest will not come, so a full mailbox no longer costs the link. Nor does a file that cannot be read, at its first try or a later one (decision 4).

The largest record that the spool may hold fits. There is one new limit, on both sides: `pkesk` and `envelope` together are at most 1 MiB.

It unblocks T15d2 (the edge's port) and T17b (the vault's end). T15d1 is built without it and stays as it is.

## First: do the pending redesigns keep `edge_sig` and `previews`?

| Field | What was found | Result |
|---|---|---|
| `edge_sig`, 64 bytes | No line of the three redesigns (`spec/review/second-review/redesign/` A, B, C) changes it. They change when a new `seal_epoch` starts, the handshake, and which answers a vault gives. O-13, O-14 and O-24 in `spec/crypto.md` are open: which bytes are signed, whether the envelope is among them, and how a client learns the key. None proposes another width | **Not open for V1.** The field stays `[u8; 64]` |
| The same, later | B6.5 (SPEC line 944): "ML-DSA-65+Ed25519 (RFC 9980) for the device list and the edge-seal key in a later release". That signature is longer | A later release needs another `Deliver` under another `proto`, and another `ver` of the spool file, whose `edge_sig` is 64 bytes too. SCR-036 fixes only `Hello` and `Welcome` for every `proto` |
| `previews` | Deferred from V1 (`docs/company/decisions.md` line 41). ADR-010 (proposed, deferred) would sign inside each preview; ADR-005 (proposed, deferred) would allow 16 of them | **Open, and this form stands with either answer:** the previews are a fourth run of bytes with a length, as in the spool file. In V1 the length is 0 |

**Nothing has to wait.** If O-14 ever puts one more value beside the signature, that is a new field and so a new `Deliver`. The search was for the
field names and for "frame", "seal" and "preview" in the three files; they were not read from end to end for this.

## Decisions

### 1. Pieces, not one frame

| Option | Vault memory for one record, *worked out* | Cost |
|---|---|---|
| **(a) Pieces (recommended)** | About 1.2 MiB (1,245,077 bytes): its small fields, and one frame twice. For four records see "Memory" | Two more frames, and an order that both sides keep |
| (b) One frame, held whole | 75,497,472 bytes; 301,989,888 if four are held; twice that with SCR-036's check by encoding again | Breaks B1.3: "RSS ≤ 120 MB + 1.5 MB × open accounts" |
| (c) One frame, its body read as a stream | As (a) | No other frame can pass for the whole body (537 s for 64 MiB at 1 Mbit/s). A frame cannot be left, so each damaged file and each early refusal costs the link. The codec needs a second way to read |

*Confidence:* high for not (b), medium-high for (a) over (c). *What would change it:* nothing on memory; a decision that refusals always wait for the
whole record would make (c) nearly as good. This takes the idea of AF-03 and ADR-019 point 10 and does not accept either.

### 2. The three frames

All edge to vault, encoded by SCR-036, decision 5. `0x07` and `0x08` are free there.

| Type | Frame | Fields, in this order | `len` |
|---|---|---|---|
| `0x02` | `Deliver` | `delivery_id: [u8; 16]`, `account: Uuid`, `routing: bytes` (≤ 65,418), `seal_epoch: u32`, `pkesk_len`, `envelope_len`, `seipd_len`, `previews_len` (each `u32`), `edge_sig: [u8; 64]` | 103 to 65,543 |
| `0x07` | `DeliverPiece` | `bytes: bytes` (1 to 65,536) | 3 to 65,540 |
| `0x08` | `DeliverStop` | none | 1 |

- **The parts travel joined**, in the order `pkesk`, `envelope`, `seipd`, `previews`, that of the file. A piece may hold the end of one part and the start of the next.
  **Two lengths in the wrong order pass every check on the link.** Only a test with four different lengths finds it.
- **`edge_sig` travels first, though it stands behind the parts in the file.** The edge has it by then, because it reads the whole file once before it sends (SCR-044, decision 5). To drop that first read later, `Deliver` would have to change.
- **Every piece holds exactly min(65,536, what is left).** So a record has one form, and the vault knows each `len` before it reads the piece.
- **Without parts** (all four lengths 0) the record is whole with its `Deliver`, and no piece follows.
- **Worst decoded size** (SCR-036, decision 13): `Deliver` 16 + 16 + 65,418 + 4 + 16 + 64 = 65,534 bytes; `DeliverPiece` 65,536; `DeliverStop` 0.
- `routing` ≤ 65,418 is the spool's limit (SCR-044), so what is stored can be sent. SCR-047's record is 39 bytes; its length is the decoder's rule.
- *Types.* All three live in `inkfold-evp`, beside `SealedRecord` (SCR-037). B5.2's `struct SealedRecord` stays as the description of the record.

**The size of a piece.**

| Option | Pieces of the largest record | One piece at 1 Mbit/s |
|---|---|---|
| **65,536 (recommended)** | 1,152, with 9,216 bytes of framing | 0.52 s |
| 262,144 (the most AF-03 allows) | 288, with 2,304 bytes | 2.1 s |

Smaller pieces let a `Ping` or an early refusal through sooner; the framing is negligible. *Judgment*, medium-high. *What would change it:* a measured cost per
frame on the smallest vault. SCR-051, Part 3, uses the same size and the same rule between the edge's own processes. `Deliver` is that text's
`Record` plus `edge_sig`, under another number. Neither request needs the other.

**Not taken:** *an end frame with a hash* (AF-03). The edge's reader gives the last byte only after the whole file matched its trailer (SCR-044), mutual TLS
protects the bytes on the way, and the count shows the end. A hash would be a new value to define and would tell the vault nothing it can act on.
This is a crypto judgment, **not reviewed by a cryptographer**. *Confidence:* medium-high. *What would change it:* a vault that must prove to
itself that the edge's process did not mix up bytes in memory.

### 3. The limits, and the largest record

| Limit | Value | Source |
|---|---|---|
| The four lengths together | ≤ 75,497,472 | SCR-044, decision 7, unchanged. It now applies to the record and no longer to a frame |
| `pkesk_len` + `envelope_len` | ≤ 1,048,576 | **New.** *Judgment*. The number is the 1 MiB of SCR-036, decision 8, used in another place |
| `len` of any frame | ≤ 1,048,576 | SCR-036's limit for the other frames, now for all |

- **Why the second limit.** The vault keeps `pkesk` and `envelope` as database fields, so it must hold both in memory. No text bounds the envelope
  (AF-32 says "megabytes" are possible and proposes 64 KiB). Without a limit, one record could take 72 MiB of the vault's memory.
- **It must be in the spool's writer too, in the same pull request.** Otherwise the edge could answer `250` for a record that the vault never takes. The
  writer refuses before `250`, so no accepted mail is lost. The reader of the spool gets no limit, as SCR-044 rules. No byte of the file changes by this limit.
- **Neither number is ever lowered at the vault** while a spool may hold a record written under the higher one. That record would be refused for ever. SCR-044 keeps the limit from its reader for this reason.
- **Its cost.** A message whose envelope would pass 1 MiB is refused until the sealer cuts the envelope as AF-32 proposes. That card must know this.
- **The exact largest record** is 75,497,472 bytes of parts and 65,418 of `routing`: 75,572,229 bytes on the link at most (*worked out*). **So nothing that the
  spool's writer accepts is unsendable.**
- *Against SCR-052:* its largest `seipd` is 67,108,864. That leaves 8,388,608 for the rest, and 7,340,032 for `previews` after a full 1 MiB.
  Sixteen previews are 24,832 bytes (ADR-005, proposed). It fits, and nothing here depends on it.

*Options for the second limit:* (a) 1 MiB together (recommended, medium); (b) 64 KiB for the envelope, AF-32's number: tighter, but it needs the
cutting rule first; (c) none, with the vault's `Budget` alone deciding: then a record can be accepted by the edge and refused for ever by the vault.

### 4. The order of frames, and leaving a record

1. After a `Deliver`, no other `Deliver` starts until that record is whole or stopped. **Pieces of two records never mix**, so a piece needs no id.
2. **Any other frame that the edge may send can go between two pieces**, `Ping` included. The vault handles it as at any other time. **The edge may do this and need not:** from the first byte of a record's `Deliver` a `Ping` may wait for the last byte of that record (SCR-055), because T15d1's port holds the writer for a whole record.
3. **`DeliverStop`** is sent only while bytes are missing. The vault then drops what it has of the record. The edge sends it
   - when its reader fails between two pieces for any reason: the file is damaged, the disk reports an error, or the spool has stopped. The last piece is never out by then, because the reader holds back the last byte;
   - when a `Nack` for this record arrives before its last piece is written.
4. If the edge cannot finish the frame it is writing, it closes the connection, as today.

**A file that cannot be read stays in the spool and in the table.** If a try fails before the first byte of a `Deliver`, no frame is written and the link stays: the edge treats the record as if a `Nack` with `retry_after_s` 0 had come
(`Window::nack(key, 0, now)`), and reports it. This reopens ruling R8 of T15d1 for T15d2 only, and adds to SCR-043, sentence (6). What ends such a record stays open (SCR-043, open question 1).

*Where it happens:* the first read of the whole file is a step of its own, before the writer is taken (SCR-055, decision 5, rule 1). So the failure is known while the writer is free, and `deliver` itself never fails before its first byte.

*Read in the code* (`sending.rs`, the same file on `main` and on `90-t15d1-link`) and run: `nack` asks only that `send` gave the record. No byte and no `body_sent` is needed. The record takes one step (5, 10, … 600 s), keeps its place in the table, and frees its place among the four at once.
Its mark is neither set nor cleared. Before `send` the call answers `NotInFlight` and changes nothing.

*Measured*, five seeds each, a table of 64, bodies of 2 s. In (b), T15d1's rule kept, the try ends the link.

| Case | Rule | Links lost | Tries | A good record took the step and the mark | Longest wait of good mail |
|---|---|---|---|---|---|
| One damaged file, 24 h, one good record a minute | **(a) as a `Nack`** | 0 | 150 | 0 | 2.5 s |
| | (b) end the link | 202 to 214 | one for each link | 5 to 10 | 16.9 s |
| One damaged file, a good record every 5 s, 4 s of work | **(a)** | 0 | 150 | 0 | 6.0 s |
| | (b) | 376 to 398 | one for each link | 187 to 198 | 76.0 s |
| Ten damaged files, a good record every 5 s | **(a)** | 0 | 1,500 | 0 | 2.5 s |
| | (b) | 2,896 to 2,958 | one for each link | 956 to 1,003 | 457.5 s |
| Ten damaged files, a failing read takes 5 s, one good record a minute | **(a)** | 0 | 1,490 | 0 | **198.5 s** |
| | (b) | 1,938 to 1,965 | one for each link | 0 | 118.5 s |
| Every read fails for 1 h, 64 records wait, then all is well | **(a)** | 0 | 768 | 0 | the last is gone 164.5 s after the fault |
| | (b) | 579 to 586 | one for each link | 579 to 586 | the last is gone 505.2 to 552.6 s after it |

- **(a) holds:** no link is lost, no good record is blamed, and nothing loops without a wait. No record was tried twice at one moment; each waits at least 5 s.
- **The first read as a step of its own changes none of this.** With it, (a) gives the same links, tries and marks in the five cases that were run again. The waits are the same, but for slow reads: 203.5 s instead of 198.5 s when good reads take 5 s too. It makes the code simpler and lets a `Ping` pass; it does not make slow failing reads harmless, because records are still read one at a time.
- **Its limits.** Slow failing reads of many files, all due at once, hold up good mail; there (a) was worse than (b). After a fault of the disk a record waits up to one step more: at most 602.2 s with (a) and 599.6 s with (b), over 1,000 lengths of the fault. A table full of damaged files stops all mail under either rule (SCR-043, "Costs").
- **A link lost during the first read** can blame a good record of which no byte has gone, if no other is in flight: `Window` counts it as in flight from `send` on. It costs one step.

**A stopped spool is not a damaged file** (`Error::Stopped`: "Open the spool again"). No read can work until then, and steps as after a `Nack` only hide it: 64 records made 9,600 tries in 24 h with nothing delivered, on a link that looked well. With (b) it was 12,063 to 12,109 lost links, and nothing delivered either (*measured*).
With a new start after 1 h, 64 records were gone 129.5 s later under both rules. **So:** `Error::Stopped` may come from any call to the spool: the listing, either read, or the deletion after an `Ack`. At the first one, whether or not a link is up or a record is going out, the port tells the link's loop. The loop drops the connection at once, without a `DeliverStop`, and returns an end of its own, "the spool has stopped". This end does not lead to SCR-055's state Waiting: no attempt follows in this process. `edge-spool` reports it once and exits with an error. The next start opens the spool first and the link after it, with a new `Window` and a new `Backoff`. The wait between two starts, and the alert when they repeat, belong to the card that owns the service (SCR-042, "Still open", point 2).
Records sent again may have ids that the vault has already; it answers those with `Ack`. *Ruled by the CTO, 2026-12-29:* the process ends and starts again.

| Between two pieces | For | Against |
|---|---|---|
| **Any other frame (recommended)** | A `Ping` can get its `Pong` during a long body, status and audit frames need not wait up to minutes | The vault's loop must handle a frame while a body is open |
| Nothing | One state fewer in the vault | Allowing it later is a new `proto` |

*Confidence:* medium-high. *What would change it:* a vault loop that cannot do both; T17b would show it.

`DeliverStop` against "close the link instead": closing sends up to three other records again (SCR-044, decision 5) and gives the wrong record a step. *Medium-high.*

### 5. When the vault may answer

**Each `Deliver` gets exactly one answer, or the link closes** (SCR-043, sentence 8). During a migration the `Ack` is withheld, and the link closes when it ends (sentence 9). The vault answers a record only on the link on which it came (SCR-055). Then:

- **`Nack`: at any time after the `Deliver` frame.** The vault then reads and drops the pieces that are still under way, until the record is whole or stopped.
- **`Ack`: only after the whole record is in, and after the vault's commit is durable** (B5.5, step 4). For an id that it has already, the vault reads the
  rest, drops it, and then sends `Ack`.
- **A copy of a record that is still being committed** (SCR-055): the vault drops the body and answers when that commit has ended and the copy is whole: `Ack` if the record is stored, `Nack` if not.
- **A stopped record gets a `Nack`**, unless it had one already. A stopped copy too: the edge takes no `Ack` for a record that it stopped. So the record leaves the four places by a call that `Window` has, and no sentence of SCR-043 bends.
- **The edge takes an `Ack` only for a record that it wrote whole.** An `Ack` for one that is still going, or was stopped, closes the link and deletes nothing.
  This keeps half of ruling R7 of T15d1; the other half, on `Nack`, is replaced.

**Amendment by the CTO, 2026-12-29 (card T15d2):** An `Ack` for a record that already had its `Nack`, and was then stopped or finished, is counted, deletes nothing and does not close the link. `Window` gains one method, which counts the records that have taken eight steps or more (SCR-043, the edge's duty 5) and changes nothing.

| Option | Cost |
|---|---|
| **(a) `Nack` early, `Ack` late (recommended)** | A repeat of a stored record travels whole once more. That happens only after a lost `Ack` |
| (b) Both late, R7 as it is | A full mailbox and one 64 MiB record: up to 144 × 64 MiB = 9 GiB a day for nothing on a fast link; at 1 Mbit/s 537 of every 1,137 s (*worked out*) |
| (c) Both early | Saves the repeat. A wrong early `Ack` deletes mail that the vault does not have, and the edge has no check against it |

*Confidence:* high for `Ack`, medium-high for `Nack`. *What would change it:* repeats turning out common on real links would speak for (c).

ADR-019 point 10 (proposed) also says "at most one of them for any one account". That is a new sending rule and is **not** taken here.

### 6. What SCR-043's words mean now

| Word | Meaning |
|---|---|
| "at most 4 frames in flight" (B5.3) | At most four **records**: `Deliver` frames without an answer. Pieces do not count. Only one of the four can be incomplete |
| "the first byte of its `Deliver`" | The first byte of the `0x02` frame |
| "the last byte of [its] `Deliver`" | The last byte of the record's last frame: its last piece, its `DeliverStop`, or the `Deliver` itself if it has no parts |
| SCR-036's deadline for a frame that has begun | Unchanged, for each frame. **New:** while a record is incomplete, the same time also runs from the end of one of its frames (`Deliver` or a piece) to the end of its next one (a piece or the stop). Other frames in between do not restart it. Otherwise an edge that sends a `Ping` now and then and no piece would hold the record open for ever. It is SCR-055's `FRAME`, 60 s. Before the vault ends a link because the next frame of a record is late, it first reads what has already arrived (SCR-055, rule 3), so a vault held up by its own disk ends no good link |

### 7. `Ack` only after the durable commit

The vault streams the body into the store's temporary file as the pieces arrive. The commit (B5.5, steps 1 to 3) can start only when the record is
whole. The rule that guarantees it:

> The reader that hands the record to the store gives the last byte that the store asks for only after the last byte of the record has arrived,
> previews included. If the store has no byte to ask for, it is called only when the record is whole. If the record is stopped, or the link is lost, that reader ends with an error.

The store already treats a body that ends early as "no commit" (SCR-038, result 10). So **a partial record leaves nothing**: no row, no id for
the duplicate check, no `Ack`. The store deletes its temporary file. After a crash "garbage collection removes [it] after 1 hour" (B5.5). The edge still has the record
and sends it again **from its first byte**. There is no resuming: *judgment*; it would need state on both sides, and is worth it only if long records often break.

**The envelope arrives before the body** (SCR-056). So the vault has `pkesk` and `envelope` as values when it calls the store, as SCR-038, decision 5, takes them, and that request does not change.

### 8. Order of refusals

At the vault, for each frame. "Close" is SCR-036's, after the answers of SCR-043, the vault's duty 3.

| # | Check | Then |
|---|---|---|
| 1 | `len` 0; unknown type; wrong direction; `len` outside the type's limits (SCR-036, unchanged) | Close |
| 2 | Order: a `Deliver` while a record is incomplete; a `DeliverPiece` or `DeliverStop` while none is; a fifth `Deliver`, while four records of this link have no answer | Close, before the body is read |
| 3 | A piece whose `len` is not that of min(65,536, what is left) | Close, before the body is read |
| 4 | The body: a field does not decode, `routing` above 65,418 (refused before memory is taken), a longer form of a number, bytes left over; over the `Budget` | Close |
| 5 | `Deliver` only, in 64-bit numbers: `pkesk_len` + `envelope_len` > 1,048,576, or the four together > 75,497,472 | `Nack`, and the pieces are counted and dropped. Not a close: the ids can be read (SCR-043, vault duty 2) |
| 6 | Is it a copy of a record that is still being committed? | No refusal. The body is dropped; the answer waits for that commit (decision 5) |
| 7 | Does the vault work on four records of this edge key already, those of ended links included (SCR-055)? | `Nack`, early |
| 8 | What the store knows at the start, in the order of SCR-038, decision 5: is the id known; then unknown account, no mailbox, full quota | A known id: no refusal; the rest is read and dropped, then `Ack`. Otherwise `Nack`, early |
| 9 | What it learns later: no space, a failed commit | `Nack` |

A record whose pieces are dropped (rows 5 to 9) still keeps the order of rows 2 and 3. **No `code` and no `retry_after_s` is given here, for row 7 either:** both wait for the table of codes. With `retry_after_s` 0 the edge waits its own step. Until the table exists the edge reads every code as
"try later" (SCR-043, sentence 7).

## Memory, against B1.3

*Worked out*. The rest of a process (TLS, SQLite, stacks) is not counted and was not measured. This request owns these numbers.

**The rule that bounds them is SCR-055's:** for each edge key the vault works on at most four records at a time, those of ended links included. It answers a further one with `Nack`. A copy of a record that it is still committing takes no further place, and its body is dropped. So a flapping link does not add to the numbers below.

The *small fields* of one record are `routing`, at most 65,418 bytes, and `pkesk` with `envelope`, at most 1,048,576: 1,113,994 together.

| Name | What it counts, for one edge key | Bytes | Of 120 MB |
|---|---|---|---|
| **M-fields** | The small fields of the four records in work | **4,455,976** | 3.7% |
| M-reader | M-fields, one whole frame with its `len` (65,544) and its body encoded again for the one-form check (65,539) | 4,587,059 | 3.8% |
| M-copies | M-reader, and a second copy of the small fields of all four at the database call | 9,043,035 | 7.5% |

- **While a record is committed, the vault goes on reading** (SCR-055), and also while an `Ack` is withheld, so a `Ping` is answered. Only the writing of a piece to the disk may hold it up. While it withholds `Ack` for a migration it reads each record to its end and keeps nothing of it, its id included. **Once such a record is whole or stopped, or its link has ended, it takes no place in work, and no later copy waits for it** (rows 6 and 7). On its own link it still counts as a record without an answer. A commit that began before the migration keeps its place until it ends.
- **A fifth `Deliver` on one link, while four records of that link have no answer, closes the connection.** The edge never sends one: it frees a place only when an answer has arrived, and the vault counts an answer when it writes it. *The two rules differ:* the `Nack` is for a good edge whose older link left commits behind; the close is for an edge that breaks the protocol.
- A record of an ended link that had not arrived whole is dropped and takes no place. One that had may finish its commit, and keeps its place until then.
- The edge holds one piece for the record being sent, not four.

For comparison: one whole frame of 72 MiB is 63% of the 120 MB, and two are more than all of it.

## Worked bytes

Computed by `example.py`. It also runs a small model of the vault's reader over these bytes, 300 random records and the refusals below. It takes the three spool files of SCR-056 from that request's own script and turns them into frames: file 1 gives E1, file 2 gives E2, file 3 gives E5.

**E1**, file 1 of SCR-056 (`pkesk` 3 bytes, `envelope` 4, `seipd` 5, no previews, `seal_epoch` 16,909,060). 133 bytes in two frames:

```
00 00 00 6f 02                                       len 111, Deliver
00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f      delivery_id
a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af      account
05 c1 c2 c3 c4 c5                                    routing
84 86 88 08                                          seal_epoch
03 04 05 00                                          the four lengths: pkesk, envelope, seipd, previews
55 × 64                                              edge_sig
00 00 00 0e 07                                       len 14, DeliverPiece
0c 11 12 13 31 32 33 34 21 22 23 24 25               12 bytes: pkesk, envelope, seipd
```

**E2**, file 2 of SCR-056 (`routing` and all four parts empty, `seal_epoch` 16,909,060): one frame, `len` 106 (`00 00 00 6a 02`), the two ids, `00`, `84 86 88 08`, `00 00 00 00`, `edge_sig`. No piece.

**E2b**, the smallest `Deliver`: the same with `seal_epoch` 0: `len` 103 (`00 00 00 67 02`), and `00` in place of `84 86 88 08`.

**E3**, parts that cross pieces: `pkesk` 3 bytes of `11`, `envelope` 4 of `31`, `seipd` 131,070 of `21`, no previews; `routing` as E1, `seal_epoch` 1.
The lengths are `03 04 fe ff 07 00`. Four frames of 114, 65,544, 65,544 and 11 bytes. The pieces begin:

```
00 01 00 04 07 80 80 04 11 11 11 31 31 31 31 21 ...  65,536 bytes
00 01 00 04 07 80 80 04 21 ...                       65,536 bytes
00 00 00 07 07 05 21 21 21 21 21                     5 bytes
```

**E4**, stopped: the first two frames of E3, then `00 00 00 01 08`. The vault answers one `Nack` and keeps nothing.

**E5**, file 3 of SCR-056, all four lengths different: E1 with `previews` `41 42`. The lengths are `03 04 05 02`, and the piece is `00 00 00 10 07 0e 11 12 13 31 32 33 34 21 22 23 24 25 41 42`. 135 bytes in all.

## Vectors and tests

*Vectors, accepted:* E1; E2; E2b; E3; E5, with each part in its own field; E4 followed by E1; E3 with a `Ping` between its pieces; the largest `Deliver` (`len` 65,543, answered with `Nack`, since its lengths are over the limits); the
largest `routing`; each limit of decision 3 met exactly.

*Vectors, refused by a close:* a piece first; a stop first; a stop or a piece after a whole record, E2 included; a second `Deliver` inside a record; a piece one byte
short and one byte long; a piece of 65,535 where 65,536 is due; an empty piece; a stop with a body; `routing` of 65,419; a fifth `Deliver` while four have no answer.
Two for the longer form of a number, both row 4: `pkesk_len` as `83 00` for `03` in E1's `Deliver`; and, after E1's `Deliver`, a piece of `len` 14 whose body is `8c 00` and 11 bytes.
*Refused by a `Nack`:* `pkesk_len` 1,048,576 with `envelope_len` 1; four lengths of 75,497,473 together; four of 4,294,967,295.

*Tests for the build cards:*
- any record, cut into frames and read back in reads of any size, is the same record, in one form only (property test and fuzz target);
- the vault's memory for four of the largest records stays under a bound that does not grow with the body;
- a record cut after **every** frame, by a stop and by a lost link: no message, no id, no `Ack`; sent again, it is stored once;
- previews that never finish: no commit, though the store has all it needs;
- a file damaged between the two reads, and an error of the disk between two pieces: one stop, the link stays, the other three records are not sent again;
- the damaged file's later tries: no byte is written, the link stays, the wait grows to 600 s, good mail passes; the same for a table in which every read fails, and no record is tried twice without a wait;
- a spool that has stopped: the connection ends once, and none is opened before the spool is;
- a `Nack` after the first piece: at most the frame being written still goes out, then the stop, then the next record; and a `Nack` that crosses the last piece: no stop;
- an `Ack` during the pieces, and one after a stop: the link ends and the record stays in the spool;
- an edge silent between two pieces meets the deadline, and an edge that sends a `Ping` every half deadline and no piece is ended at the deadline;
- T17b: while a commit hangs, and while an `Ack` is withheld, a `Ping` is answered; a fifth unanswered `Deliver` on one link closes it;
- T17b: **a flapping link while commits hang: memory stays flat.** A further record gets `Nack`, a copy of one in work takes no place and is answered when its commit has ended, and each record is stored once. The same with an `Ack` withheld on each of the replaced links: after the migration all records are stored;
- T17b: a record is stored, its `Ack` is lost, the mailbox is then full: the repeat gets `Ack`;
- T17b: a store that has no byte to ask for: no commit before the record is whole;
- the spool's writer refuses 1,048,577 bytes of `pkesk` and `envelope`, takes 1,048,576, and what it takes passes the vault's check.

## Merged tests that this request changes

No test is dropped, and each keeps its name. Searched on `main` and on `90-t15d1-link` (not merged yet).

| Test | Change | Card |
|---|---|---|
| `inkfold-evp/tests/frame/refused.rs`, the table `EDGE` (used by two tests) | gains `0x02` (103 to 65,543), `0x07` (3 to 65,540) and `0x08` (1 to 1) | T15d3 |
| the same file, `a_type_is_refused_before_its_length` | takes `0x03` (`OutStatus`, still reserved) in place of `0x02` | T15d3 |
| the same file, `inv_5_a_refused_frame_costs_what_was_read_of_it` | takes `0x09` in place of `0x07` | T15d3 |
| `inkfold-evp/tests/incoming.rs` (branch), `inv_5_a_refused_header_leaves_what_is_behind_it` | `0x02` leaves the list of unknown types and joins the list of the wrong direction, as `(103, 0x02)`, with `(3, 0x07)` and `(1, 0x08)` | T15d3 |
| `inkfold-evp/tests/frame/properties.rs`, the list of preferred types | does not fail; gains the three | T15d3 |
| `inkfold-spool/src/tests/format.rs`, `inv_5_parts_larger_than_a_frame_are_refused_first` | in SCR-056's order the sum is tested in `seipd`: refused `[0, 0, 75,497,472, 1]`, `[1, 1, 75,497,472, 0]` and four times the largest `u32`; accepted `[1, 1, 75,497,469, 1]`. The new limit gets its own cases: refused `[1,048,576, 1, 0, 0]` and `[0, 1,048,577, 0, 0]`, accepted `[1,048,575, 1, 0, 0]`. The comment on `MAX_PARTS` ("The largest EVP frame") is corrected | T15d3 |
| `edge-spool/src/link/tests/ends.rs` (branch), `an_answer_for_the_record_that_is_being_written_ends_the_link_and_deletes_nothing` | keeps its case `Ack`; the case `Nack` moves to a test of its own, where the link stays | T15d2 |
| the same file, `after_an_unfinished_record_the_link_ends_at_once_and_no_byte_follows` | keeps 1 and 40 bytes (a frame cut in the middle); the case of 0 bytes moves to a test of its own, where the link stays | T15d2 |

`the_reader_has_no_bound_of_its_own_on_the_parts` stays, and now also shows that the reader has no limit on `pkesk`.

## Who builds it (names are the CTO's)

| Card | Owns | Content |
|---|---|---|
| **New: "T15d3", the codec** | `crates/inkfold-evp`, `crates/inkfold-spool` | The three frames; the counter that checks order, piece length and end, without input or output. It judges rows 1, 3, 4 and 5 of decision 8, and the order part of row 2. A record over the limits of row 5 is not an error of the codec: the counter hands out its ids with the mark "over the limits" and goes on counting its pieces, so that the vault can answer `Nack`. The fifth unanswered `Deliver` and rows 6 to 9 are T17b's. **It judges a frame by its first five bytes** (type and `len`), before the body is buffered; a test gives it the five bytes only. `edge_sig` is held for `serde` as `[[u8; 32]; 2]`, which gives the same 64 bytes, or gets a hand-written form; no crate is added for it. The writer's new comparison: `Error::BadRecord`, before a file is made, as for the sum of `lens`, with a test in each crate that pins the same number. Built after T14d (SCR-056), whose order fixes the vectors, and after T15d1, which brings `tests/incoming.rs`. T15d4's first half changes the same table `EDGE`; whichever merges second takes both changes over. Size S to M (*judgment*) |
| T15d2, planned | `crates/edge-spool` | The port over `inkfold-spool`, and the change to T15d1's loop below. Waits for T15d1 and the codec |
| T17b, planned | `inkfold-ingest` | The vault's side, decisions 5 to 8, and SCR-055's four records in work for each edge key |

**Effect on T15d1.** None on the card as built: its port stands for `Deliver` and its tests choose no byte. T15d2 then changes these things:
1. *deliver* gets a third way to end, "stopped, the connection can go on", beside "written" and "left unfinished". `body_sent` is called after it too;
2. a `Nack` for the record being written no longer ends the link: `Window::nack` is called, the port is told, and it stops at the next frame. `Window` needs no change for this; for the notice of SCR-043, duty 5, it gains one method (the amendment at decision 5);
3. the first read of the whole file becomes a step of its own in the port, before the writer is taken (SCR-055, decision 5, rule 1). A `Ping` never waits for it;
4. if that step fails, the link stays: `Window::nack(key, 0, now)`. Nothing was written, so `deliver` has no failure before its first byte any more;
5. the port gets a way to report a stopped spool that also works while no record is offered or going out; `serve` then returns an end of its own, and `edge-spool` exits. Tests: the stop is met in the listing, in the first read, between two pieces, and in a deletion; each time one connection ends and no second one is opened.

To write other frames between two pieces, the port would have to give the writing half back after each frame. That is allowed and not asked for; T15d2 decides.

T15d1's case for an early `Ack` stays. The two tests that T15d2 changes are in the table above.

## Effects elsewhere

- **SCR-036:** the sentence "For `Deliver` it is at most 72 MiB" is replaced. Decisions 2 to 7 and 13 are used as they are.
- **SCR-043:** one sentence is added to (6), see decision 4 and the proposed text. Decision 6 says what three words mean. The hint on "a long body" in the edge's duty 3 stays: SCR-055, rule 3, follows it.
- **SCR-044:** no byte changes. The writer's limit stays and gets the second one beside it. Its sentence that a refused second read closes the link is replaced by the stop.
- **SCR-038, T16b2 and T17a:** no change.
- **SCR-050 (accepted):** no rule changes. Its test 15 puts 75,497,472 into the sum of `lens`; those bytes must stand in `seipd`, or the new limit refuses the record first. The test as built on `86-t14c1-message-commit` makes its files without a header (`create_raw`) and does not meet the limit.
- **SCR-056 (accepted):** gives the order of the file, of `lens` and of the pieces.
- **SCR-051, Part 3 (accepted after this text):** its `Record` refuses the same second limit, so that the sender hears it early.
- **SCR-055 (accepted):** uses neither `0x07` nor `0x08`. Its rules on records in work, copies, late frames, `Ping` and `FRAME` are taken here as they stand. It points here for the memory and for the fifth unanswered `Deliver`.

## Proposed text for B5.3

1. `u32 len (≤ 72 MiB)` becomes `u32 len (≤ 1 MiB)`.
2. In `EdgeToVault`, `Deliver { record: SealedRecord }` and its comment become:

```rust
    Deliver { delivery_id: [u8; 16], account: Uuid, routing: Vec<u8>, seal_epoch: u32,
              lens: [u32; 4],                              // pkesk, envelope, seipd, previews
              edge_sig: [u8; 64] },
    DeliverPiece { bytes: Vec<u8> },
    DeliverStop,
```

3. SCR-036's text: `DeliverPiece` is `0x07` and `DeliverStop` `0x08`, `Deliver` is no longer reserved, and in place of the sentence on 72 MiB: "`len` is 103 to 65,543
   for `Deliver`, 3 to 65,540 for `DeliverPiece` and exactly 1 for `DeliverStop`. `lens` is its four numbers one after another, with no length in front."
4. After it. The time between two frames, the records in work, and the `Ping` stand in SCR-055's text for the same section and are not repeated:

> A record travels as one `Deliver` and then its parts, joined in the order of `lens`, in `DeliverPiece` frames. Each piece holds exactly the smaller of 65,536 bytes
> and what is left. The record is whole when all bytes that `lens` announces have arrived; without any, with its `Deliver`. `routing` is at most 65,418 bytes.
> `pkesk` and `envelope` together are at most 1,048,576 bytes, and the four parts together at most 75,497,472. The writer of a spool file refuses a record above
> either limit. The vault answers such a record with `Nack`.
>
> Between the first and the last frame of a record the edge sends no other `Deliver`. Any other frame may go there. While bytes are missing, the edge may end
> the record with `DeliverStop`. A piece or a stop without an incomplete record, a `Deliver` inside one, and a piece of another length close the connection.
> So does a fifth `Deliver` while four records of the link have no answer. The next frame of an unfinished record is its next piece or its stop: its 60 seconds count from the end of the record's last frame, and other frames do not restart them.
>
> The vault may send `Nack` at any time after the `Deliver` frame; it then drops the rest of the record, and the edge stops it. The vault sends `Ack` only for a whole
> record. Unless four records of the edge key are in work already, it reads a record whose id it has stored to the end and answers with `Ack`, before it asks for a mailbox or for room. It answers a stopped record with `Nack`, unless it has answered it. It keeps nothing of a record that is not whole. The edge closes the
> connection at an `Ack` for a record that it did not write whole, and deletes nothing.

5. In "Semantics", "at most 4 frames in flight" becomes "at most 4 records in flight. The first byte of a record's `Deliver` is the first byte of that frame, and its last byte is
   the last byte of the record's last frame".
6. In "Semantics", behind sentence (6) of SCR-043: "A record that the edge cannot read before its `Deliver` begins takes a step as after a `Nack`, and the link stays. If the spool has stopped, the edge ends the connection and opens none before the spool is open again; that is not a wait of `Backoff`."

## Invariants

- **INV-5** (parsers are bounded): each frame, the whole record, the time between its frames and the memory for one edge key have a limit.
- **INV-7** (logs): a refusal names its kind and never an id or a byte.
- **At-least-once delivery** stays: only an `Ack` for a whole, committed record removes it from the edge.
- INV-1: only ciphertext travels, as before.

## What this does not decide

How a delivery id is made (AF-09); what is inside the sealed parts and what `edge_sig` covers; whether the vault checks `edge_sig`, or that the ids beside the record equal those in `routing`
(SCR-047: nobody, yet); the codes of `Nack`, `retry_after_s` and what is final; the order inside the spool file (SCR-056); the start and the life of a link, with every time (SCR-055); one record per account; how long ids are kept; how long a commit may take. One that never ends keeps its place, and copies of it wait, until the vault's process starts again (SCR-043, duty 5, tells the operator).

## What the CTO is asked to rule

Ruled as recommended, 2026-12-29.

| # | Point | Recommendation | Confidence |
|---|---|---|---|
| 1 | One frame or pieces | Pieces, 65,536 bytes, exact length | High; medium-high for the size |
| 2 | `edge_sig` | 64 bytes, in `Deliver`; a later signature comes with a new `proto` | High |
| 3 | An end frame with a hash | None | Medium-high |
| 4 | `pkesk` + `envelope` ≤ 1 MiB, also in the spool's writer | Yes | Medium: the number is judgment |
| 5 | Other frames between pieces | Allowed, except `Deliver` | Medium-high |
| 6 | `DeliverStop`, answered by a `Nack`; a file that cannot be read steps as after a `Nack` | Yes; R8 reopened for T15d2 | Medium-high; the second half measured |
| 7 | Early `Nack`, never an early `Ack` | Yes; R7 changes for `Nack` in T15d2 | Medium-high; high for `Ack` |
| 8 | The order of the parts | SCR-056's | High |
| 9 | The deadline also between two frames of a record | Yes: `FRAME`, 60 s; other frames do not restart it | High |
| 10 | **A stopped spool** | Not as a `Nack`: the connection ends once, `edge-spool` reports it and exits, and the next start opens the spool before the link | High |

Nothing here is the CEO's: no money, account, licence or public step.

## Not checked

- The codec was not built. The model in `example.py` is not the codec, and does not cover the link or the store. The check walked the orders of events in a model of its own, before rows 6 and 7 of decision 8 were added. The delta check ran rows 6 and 7 in its own model, scaled to two and three places, without time.
- `window-run` uses the real `Window` and `Backoff`, but the link, the vault and the disk around them are a model: one speed, an attempt that takes 1 s, a vault that works in order. T15d1's `Link` was read, not run. How long a failing read of a real disk takes was not measured.
- That `[[u8; 32]; 2]` gives the same bytes was read in the crates by the check, not run.
- Memory is arithmetic, not a measurement. No speed was measured; 1 Mbit/s is the slow line of SCR-043's runs.
- The three redesigns were searched, not read whole. SCR-051 Part 3 was read as a draft.
- No envelope of a real message was measured against 1 MiB.

## Row for `docs/company/decisions.md`

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | SCR-054 accepted: a record goes to the vault as one `Deliver` frame with its small fields, signature and lengths, and then in pieces of 65,536 bytes. `DeliverStop` ends one early. No frame is above 1 MiB. `pkesk` and `envelope` together are at most 1 MiB, in the spool's writer too. The vault may refuse at once and acknowledges only a whole, committed record. A fifth record without an answer on one link closes it. A file that cannot be read steps as after a `Nack`, and the link stays. If the spool has stopped, `edge-spool` reports it and exits. | CTO, under the CEO's delegation | One frame of 72 MiB does not fit the vault's memory budget (AF-03), and a damaged file or a full mailbox would cost the link or the whole transfer. | One frame, held or streamed; an end frame with a hash; an early `Ack`. | 1 MiB and 65,536 are judgment. No text bounds a commit. Protected part (EVP semantics). Not reviewed by a cryptographer. |
