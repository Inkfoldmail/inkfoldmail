# SCR-056: The order inside a spool file

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29**, after an independent check of the whole text (Opus 5.6), a delta read by the same checker, and the CTO's own read of the whole text. Not reviewed by a cryptographer
- Date: 2026-12-29
- Author: an agent (Opus 5.6), for the CTO
- Spec sections changed: B5.3, "Spool file" (the path line, `VspHeader`, and SCR-044's text for them); B5.2 step 3, one added sentence
- Protected parts touched: B0.9, "the spool write order and EVP semantics (B5.3)", and "the sealing format (B5.2)" by one sentence on `content_sha256`. The write order (`tmp`, sync, rename, sync), the EVP semantics, every sealed byte and B7 stay
- Human review needed: the CTO under the CEO's delegation, after a check of the whole text. The trailer is a hash and the file carries a signature: **not reviewed by a cryptographer**; the review of B6.9 stays owed before real mail
- Sources, accepted: B1.2, B1.3, B5.1, B5.2, B5.3; SCR-036, SCR-038, SCR-042, SCR-044, SCR-047, SCR-050 (it travels in T14c1's pull request), SCR-051 Parts 1 and 2 (in that of T15e's first part), SCR-052 (in T05c's); the CTO's rulings of 2026-12-29 on SCR-051, SCR-052, SCR-054 and this request; the independent check of this request, 2026-12-29 ("the check"). Drafts when this was written, not authority: SCR-051 Part 3, SCR-054 (accepted since), ADR-019, `spec/crypto.md`, the open points of cards T05 and T12

*Measured* was run for this request, *worked out* is a sum, *recalled* is memory, *judgment* is opinion.

## Summary

The file becomes `header | pkesk | envelope | seipd | previews | edge_sig | trailer`. Two things move: `edge_sig` leaves the header and stands behind the parts, and `envelope` stands before `seipd`.

- The edge learns the signature last (B5.2 step 7), so today every sealed record is written or made twice (SCR-044, decision 6). Afterwards it is written once, front to back.
- The vault's store takes `pkesk` and `envelope` as values before it reads the body (SCR-038, decision 5). Afterwards they arrive first.

`ver` stays 1. Every size limit of SCR-044 stays the same number. **The direction holds, under two conditions**: `content_sha256` is never computed from sealed or padded bytes (decision 2), and `pkesk` is handed out before the body, which card T05c builds (decision 3).

## The decisions

### 1. The order

> `"VSP1" | u16 hdr_len | hdr | pkesk | envelope | seipd | previews | edge_sig | blake3`

`lens` stays in the header and follows the file: `pkesk`, `envelope`, `seipd`, `previews`. The link (`Deliver`, SCR-054) and the socket (`Record`, SCR-051 Part 3) name their lengths and join their parts in this same order. This is about the four parts. `edge_sig` is last in the file and on the socket, and in the first frame on the link (SCR-054).

*Why one order everywhere:* the spool treats the parts as opaque joined bytes and checks only their sum. **Two lengths swapped between crates pass the spool, and the trailer, unseen.** Only tests with four different lengths find it (tests 1 and 9).

*Confidence:* high.

### 2. Every byte of the envelope is known before the body is sealed

B5.2 step 3 lists the fields. When each is known (*worked out*):

| Field | Known after |
|---|---|
| `mail_from`, `rcpt_to`, `ip_/24` | the SMTP commands |
| `from`, `to`, `cc`, `subject`, `date`, `message_id`, `in_reply_to`, `references` | the header block |
| `snippet`, `attachments` with their sizes | one whole read: the text may stand behind an attachment, and the last size ends with the message |
| `auth_summary`, `spam_score` | the sender checks and the classifier, which also need the whole message |
| `content_sha256` | one whole read of `M`, **if it covers `M` or a part of it** |
| `size_bucket`, in the associated data (`routing`) | the length of `M` and SCR-052's table |
| `mailbox_hint`, in `routing` | the classifier and the account's threshold, so after the whole message |
| `v`, `account_uuid`, `delivery_id`, `received_hour`, in `routing`; `seal_epoch` | before the message is read a second time |

`routing` is the envelope's associated data, so all of it is fixed before the envelope is sealed. `seal_epoch` is written before the signature is asked for. If the epoch changes in between, `edge-keyd` refuses (SCR-051, section 8, line 5), the message is abandoned and gets no `250`.

- **Condition.** What `content_sha256` covers is open (`spec/crypto.md`, O-15: "before or after padding"). After padding it cannot be known in time: SCR-052 draws a random pad while the body is written. So this request fixes one half: **it is computed from the message before padding and encryption.** Whether the results header is part of it stays with O-15 and O-16.
  The vault learns nothing from this: the hash stays inside the sealed envelope and has a fixed length. One thing is given up (*judgment*, not reviewed by a cryptographer). Whoever can open the envelope can test a guess of the whole message, also after its body was shredded; a hash over the random pad would not allow that. They already read the subject and the snippet there. So `content_sha256` never leaves the envelope. In return two copies can be compared: the pad is fresh for each account, so a hash over it would never be equal for two copies, and SCR-042 names comparing it as an idea against duplicates (option 5 there).
- **No new read of the message by itself.** The old order already needed the *length* of the envelope in `lens` before the first byte of the file, so every field but the value of `content_sha256` was needed as early.
- **When that hash can run.** Step 1 puts the results header in front, and T12 (OP-9) wants forged result fields removed. `M` is therefore fixed only after the checks, and SHA-256 cannot take a prefix later. The hash runs in the first whole read after the checks. If the guard has read the message before that, it costs one more read of the staging.
- **Where the plaintext stands (INV-1).** Only in memory. The first read is there in every option of T12, OP-7: in memory (A), staged encrypted and brought back (B), in pieces (C, D). ADR-019, point 1, and the staging format (O-26) are **not accepted**. This request needs one whole read before sealing and does not choose how.

*Confidence:* high for the fields, given the condition. *What would change it:* a new envelope field that depends on `seipd`.

### 3. `pkesk` must come out before the body

*Observed*, `inkfold-pgp` on `main`: `seal_message` "Writes the encrypted body to `seipd` and returns the session-key packets". The bytes of `pkesk` are finished before the first byte of the body, but the caller gets them after the last one. **With that interface neither the old nor the new order can be written in one pass.**

**The caller has the whole `pkesk` before the first byte of `seipd` is written.** No byte of the sealed message changes, so SCR-052 stays as accepted.

What is held between the two steps contains the session key. It is used up by the second step (taken by value, so one key seals one body), shows nothing in `Debug`, gives the key to nobody, and is wiped when it is dropped.

*Observed:* card T05c already has all of this, in its deliverable 2 and its test P: `seal_message` returns a `PreparedBody`, `pkesk()` lends the packets, and `write_body(self, …)` seals. If the second step fails, `pkesk` is thrown away with what was written.

### 4. The lengths are told in advance

The header needs all four lengths first. `pkesk` and `envelope` are whole by then, and `previews` is 1,536 bytes for each device (B5.2 step 6).

**`seipd`, with SCR-052:** exactly the size `T` of the smallest bucket that holds the message, one of eight numbers. *Check* (`example.py`, all eight): 58 + inner + 16 × ceil(inner ÷ 65,536) = `T`, with SCR-052's inner(`T`) = `T` − 58 − 16 × ceil((`T` − 58) ÷ 65,552).

**`seipd`, as `main` seals until T05c is merged, without padding.** For the record only; no card builds on it. For a message of `n` bytes:

> p(b) = b + ⌊b ÷ 65,536⌋ + k, where k is 1, 2 or 5 if b mod 65,536 is below 192, below 8,384, or larger
> inner = 1 + p(6 + n); c = max(1, ceil(inner ÷ 65,536)); length = 1 + p(36 + inner + 16c + 16)

*Measured* against the merged code at 1,255 lengths from 0 to 4 MiB: wrong at none. 0 gives 78, 4,096 gives 4,176. *Worked out* only: 50,000,000 gives 50,013,803.

**If a length was wrong,** nothing is stored: the spool refuses a piece beyond the sum, and refuses the end while bytes are missing (`BadRecord`; merged, unchanged). The session also compares the bytes of `seipd` alone with what it announced, because the spool sees only the sum.

### 5. What depends on the old order

| Text | Effect |
|---|---|
| What `edge_sig` covers (B5.2 step 7; O-13 open) | None. The hash input stays `LP(pkesk) ‖ LP(seipd) ‖ LP(envelope) ‖ LP(routing) ‖ epoch`. **It is no longer the file's order**: whoever hashes in one pass over the file keeps `envelope` until `seipd` has passed. The edge has it in memory anyway; the vault holds it as a value, at most 1 MiB by SCR-054. A session then holds up to 458,776 (SCR-051 Part 3) + 1,048,576 = 1,507,352 bytes, a little above the 1.5 MB of B1.3 (*worked out*). That budget is for all sessions together, and the old order held the envelope too; until SCR-054's bound is in the writer, the envelope has no limit of its own. Whichever way O-13 and O-14 go, the signature stays the last value known |
| The trailer (SCR-044, decision 3) | Still every byte before it, so now `edge_sig` behind the parts too |
| The second, hashed read (SCR-044, decision 5) | It hashes the header as checked, the parts as read again, then `edge_sig` as checked, before it lets the last byte go. The same protection |
| SCR-042 | None. The file is still only appended to, so "A file that was not synced keeps any prefix" stays true. An unfinished file is in `tmp` and is removed at a start |
| SCR-050 | None. It counts files and syncs, not what is inside. *Measured:* its tests pass on the new format |
| SCR-047 | None. `routing` stays in the header |
| `Deliver`, with `edge_sig` in its first frame (SCR-054) | No conflict: the edge reads the whole file once before it sends, so it has the signature. **It closes one door:** SCR-044 names as "an option for a later change" to drop that first read. Then the signature would have to travel last on the link as well |
| `previews` | Still behind the body, so SCR-054's rule stays: the store gets the last byte only when the whole record is in |
| A later, longer signature (B6.5, ML-DSA) | A new `ver`, as before |

*What the signature shows* (judgment, not reviewed by a cryptographer). It covers the same bytes as before, each part with its own length in front and at its own place. So bytes moved from one of `pkesk`, `envelope`, `seipd` and `routing` to another, or two of them exchanged, do not verify. `previews` are not covered, as before, but bytes cannot move between them and a covered part. No accepted text has the vault check the signature when a record arrives. The first check is the weekly `fsck` ("edge signatures", B5.5) or the client, and by then the `Ack` has removed the copy on the edge. The trailer is computed over whatever was written, so it does not show a mistake in the order. Tests 9 and 11 are the guard.

### 6. Sizes, and `ver`

- The fixed fields of the header take 1 + 16 + 16 + 4 + 16 = **53** bytes (117 before).
- **`routing` stays at most 65,418 bytes, now as a comparison in the writer.** Before, it followed from `hdr_len`, which would now allow 65,482. The frames of SCR-051 and SCR-054 stop at 65,418, so a longer one would get its `250` and never travel. Like the 72 MiB, it binds the writer only. Real records have 39 bytes (SCR-047).
- So these stay: smallest file 155 bytes, largest 75,563,045. The reader's budget of 75,563,007 stays enough (75,562,943 is the new most).
- **`ver` stays 1.** `edge-spool` has an empty `main`, no binary stores mail, and no file exists. This holds only if the change merges **before any binary can store a record**. The guard: `xtask/layers.txt` has no line that lets a binary use `inkfold-spool`, so `cargo xtask check-layers` refuses one today. **No pull request adds such a line before T14d is on `main`.** The reviewer of the first one that does checks this. Once a binary has stored a record, this change needs `ver` 2 and a rule for waiting files (B7). An old test file read by the new code is refused as damaged and kept.

### 7. What a reader refuses, in this order

SCR-044's table with three numbers changed. Everything but the third line is reported as damage; nothing is deleted.

1. Shorter than 7 bytes.
2. A wrong magic.
3. Another `ver`: unknown version, whatever `hdr_len` says.
4. `hdr_len` below **53**.
5. Shorter than 4 + 2 + `hdr_len` + **64** + 32 bytes.
6. Ids that are not those of the name.
7. A length that is not 4 + 2 + `hdr_len` + the sum of `lens` + **64** + 32.
8. A wrong trailer.

`edge_sig` is read after the parts and before the trailer. The spool does not verify it, as today. The budget is charged as today: the header, then each piece; `edge_sig` and the trailer have a fixed size and are not charged.

## The alternatives

`S` is the size of a sealed record, at most 75,497,472 bytes.

| Option | Solves | Cost |
|---|---|---|
| **(a) This order (recommended)** | Both | A protected format changes. 38 lines of source added, 18 removed. Each record is written once. `content_sha256` must be known before the body; that can cost one more read of the staging (decision 2) |
| (b) Only `edge_sig` moves; the store reads the envelope after the body | Both | The format changes anyway. SCR-038 (accepted) and T16b2 change too |
| (c) **No format change:** the signature is written last into its place in the header, and the store reads the envelope after the body | Both | A write in the middle of a file: new operations in the store and in its fake. The trailer hashes the header first, so the file is read back once (S written, S read). SCR-042's "any prefix" is no longer true, and T14 bans rewriting a file that has begun. A lost late write leaves an empty signature under a right trailer. SCR-038 changes |
| (d) Seal twice, with the same session key and salt | The signature | A cryptographic decision: reusing random values must be shown to give the same bytes. The work twice |
| (e) A first copy elsewhere, then the spool file | The signature | S written twice, up to 25 × 75,497,472 bytes (1.9 GB, *worked out*) outside the byte limit for 25 sessions, and a rule to clean up |
| (f) The edge reorders on the link only (SCR-054, 7 (b)) | The envelope | Up to 1 MiB more held, and the envelope sent is not the one that the second hash covers |
| (g) `envelope`, then `pkesk`, `seipd`: the OpenPGP message in one stretch | Both | None against (a), and no gain once `pkesk` is handed out first. Taste |

*Confidence in (a):* high. *What would change it:* a binary that already stores mail, or a refusal of the condition in decision 2. If this request fails, the ruling already names the fallback for the envelope: SCR-054, 7 (a), by an amendment of SCR-038.

## The layout

`R`, `P`, `E`, `S`, `V` are the lengths of `routing`, `pkesk`, `envelope`, `seipd`, `previews`.

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | magic, `56 53 50 31` |
| 4 | 2 | `hdr_len` = 53 + R |
| 6 | 1 | `ver` |
| 7 | 16 | `delivery_id` |
| 23 | 16 | `account` |
| 39 | R | `routing` |
| 39 + R | 4 | `seal_epoch` |
| 43 + R | 16 | `lens`: P, E, S, V, four bytes each |
| 59 + R | P | `pkesk` |
| 59 + R + P | E | `envelope` |
| 59 + R + P + E | S | `seipd` |
| 59 + R + P + E + S | V | `previews` |
| 59 + R + P + E + S + V | 64 | `edge_sig` |
| 123 + R + P + E + S + V | 32 | trailer |

## Example files

Made-up values, those of SCR-044. The trailers were computed by `example.py`, which has BLAKE3 written from its algorithm and first reproduces both of SCR-044's trailers. The changed crate, with the crate `blake3`, writes the same bytes.

All three begin with these 39 bytes:

```
56 53 50 31  <hdr_len>  01
00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f      delivery_id
a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af      account
```

**File 1**, 172 bytes, `hdr_len` `00 3a` (58):

| Offset | Bytes | Field |
|---|---|---|
| 39 | `c1 c2 c3 c4 c5` | `routing` |
| 44 | `01 02 03 04` | `seal_epoch` |
| 48 | `00 00 00 03` `00 00 00 04` `00 00 00 05` `00 00 00 00` | `lens` |
| 64 | `11 12 13` | `pkesk` |
| 67 | `31 32 33 34` | `envelope` |
| 71 | `21 22 23 24 25` | `seipd` |
| 76 | `55`, 64 times | `edge_sig` |
| 140 | `03 a2 2e 15 31 ff ab d0 47 d3 5c 44 05 12 74 a2 4c d7 b7 71 37 03 b9 ef d0 f7 9d c6 be c0 d0 7d` | trailer |

**File 2**, 155 bytes, `hdr_len` `00 35` (53), `routing` and all parts empty:

| Offset | Bytes | Field |
|---|---|---|
| 39 | `01 02 03 04` | `seal_epoch` |
| 43 | `00`, 16 times | `lens` |
| 59 | `55`, 64 times | `edge_sig` |
| 123 | `e8 d9 2f 16 ad 4f 0d 32 b0 f0 38 30 5c 2d 12 10 3d 60 94 8d c8 95 6d 0d 60 fe 36 ce 8c 5f 64 31` | trailer |

**File 3, new**, 174 bytes: file 1 with `previews` = `41 42`. Without it no example shows that `edge_sig` stands behind the previews. It differs from file 1 in byte 63 (`02`), in `41 42` at offset 76, `edge_sig` at 78, and the trailer at 142:
`b7 e7 ca 2d 9a 06 b2 47 ff ee 77 2f 1e 34 9f a8 62 b4 25 0b ad ce 95 db 8d 8f bf 96 8a 20 a8 93`

## The change in the code, tried

*Measured* in a copy of branch `86-t14c1-message-commit` at `29bb8cd`; the patch is `change.patch` beside this file; it does not carry the nine seeds, which are in `tree/`. **The patch applies to `29bb8cd`, and that branch still moves.** At `7bbe88b` and at `a5fdb33` one hunk in `src/tests/message.rs` has to be made by hand: in `inv_5_a_message_has_1_to_100_records`, `finish()` becomes `finish(&[0x55; 64])`. Whoever builds T14d compares every hunk with `main` as it then is.

| | Lines added / removed |
|---|---|
| `src/format.rs` | 23 / 11 |
| `src/record.rs` | 15 / 7 |
| `fuzz/fuzz_targets/spool_file.rs` | 3 / 2 |
| Tests (`src/tests/format.rs`, `src/tests/message.rs`, `tests/real_files.rs`) | 127 / 81 |
| Fuzz seeds | 9 files made again |

- `VspHeader` loses `edge_sig`; `RecordWriter::finish` takes it; `Record::edge_sig` gives it back after the check. For the fuzz target the hidden `Checked` gains `edge_sig` too. The store, the list, the commit and the fake file system do not change.
- 88 unit tests and 5 on real files pass before and after; clippy is clean. The check got the same, and 89 and 5 at `7bbe88b`. The fuzz target builds, and its nine seeds for this format run without a failure.
- **No test is dropped or weaker.** 14 assertion lines (and some values in tables) change a number or an offset, because the bytes moved: file 1's parts begin at 64, not 128; `hdr_len` 116, 121 and 123 become 52, 57 and 59; budgets are 64 smaller; and the count of reads moves with `edge_sig`. New: file 3, the signature read back, and any signature in the property test. The bound of 65,418 keeps its test, which fails if the new comparison is taken out (*measured*).

**The card:** a new part of T14, **T14d**, after T14c1 merges, and before T15d2, T15d3, the second part of T15e, T12c4, the listener in `edge-spool` (no card owns it yet), and any line in `xtask/layers.txt` that lets a binary use `inkfold-spool`. Its text is written: `T14d.md` beside this file. Size S (*judgment*). SCR-054's bound on `pkesk` + `envelope` stays in SCR-054's own card.

## Tests the card must carry

1. Files 1, 2 and 3, written and read, as literals; the signature read back.
2. Each line of decision 7 alone, behind a right trailer: `hdr_len` 1, 52, one too small, one too large, 65,535; `lens` one too small and one too large.
3. Every cut of file 1 is damaged, and so is one byte more. Every byte changed to every other value is refused.
4. `routing` of 65,418 is taken and 65,419 refused before a file is made. The parts at 75,497,472 and one more, as today.
5. The end asked for with bytes missing, and a piece too much: nothing is stored.
6. Between the check and the sending read: a changed or cut part is refused and its last piece stays back; a changed header, `edge_sig` or trailer alters nothing that is sent.
7. The crash test at every operation, the write of the signature included.
8. Any record with any signature comes back as written (property test, and the fuzz target with new seeds).

For other cards:

9. T15d3, the second part of T15e, and T12c4: a record with **four different lengths** arrives with each part in its own field.
10. T05c: `pkesk` is in the caller's hands before the first byte of the body (its test P).
11. T12c4: `content_sha256` in the opened envelope is the hash of the opened message, over what O-15 fixes; the announced length of `seipd` is the written one.

## Proposed text for B5.3

The path line:

> `/var/spool/inkfoldmail/{tmp,ready}/<delivery_id>-<account>.vsp` = `"VSP1" | u16 hdr_len | hdr | pkesk | envelope | seipd | previews | edge_sig | blake3`

In `VspHeader`, the line `edge_sig: [u8; 64],` goes, and the last comment becomes `// pkesk, envelope, seipd, previews, in file order`.

In SCR-044's text, these sentences are replaced:

| Now | Then |
|---|---|
| "the other fields take 117 bytes, and `routing` is the rest of `hdr_len`." | "the other fields take 53 bytes, and `routing` is the rest of `hdr_len`. A record whose `routing` is longer than 65,418 bytes is not stored." |
| "The header is complete before the first byte of the file is written." | "The header is complete before the first byte of the file is written, so the lengths of all parts are known before the body is sealed. `edge_sig` is 64 bytes and follows the last part, because it covers the parts. The file is written once, from front to back." |
| "A `hdr_len` below 117 is refused. A file shorter than 4 + 2 + `hdr_len` + 32 bytes is refused, before the header is read." | "A `hdr_len` below 53 is refused. A file shorter than 4 + 2 + `hdr_len` + 64 + 32 bytes is refused, before the header is read." |
| "4 + 2 + `hdr_len` + the sum of `lens` + 32 bytes" | "4 + 2 + `hdr_len` + the sum of `lens` + 64 + 32 bytes" |
| "The limit of 72 MiB binds the writer only." | "The limits of 72 MiB and of 65,418 bytes bind the writer only." |
| "the magic, `hdr_len` and the header as they were checked, and then the parts as they are read again." | "the magic, `hdr_len` and the header as they were checked, then the parts as they are read again, and then `edge_sig` as it was checked." |
| "The header and the trailer are not read again, and a change to them" | "The header, `edge_sig` and the trailer are not read again, and a change to them" |

In B5.2 step 3, behind the layout of the plaintext: "`content_sha256` is computed from the message before padding and encryption."

This sentence adds to the sealing format, also a part that B0.9 protects.

## Effects elsewhere

- **SCR-044:** decisions 1, 5, 6 and 7, the layout and the examples are replaced where this text differs. The cost named in decision 6, "every record is written or made twice", ends.
- **SCR-051, Part 3 (a draft that waits for this request):** the pieces follow the new order; `Record` has `pkesk_len`, `envelope_len`, `seipd_len`, `previews_len`; `EdgeSig` last then matches the file, and the spool writes each record once. Its example: the lengths `03 04 05 00`, the piece `00 00 00 0e` `22` `0c` `11 12 13 31 32 33 34 21 22 23 24 25`. Its sentence "Until SCR-056 is accepted the spool's half cannot be built" then ends. Parts 1 and 2, accepted, do not change.
- **SCR-054 (a draft when this was written; accepted since with these changes):** decision 2 (the order of parts and of the four lengths) and the structure in its text change. In its decision 7 only the part "One thing the CTO must settle with T16b2" with its three options falls away, and so does row 8 of its table "What the CTO is asked to rule". The rest stays: the last byte is held back, `Ack` comes only after the durable commit, a partial record leaves nothing, and a record is sent again from its first byte. Its frame lengths and types stay. E1: the lengths `03 04 05 00`, the piece `0c 11 12 13 31 32 33 34 21 22 23 24 25`. E3: the lengths `03 04 fe ff 07 00`, the first piece begins `11 11 11 31 31 31 31 21`, the last is five times `21`.
- **SCR-038 and T16b2:** no change; the input stays as accepted.
- **SCR-052:** no change. **T05c:** none either; it has the duty of decision 3.
- **`spec/SPEC.md`, Appendix F, M-5:** "The order of `lens` is fixed." It stays true, with the new order.
- **B5.2, `struct SealedRecord`:** it lists `pkesk`, `seipd`, `envelope`, and stays. It names the fields of a record and not their order in a file.
- **`plan/status/T14b.md`, "For T12c", 1 and 5** ("holds `lens` and `edge_sig`"; "The header (123 bytes and `routing`) and the trailer (32 bytes)"): out of date. Now 59 bytes and `routing`, then 64 and 32. T14d's handoff says so.
- **`plan/tasks/T14.md`, OP-21,** "**Ruled by the CTO on 2026-12-29: the header stays first**": the header stays first, and `edge_sig` leaves it.
- **`docs/company/decisions.md`, the row of SCR-044** ("117 fixed bytes"): replaced in part by the new row.
- **T14, OP-14, and T12, OP-28:** no place is needed any more for a sealed record that waits. The staging of the message stays open.

## What this does not decide

The bytes under `edge_sig` (O-13) and re-wrapping (O-14); what of `M` the content hash covers (O-15, O-16); the type of any envelope field; the staging (O-26) and the guard (T12, OP-7); whether the vault checks the signature; the bound on `pkesk` + `envelope` (SCR-054). What `content_sha256` in a readable envelope gives away after the body is shredded: the review of B6.9 should look at it under "what shredding achieves" (decision 2).

## Not checked

- No cryptographer has read this.
- Nothing was run on Linux, and no power was cut. The crash test is the model in memory.
- No long fuzzing: 20 seconds without coverage feedback, which shows little.
- The new use of `seal_message` was not built. That the whole path runs in one pass is read from the code, from accepted texts and from drafts.
- Options (c), (d) and (e) were not built.

## The row in `docs/company/decisions.md`

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | SCR-056 accepted: the order inside a spool file is header, `pkesk`, `envelope`, `seipd`, `previews`, `edge_sig`, trailer. It replaces that part of SCR-044. The fixed header fields take 53 bytes; `routing` stays at most 65,418 bytes, now checked by the writer; all file sizes stay; `ver` stays 1, because no binary stores mail yet. The four parts have this same order in `lens`, on the link and on the socket. `edge_sig` comes behind the parts in the file and on the socket; on the link it stays in the `Deliver` frame, in front of them. `content_sha256` is computed before padding and encryption. T05c hands out `pkesk` before the body. Built by T14d. No line in `xtask/layers.txt` lets a binary use `inkfold-spool` before that. | CTO, under the CEO's delegation | The edge knows the signature last, and the vault's store needs the small parts before the body. Protected parts (the spool file of B5.3; one sentence in the sealing format). Not reviewed by a cryptographer. | A signature written late into the header; sealing twice; a second copy of each record; a store that reads the envelope after the body. | The first whole read before sending can no longer be dropped without moving the signature on the link too. |
