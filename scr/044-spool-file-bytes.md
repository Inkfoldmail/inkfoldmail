# SCR-044: The bytes of a spool file, and its name

- Status: accepted by the CTO under the CEO's delegation on 2026-12-29, after two Fable 5.2 checks (the first text, with both
  example files and trailers computed again by the check; then the corrected text, where the check compared the example
  bytes and did not compute the trailers again) and the CTO's read of the whole text. The nine fixes that followed the
  second check (D1 to D9) were applied in the check's own words where it gave any (the nine quoted texts; one replacing phrase is the CTO's and two short clauses of D8 are the drafter's). They were read by the CTO at acceptance, and independently
  in the review of pull request 32. Protected parts: the spool file of B5.3, and B7 (B0.9). The trailer uses a hash: **not reviewed by a
  cryptographer**, and the review of B6.9 stays owed before real mail. Still owed: the crate `blake3` has no G3 check yet.
  `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: CTO (Fable 5.2), drafted by an agent (Opus 5.6)
- Spec sections changed: B5.3, "Spool file"; B7, two added sentences
- Protected parts touched: B0.9, "the spool write order and EVP semantics (B5.3)" and "protocol compatibility rules (B7)".
  The write order and EVP stay as they are; this fixes the file that the write order writes, and adds the spool file to
  the version rule of B7
- Human review needed: the CTO accepts it under the CEO's delegation (`CLAUDE.md`, the SCR rule), after a Fable 5.2 check.
  The trailer uses a hash, so the review of B6.9 stays owed before real mail. **Not reviewed by a cryptographer**
- Sources: task card T14, OP-6, OP-7, OP-8, OP-13, OP-14 and OP-18 to OP-22; SCR-007 (Change 2); SCR-032; SCR-036
  (decisions 1, 2 and 4 to 8, and "Should the spool file header follow?"); SCR-037 part 1, group E, and part 2, group H;
  SCR-042 (changes 1 to 3; "Still open for the cards", point 4); the code of T14a on `main` at `169bf53`; `spec/crypto.md`
  (draft), O-38; findings AF-02 and AF-03; ADR-019 (proposed), points 1 and 2; the draft of card T17 (branch
  `37-card-t17`, which is local and not on the remote), OP-13; the draft of card T12 (branch `61-card-t12bc`), which splits
  T12c; the Fable 5.2 check of this request, 2026-12-29, and the CTO's rulings on it

## Summary

B5.3 names the parts of a spool file, and two engineers who read it would write different bytes. This request fixes the
header, the trailer and the file name. It says what a reader refuses, and that no refusal deletes a file. It also
settles four places where the texts disagree with each other or are silent and the bytes depend on it.

*Judgment* marks an opinion. *Worked out* marks a sum from quoted numbers, which is shown. *Recalled* marks memory.
*Observed* marks what was read in a source.

## The problem

B5.3 says:

> `/var/spool/inkfoldmail/{tmp,ready,inflight}/<delivery_id>-<account>.vsp` = `"VSP1" | u16 hdr_len | hdr | pkesk | seipd | envelope | previews | blake3`

```rust
struct VspHeader {
    ver: u8,
    delivery_id: [u8; 16],
    account: Uuid,
    routing: Vec<u8>,
    edge_sig: [u8; 64],
    seal_epoch: u32,
    lens: [u32; 4],        // pkesk, seipd, envelope, previews, in file order
}
```

| Missing or in conflict | Decision |
|---|---|
| The byte order of `hdr_len`, and what it counts | 1 |
| How each field becomes bytes, and where `routing` ends | 1 |
| The value of `ver`, and what a reader does with another one. B7: "Envelope and routing decoders reject unknown versions." It does not name the spool file | 2 |
| The trailer: its input, its length, and whether it has a key. The word `blake3` in the layout above is the only sentence that names BLAKE3 for it | 3 |
| The text form of the two ids in the name | 4 |
| What happens to a file that is refused | 5 |
| B5.2 marks `seipd` as "// streamed", but `lens` and `edge_sig` stand before it and depend on it | 6 |
| `lens` allows 4,294,967,295 bytes for each part, and an EVP frame is "≤ 72 MiB" | 7 |
| The path still shows `inflight`, which SCR-042 removed | 8 |

SCR-036 recommended "`hdr_len` is big-endian." and that sentence was not accepted. This request takes it up.

## The decisions

All are recommendations until this request is accepted. The CTO's rulings of 2026-12-29 on the check are worked in.

### 1. The header is fixed fields in the order of the structure

**`hdr_len` is a big-endian `u16` and counts the header only: not the magic, not itself. The fields follow one another
in the order of `VspHeader` with nothing between them. Integers are big-endian at their width. `delivery_id` and
`edge_sig` are their bytes, and `account` is 16 bytes in the order in which the text form shows them. `routing` has no
length of its own: it is what `hdr_len` leaves.**

*Worked out:* the other fields take 1 + 16 + 16 + 64 + 4 + 16 = 117 bytes. So `routing` has `hdr_len` − 117 bytes, a
version 1 file with a `hdr_len` below 117 is refused, and `routing` has at most 65,535 − 117 = 65,418 bytes. No accepted text gives a smaller bound.

*Why big-endian:* SCR-036, decision 1, has it for `len`, and SCR-007, Change 2, for the integers of signed bytes. The 16
bytes of the account are those of SCR-036, decision 6.

| Reading | For an engineer | For a later version |
|---|---|---|
| **(a) Fixed fields, `routing` by subtraction (recommended)** | About as many lines as there are fields. One value has one form, so there is nothing to compare | A second field without a fixed size needs a length, and so a new `ver`. Any new field needs one anyway |
| (b) As (a), with a `u16` length before `routing` | One more check: two lengths can disagree | The same |
| (c) The rule of SCR-036, decision 5 (postcard's numbers) | A number can be written in several lengths, so the reader must refuse the longer ones (its decision 7). B5.3 says "Postcard frames" for EVP and not for this file, and B4 does not give `postcard` to `inkfold-spool` | The same |
| (d) `LP` before every field, as SCR-007, Change 2, has it for a nested structure | Eight bytes for each field, and a width to check for each | The same: Change 2 refuses bytes left over |

*Judgment*, high confidence. What would change it: a second field of variable length before the first release.

### 2. `ver` is 1, and it stands at the same place for ever

**`ver` is `0x01`. The magic, `hdr_len` and `ver` keep their place and form in every version, so `ver` is always the
seventh byte. A reader takes the magic first, then `ver`, and only then judges `hdr_len` or any other
field. It refuses any other value. The request that brings a new value says how the files of the version before it that
still wait are read.**

- *The value.* No text gives it. B5.2 has "`ver 0x01`" for the envelope and "`v: 1`" for the routing record. *Judgment*: the
  same here.
- *Two readings of the version.* The magic ends in "1" too. B0.7: "The format magics `"VE"` and `"VSP1"` are arbitrary
  and stay." So the magic is no version, and only `ver` changes.
- *Not taken:* to read on past an unknown `ver`. The reader would guess at fields.
- *Cost.* A record can wait across an update. After an update that is taken back, the older program meets newer files.
  It keeps them and does not deliver them until the newer program runs again. A damaged seventh byte is reported as
  an unknown version, not as damage; the file is kept either way.

### 3. The trailer is plain BLAKE3 over everything before it

**The trailer is the last 32 bytes of the file: the BLAKE3 hash, without a key and without a context string, of every
byte before it, from the first byte of the magic to the last byte of `previews`.**

- *Plain or keyed.* The sentence says `blake3` and no more. Where the spec means a keyed use it says so: B5.2 step 7 has
  "a BLAKE3 hash keyed with `derive_key("inkfoldmail/v1/edge-seal")`". The smallest reading is plain (*judgment*).
- *The length.* **No sentence gives it.** 32 bytes is the length of a hash in the crate `blake3` (*observed* in the
  source of version 1.8.9, `OUT_LEN`; that is the copy found on this machine, and gate G3 has chosen no version). *Judgment*: take it whole. A shorter one saves a few bytes and needs a reason.
- *The input.* Every byte before it, so that any changed byte shows.

**What it proves.** It finds damage: a cut file, a changed byte, a part that is missing. **It does not prove who wrote the
file.** Whoever can write to the spool can compute it. The edge seal (B5.2 step 7) is what shows origin. It covers
`pkesk`, `seipd`, `envelope`, `routing` and the epoch, and nothing else in the file; nothing here checks it.

**The trailer is never used as an id or to find equal content.** B9 marks "BLAKE3 deduplication" as AVOID.

| Reading | For an engineer | For a later version |
|---|---|---|
| **(a) Plain, over all bytes before it (recommended)** | One hash, fed as the bytes pass. No key, no label | A keyed trailer would be a new `ver` |
| (b) Plain, over the four parts only | The same work. A changed byte in the header goes unseen, `routing` and `edge_sig` included | The same |
| (c) With a key, or `derive_key` and a label | B6.2: "`inkfold-crypto` holds the only registry of labels." So a new label, or a key to make, keep and rotate, and the review of B6.9. SCR-037 names this as what would reopen its line for `blake3` | A key that is lost makes waiting mail unreadable |

*Judgment*, medium confidence. What would change it: a wish that the trailer resist somebody who can write the spool.

### 4. The name

**The name is the 16 bytes of `delivery_id` as 32 lower-case hexadecimal digits, a hyphen, the account in lower-case
hexadecimal in the 8-4-4-4-12 form with hyphens, and `.vsp`. No other text is the name of a record.**

*Worked out:* 32 + 1 + 36 + 4 = 73 characters.

- *Why.* SCR-032, accepted for the blob files on the vault, has the same two forms. SCR-042, "Still open", point 4, asks for
  "one text form of the name", because on a file system that ignores case two spellings are one file.

| Reading | For an engineer | For a later version |
|---|---|---|
| **(a) As above (recommended)** | One splitting place: the hyphen after 32 digits | The name does not depend on `ver` |
| (b) The account as 32 digits without hyphens | A little shorter. A second form for account ids beside SCR-032's | The same |
| (c) Base32 | Shorter names, and one more encoding in the project (SCR-032, option 2) | The same |

*What follows for a start.* SCR-042, change 1: "A record is a regular file with the name of a record." So a file such as
`tmp/a.vsp` is no record any more. A start leaves it, counts it and reports it.
The same holds in `ready`: such a file is not listed, not taken and not sent, and it is counted and reported. No spool has been
written with T14a's wider names, since `edge-spool` has an empty `main`, so no accepted mail is stranded.

*Judgment*, high confidence.

### 5. A file that is refused is kept

**A reader refuses a file, and hands out no byte of its parts, if any line of this table holds. It checks them in
this order and stops at the first. No refusal deletes, renames or changes the file.** Every length is compared as a 64-bit number.

| Refused, in this order | Reported as | What it protects (B1.2) |
|---|---|---|
| A file shorter than 4 + 2 + 1 = 7 bytes | damaged | INV-5: no read runs past the end of the file |
| A wrong magic | damaged | INV-5: nothing is read on the word of a file that is not ours |
| Another `ver`, whatever `hdr_len` says | unknown version | INV-5: no field is read whose bound is not known (*judgment*). The nearer rule is B7's |
| A `hdr_len` below 117 | damaged | INV-5: the fixed fields are all there |
| A file shorter than 4 + 2 + `hdr_len` + 32 bytes | damaged | INV-5: nothing is reserved for a header that the file cannot hold |
| Ids in the header that are not those of the name | damaged | No invariant in so many words. INV-11 is the nearest, and its text is about databases. The rule keeps an `Ack` for one pair from ending the record of another (SCR-042: "An `Ack` ends the taken record of this opening that has its id") |
| A file whose length is not 4 + 2 + `hdr_len` + the sum of `lens` + 32 bytes | damaged | INV-5: `lens` cannot make the reader read or reserve more than the file has |
| A wrong trailer | damaged | No invariant. It serves FR-2 ("seal and deliver to the vault at least once"): damaged bytes are no delivery (*judgment*) |

The smallest file that passes the fifth line has 4 + 2 + 117 + 32 = 155 bytes.

**A file that ends too early is damaged, and never an error of the disk.** Its length is known before a byte is read, so no
read has to run into the end. If a read ends early all the same, the file is damaged. An error that the disk reports is not
a refusal: it says nothing about the file, and the record can be tried again.

The reader charges `hdr_len` to its `Budget` before it holds the header, and each piece of a part before it reads it.
A budget that is used up is no refusal either. The read that sends is not charged again: it takes the lengths that were
checked, and no more.

**That the file is kept rests on FR-3 and not on an invariant:** "spool ciphertext for at least 14 days while the vault is
down". The sender had its `250`. No invariant in B1.2 says that accepted mail is not lost. SCR-042, change 3, has the
same rule for renames, and card T14a for deletions. The report names no id (*reading* of INV-7: an account id leads
to an address).

- *A choice: check first, then read again to send, and hash that read too.* The trailer is last, so the file is read once to
  check it, and nothing is handed out before that. Then the parts are read a second time to be sent.
  - **The second read is hashed over the same bytes as the trailer covers: the magic, `hdr_len` and the header as they were
    checked, and then the parts as they are read again. The last byte of the parts, and whatever is handed out together
    with it, comes out only if the hash is the trailer that was checked. If it is not, the file is refused as damaged,
    kept and reported, as at the first check.** So no fault between the two reads leaves the edge as a whole record.
  - *The header and the trailer are those of the check* (*judgment*). They are held since then, and the caller sends that header.
    So what is hashed is what is sent, and only the parts are read again.
  - *If all parts are empty,* there is no piece to hold back, and nothing that could have changed.
  - *What the caller must be able to do:* leave a `Deliver` unfinished. Every piece but the last has gone out by then. SCR-036, in its text
    for B5.3, says what follows: "These close the connection too: every refusal above; a body that does not decode; and a
    frame whose rest has not arrived at the deadline that the caller sets." The reader gives the pieces and the verdict, and
    the caller decides how the frame is left.
  - *The cost:* one more hash of the record, over at most 4 + 2 + 65,535 + 75,497,472 = 75,563,013 bytes (decision 7). No read is
    added, since the second read is there to send, and no byte of the file changes. Its time was not measured. A refusal here
    closes the link, and the records in flight beside it are sent again ("at-least-once delivery", B5.3).
  - *An option for a later change:* with the second hash, the first whole read is needed for nothing but the checks of the header
    and of the lengths. Without it each damaged file would close the link. It stays here, because "the reader hands out no byte
    of a part before all of this is checked" is the rule of this request.
  - *Beside it:* the edge seal covers `pkesk`, `seipd`, `envelope`, `routing` and the epoch, and nothing else in the file; nothing here
    checks it.
  - *Not taken:* to send during the first read and break off at a wrong trailer. It saves a read, and each damaged file
    closes the link, not only one that was damaged between the two reads. What would change it: delivery in pieces
    (AF-03), where the last piece could carry the verdict.
  - *Not taken:* to hold the record in memory. B5.3 allows "at most 4 frames in flight", and 4 × 75,497,472 = 301,989,888
    bytes (288 MiB), against "RSS ≤ 96 MB + 1.5 MB × sessions" (B1.3).
- *Not taken:* to deliver a damaged file with a mark. No EVP frame has a place for one.
- *Not taken:* to move it to a directory of its own. That is the rename that SCR-042 forbids.
- *Cost.* A refused file uses space until somebody ends it. Who may do that is not settled (T14, OP-13).

### 6. The header stays in front of the parts

**The order of B5.3 stays. The header is complete before the first byte of the file is written. "Streamed" in B5.2 says how
the body moves, and does not say that the edge may seal straight into the spool file.**

`lens` needs the length of every part, the previews included. `edge_sig` covers `pkesk`, `seipd`, `envelope`, `routing` and the
epoch, and nothing else in the file (B5.2 step 7). Both are known only after the last sealed byte.

| Reading | For an engineer | For a later version |
|---|---|---|
| **(a) The header first (recommended)** | The header needs `edge_sig` and `lens`, which are known only after the last sealed byte. So the sealed record waits before the file is begun. In memory, B1.3 cannot hold it for the large buckets (AF-02). ADR-019 (proposed) stages the message before it is sealed, not the sealed record, so no text yet says where a sealed record waits on the disk. The part of T12c that seals and stores, and OP-14, choose, by a change request of their own. What waits is ciphertext | Either place can be chosen later. The file does not change |
| (b) Header and trailer at the end | The edge can seal into the file. A reader starts from the end and must seek; T14a's store only appends and reads forward | Changes the order that B5.3 gives |
| (c) Room left in front and filled in later | A write in the middle of a file, before the sync. T14a's store has none, and the trailer needs a second pass | The same |

**The cost: every record is written or made twice.** Once to learn `lens` and `edge_sig`, and once into the spool file.
- *Why not in memory:* a sealed record of the largest bucket has at least 64 × 1,048,576 = 67,108,864 bytes, against the
  1.5 MB that B1.3 gives for a session (*judgment*: it cannot hold them).
- *Making it twice* gives the same bytes only if the random values of the first time are kept, because each sealing uses new
  ones (SCR-042, option 2 of the message delivered twice; *recalled* there).
- *Writing it twice* needs a place. A second file under another name in `tmp` would be left and counted at a start, and never
  removed (SCR-042, change 1).

**T14b is not held by this.** Its writer takes a header and the parts, and does not ask where they waited.

*Judgment*, medium confidence. What would change it: a second pass that turns out too slow or too large, when
the part of T12c that seals and stores measures it.

### 7. A record whose parts are larger than a frame is not stored

**A writer refuses a record whose four lengths add up to more than 75,497,472 bytes. `lens` stays `[u32; 4]`.**

- *The number.* B5.3: "`u32 len (≤ 72 MiB)`"; SCR-036: "at most 72 MiB (75,497,472)" for `Deliver`. One record goes in one
  frame, so a record above this can never be sent, and it would have had its `250`.
- *This is necessary and not sufficient.* `Deliver` also carries the ids, `routing`, `edge_sig` and `seal_epoch`, and its
  bytes are not fixed. A record just below the line can still be too large for the frame. SCR-004 owes the exact bound.
- *It refuses no message that B5.1 allows, if the previews and the envelope stay small.* No text bounds them. SCR-036
  has the largest bucket as 64 MiB, and "72 MiB less 64 MiB leaves 8,388,608 bytes for everything else in the record".
- *The writer and not the reader.* A reader with this limit could strand accepted mail if the number is ever lowered. The
  reader is bound by the length of the file (decision 5) and by its `Budget`.
- *Worked out:* the largest file is then 4 + 2 + 65,535 + 75,497,472 + 32 = 75,563,045 bytes.

| Reading | For an engineer | For a later version |
|---|---|---|
| **(a) One check in the writer (recommended)** | One comparison, in 64-bit numbers | Delivery in pieces (AF-03, for SCR-004) may raise the number. No byte changes, and no `ver` |
| (b) No check here, only in the caller | Nothing in the spool. A caller that forgets it answers `250` for mail that never arrives | The same |
| (c) A smaller type in `lens` | None fits: `u16` ends at 65,535, and Rust has no 27-bit number | A new `ver` |

*Judgment*, medium confidence.

### 8. The path

**`{tmp,ready}`, as SCR-042, change 3, says: "the path has `{tmp,ready}`".** Accepted already. It is repeated in the text
below, so that whoever applies both requests finds one path.

## Proposed text for B5.3

In place of the line with the path and the layout:

> `/var/spool/inkfoldmail/{tmp,ready}/<delivery_id>-<account>.vsp` = `"VSP1" | u16 hdr_len | hdr | pkesk | seipd | envelope | previews | blake3`

After the structure `VspHeader`, which stays:

> In the name, `<delivery_id>` is 32 lower-case hexadecimal digits, and `<account>` is in lower-case hexadecimal in the
> 8-4-4-4-12 form with hyphens. No other text is the name of a record.
>
> `hdr_len` is big-endian and counts the header only. The header is its fields in the order written here, with nothing
> between them. Integers are big-endian at their width. `account` is its 16 bytes, in the order in which its text form
> shows them. `routing` has no length of its own: the other fields take 117 bytes, and `routing` is the rest of `hdr_len`.
>
> `ver` is 1. The magic, `hdr_len` and `ver` keep their place and form in every version.
>
> The last 32 bytes of the file are the BLAKE3 hash, without a key or a context, of every byte before them. They
> find damage. They do not prove who wrote the file. They are never used as an id or to find equal content.
>
> The header is complete before the first byte of the file is written. A record whose `lens` add up to more than 72 MiB
> (75,497,472 bytes) is not stored.
>
> A reader checks a file in this order and stops at the first refusal. The length of the file is taken first, as a
> 64-bit number, and every length below is compared in 64-bit numbers. A file shorter than 7 bytes is refused. A wrong
> magic is refused. Another `ver` is refused as an unknown version, whatever `hdr_len` says. A `hdr_len` below 117 is
> refused. A file shorter than 4 + 2 + `hdr_len` + 32 bytes is refused, before the header is read. Ids that are not
> those of the name are refused. A file whose length is not 4 + 2 + `hdr_len` + the sum of `lens` + 32 bytes is refused,
> before a part is read. A wrong trailer is refused. Every refusal but the unknown version is reported as damage. An
> error of the disk is not a refusal. The reader hands out no byte of a part before all of this is checked. A refused
> file is reported and kept: the reader does not delete, rename or change it. The limit of 72 MiB binds the writer only.
>
> The parts are then read again to be sent. That read is hashed too, over the same bytes as the trailer covers: the
> magic, `hdr_len` and the header as they were checked, and then the parts as they are read again. The last byte of the
> parts, and whatever is handed out together with it, comes out only if the hash is the trailer that was checked. If it is
> not, the file is refused as damaged, and it is reported and kept as above. The second read takes the parts only, in the
> lengths that were checked. A read that ends before those lengths is damage. The header and the trailer are not read
> again, and a change to them on the disk after the check is not a refusal.

## Proposed text for B7

After "Envelope and routing decoders reject unknown versions.":

> The reader of a spool file rejects an unknown `ver` and keeps the file (B5.3). A change of `ver` says how the files of
> the version before it that still wait are read.

## The layout

`R` is the length of `routing`; `P`, `S`, `E` and `V` are the four `lens`. All offsets are *worked out* from the
widths in B5.3.

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | magic, `56 53 50 31` |
| 4 | 2 | `hdr_len` = 117 + R |
| 6 | 1 | `ver` |
| 7 | 16 | `delivery_id` |
| 23 | 16 | `account` |
| 39 | R | `routing` |
| 39 + R | 64 | `edge_sig` |
| 103 + R | 4 | `seal_epoch` |
| 107 + R | 16 | `lens`: P, S, E, V, four bytes each |
| 123 + R | P | `pkesk` |
| 123 + R + P | S | `seipd` |
| 123 + R + P + S | E | `envelope` |
| 123 + R + P + S + E | V | `previews` |
| 123 + R + P + S + E + V | 32 | trailer |

Check: the parts begin at 4 + 2 + `hdr_len` = 6 + 117 + R = 123 + R. The smallest file has 123 + 32 = 155 bytes.

## Two example files

**The values are made up.** The bytes before each trailer were written by hand from the table above. No code of this
project made them, since none exists. **A BLAKE3 hash cannot be done by hand in practice, so the two trailers were computed:** by a
short script written for this request outside the repository, and by the portable C code that comes with the crate
`blake3` 1.8.9. The two agree. The script also gives the known hash of the empty input (*recalled*).

Both have the name `000102030405060708090a0b0c0d0e0f-a0a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf.vsp`.

**File 1**, 172 bytes. `routing` has 5 bytes, `pkesk` 3, `seipd` 5, `envelope` 4, `previews` none. `hdr_len` is 117 + 5 = 122 =
`0x007a`. 4 + 2 + 122 + 12 + 32 = 172.

| Offset | Bytes | Field |
|---|---|---|
| 0 | `56 53 50 31` | magic |
| 4 | `00 7a` | `hdr_len` |
| 6 | `01` | `ver` |
| 7 | `00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f` | `delivery_id` |
| 23 | `a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af` | `account` |
| 39 | `c1 c2 c3 c4 c5` | `routing` |
| 44 | `55`, 64 times | `edge_sig` |
| 108 | `01 02 03 04` | `seal_epoch` = 16,909,060 |
| 112 | `00 00 00 03` `00 00 00 05` `00 00 00 04` `00 00 00 00` | `lens` |
| 128 | `11 12 13` | `pkesk` |
| 131 | `21 22 23 24 25` | `seipd` |
| 136 | `31 32 33 34` | `envelope` |
| 140 | no bytes | `previews` |
| 140 | `e4 35 ff 5f f8 b0 60 97 60 ec 7c df 09 9c 76 6b 1f 05 64 db 86 92 9a b3 34 41 f3 c7 50 ac 82 71` | trailer |

**File 2**, 155 bytes: the same ids, `edge_sig` and `seal_epoch`; `routing` and all four parts empty. `hdr_len` is 117 = `0x0075`.

| Offset | Bytes | Field |
|---|---|---|
| 0 | `56 53 50 31` `00 75` `01` | magic, `hdr_len`, `ver` |
| 7 | as in file 1, 32 bytes | `delivery_id`, `account` |
| 39 | `55`, 64 times | `edge_sig` |
| 103 | `01 02 03 04` | `seal_epoch` |
| 107 | `00`, 16 times | `lens` |
| 123 | `cc 97 28 53 38 c7 d3 71 68 5a cb c2 1a 13 f9 16 1a b5 1d 5b e0 c3 f8 a8 ef 2b 91 34 e8 ec 9e 29` | trailer |

An empty `routing` and empty parts are no record of real mail. The spool does not look inside, so it accepts them.

## Tests that the card must carry

1. The writer gives the bytes of files 1 and 2, and the reader takes them.
2. A round trip with proptest: any header, any four parts.
3. Every cut of file 1, from no byte to 171 bytes, is damaged, and never an error of the disk. So is file 1 with one byte more.
4. Each byte of file 1 changed to every other value is refused: the seventh byte as an unknown version, every other as damaged.
5. With the trailer computed again, each line of the table in decision 5 is refused by itself, with its kind: a wrong magic; a
   wrong magic together with `ver` 2 (damaged); `ver` 0, 2 and 255; `ver` 2 together with a `hdr_len` of 1 (unknown version);
   `hdr_len` of 1 and of 116; `hdr_len` one too small and one too large; `hdr_len` 65,535 in a file too short for it; each id
   with one bit changed; `lens` whose sum is one too small and one too large; four times the largest `u32`.
6. After each refusal the file is there with the same bytes and the same name.
7. The writer refuses `lens` that add up to 75,497,473, before it makes a file, and does not refuse 75,497,472 for that reason.
8. The name above for the ids above. The same name in upper case, without one hyphen, and with one digit more or less is no name.
   The same name with one digit replaced by `g`, and with a hyphen in the place of a digit, is no name.
9. No refusal shows an id (*reading* of INV-7: an account id leads to an address).
10. The budget: `hdr_len` is charged before the header is held, and each piece before it is read. One byte too little is a
    budget used up, and not damage.
11. An error of the disk at each read is reported as that, and not as damage. The sending read is one of them.
12. A byte of a part changed between the check and the sending read: the record is refused as damaged, the last piece never comes
    out, and the file is there with the name and the bytes it then has. The same for a part that got shorter. For each byte of
    the parts of file 1. A byte of the header or of the trailer changed between the check and the sending read alters nothing
    that is sent, and the record comes out whole.

## Effects elsewhere

- **T14b** builds this. Its points OP-6, OP-7 and OP-8 are answered here, OP-19 follows from decision 4, OP-21 from decision 6, and
  OP-20 in part from decision 7.
- **The merged code of T14a** (`crates/inkfold-spool`). `Name::new` accepts more than decision 4 does.
  - Its tests change: see "Tests of T14a that this request changes".
  - The write order, the start, the marks and the byte limit do not change. The header and the trailer count towards the limit.
- **T14c.** The commit record needs bytes of its own. This request gives it none. How it names the records it lists can use decision 4.
- **T15.** It checks a record before it sends the first byte, keeps a refused one, and must not try it without end (T14, OP-22).
  `Deliver` takes its fields from the header. Its bytes are SCR-004's.
  - T15 gives the check a budget that covers the largest record the writer accepts: 65,535 + 75,497,472 = 75,563,007 bytes are
    enough. With too little, a stored record is never checked and never sent.
  - It gets the last piece only after the second hash (decision 5). So it must be able to leave a `Deliver` unfinished. After
    that it sends no further byte on that connection: the vault would read it as the rest of the body. SCR-036 has the vault
    close the connection at the deadline that the caller sets, and gives no number for it.
  - *Open, for T15:* whether the edge ends the link itself or waits for that deadline; and what the vault does with the
    bytes it has already read. No sentence says in so many words that it stores nothing of an unfinished frame. The nearest is
    B5.5: "A crash leaves at most an orphan blob, which garbage collection removes after 1 hour." Nearer for the codec is SCR-036,
    decision 4: "For the codec a frame that is not complete is "more bytes are needed"." So the vault's codec gives no `Deliver`
    from an unfinished frame. **T14b is not held by this:** its reader gives the pieces and the verdict.
- **The part of T12c that seals and stores.** It has the whole sealed record before it begins the file, and it or OP-14
  says where that record waits, by a change request of its own (decision 6). A record that decision 7 refuses gets no `250`. Which reply it gets is a question
  for the part of T12c that seals and stores.
- **SCR-037, group E.** Its line for `blake3` stands with decision 3. The crate still needs its check at gate G3.
- **`spec/crypto.md`, O-38.** Its part on the spool file is answered here, if this is accepted. SCR-004 takes this text over.

## Tests of T14a that this request changes

The CTO allows this change to merged tests (2026-12-29). It is for the pull request of T14b.

**File `crates/inkfold-spool/src/tests/rules.rs`:**

- **`a_name_is_letters_digits_and_hyphens_before_the_ending`.** Its four good names become refused names: `a.vsp`, `0az-9.vsp`,
  `-.vsp`, and 251 times `a` with `.vsp`. That last one is the 255-byte case. The good name is now the one of the two
  example files. Every name the test refuses today stays refused.
  - *The bad characters keep their meaning.* `a_b.vsp` is now refused for its length too, so each bad character of that list
    is also put into a name that is right but for it. The same for the endings: the example name with `.VSP`, with a line feed
    after `.vsp`, with `.vsp.vsp`, and without an ending.
  - *The 255-byte bound* (`MAX_BYTES` in `src/name.rs`) keeps a test as long as `Name::new` keeps the bound. A name of this request has 73
    characters, always. If no way is left to make a name of 255 bytes, the bound and its good case go together. The name one
    byte too long stays in the refused list.
- **`an_upper_case_name_is_refused`.** Its three names stay refused. The example name in upper case is added, because the
  three are now refused for more than their case.

**Fixtures.** The tests also use short names: `a`, `b`, `c`, `d`, `e`, `empty`, `link`, `dir`, `commit`, `read`, `secret`,
`taken` and `write`, each with `.vsp`. They get names of the new form, and every assertion stays, in
`real_files.rs` with other values (below). This touches the helpers and
literals in `crates/inkfold-spool/src/tests.rs`, `crates/inkfold-spool/src/tests/rules.rs`, `crates/inkfold-spool/src/tests/crash.rs`,
`crates/inkfold-spool/src/tests/errors.rs` and `crates/inkfold-spool/tests/real_files.rs`. `link` and `dir` above all: with
their old names those tests would pass because of the name, and no longer because a link or a directory is never followed.

**File `crates/inkfold-spool/tests/real_files.rs`.** The raw store becomes private (T14, OP-23), so this file stores records
through `VspHeader`. Every assertion stays in kind. Its values change with the form of a record: the stored bytes, the
count of bytes in use, and the limits it opens with.

**The gate `test-deletion`** is on `main` (`xtask/README.md`, "Losing a test"). It goes by the name of a test within its
file, not by what the test says. It also counts a deleted file below a `tests/` directory and a removed `mod` line. So both
tests keep their names, no test file of T14a is deleted or moved, and the gate has nothing to excuse. If a test is
renamed or moved after all, the gate wants the path in a line that *the same change* adds to a file `scr/NNN-*.md`: this section
does not count once it is on `main`, and the pull request must then add its own line here.

## What this does not decide

- The return path in the header (T14, OP-13). A later `ver` could add it.
- The bytes inside `routing`, the envelope and `previews`, and the bytes under `edge_sig` (O-13).
- How a delivery id is made (O-21).
- A cap on the number of files, and every share (T14c).
- The exact largest record that fits a frame, and anything about EVP frames.
- Where the sealed record waits before the file is begun (the part of T12c that seals and stores; T14, OP-14).
- What ends a refused file, and who may do it (T14, OP-13).
- Whether the vault checks the edge seal when a record arrives (T17, OP-13; SCR-037, group H; O-13).

## Not checked

- Nothing was built from this text. No `cargo` command was run.
- No cryptographer has read decision 3.
- The time of the hash and of the check, for the largest file.
- The licence, the tree and the builds of `blake3` (gate G3).
- Whether a file system that an operator uses refuses a name of 73 characters. T14a's limit is 255 (*recalled* there).

## Questions decided

All three are ruled by the CTO on 2026-12-29. They take effect with the rest, when this request is accepted.

1. **Should the reader report a file with an unknown `ver` and a wrong trailer as damaged?** That would fix the trailer's place and
   input for every version. No. It binds later versions, and the file is kept either way (*judgment*).
2. **Is one check in the writer enough for decision 7,** or does the part of T12c that seals and stores wait for SCR-004's exact
   bound? T14b does not wait, and that part of T12c does before real mail (*judgment*).
3. **What catches a fault between the two reads?** Option (b): the edge hashes the second read too, and holds back its last piece
   until the hash agrees with the trailer (decision 5). *Not taken:*
   - (a) to accept the gap. The fault stays unseen until the weekly `fsck` of B5.5, or until a client checks the edge seal, and the
     `Ack` has removed the file by then;
   - (c) a check of the edge seal at the vault. It changes the vault, and `vault-core` may not link `inkfold-crypto` (SCR-037:
     "`never vault-core inkfold-crypto`").
