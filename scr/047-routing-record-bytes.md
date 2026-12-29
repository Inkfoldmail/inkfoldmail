# SCR-047: The bytes of the routing record

- Status: accepted by the CTO under the CEO's delegation, on 2026-12-29 (P1 to P13 as listed)
- Date: 2026-12-29
- Author: an agent (Opus 5.6), for the CTO
- Spec sections changed: B5.2, step 4 "Routing record" (added text) and step 5 "Padding" (one sentence)
- Protected parts touched: B0.9, "the sealing format (B5.2)", and nothing else. The spool and the EVP semantics (B5.3) stay as they are
- Human review needed: accepted by the CTO under the CEO's delegation (`CLAUDE.md`, the SCR rule), after a Fable 5.2 check of
  the draft, a second read by the same checker of the changes made after it, and the CTO's read of the whole text.
  The bytes are the associated data of the envelope, and B6.9 names "envelope AAD binding", so that review stays owed
  before real mail. **Not reviewed by a cryptographer**
- Sources: B0.9, B1.2 (INV-5, INV-7, INV-11), B2.3, B5.2 to B5.6, B6.9 and B7; card T05 (branch
  `69-t05a-envelope`), OP-5, OP-6 and OP-9; SCR-007 part 1 (Change 2); SCR-036 (decision 6); SCR-037 part 1 (groups
  A and J, "Effects elsewhere"); SCR-043; SCR-044; SCR-046 (accepted, on branch `69-t05a-envelope`); finding AF-09. Drafts, read and
  not leaned on as authority: `spec/crypto.md` (4.7, section 5, O-15, O-21), ADR-005, SCR-038 (branch
  `43-scr-account-db`), card T17 (branch `37-card-t17`, local), SCR-011

## Summary

B5.2 step 4 names the six fields of the routing record and gives no bytes for them. The bytes are the associated data of the
sealed envelope and are signed by the edge seal, so an encoder that differs in one byte makes mail that does not open. This
request fixes a record of exactly 39 bytes, and what a reader refuses and in which order. Card T05b can
then be built, and card T17a no longer waits for these bytes. Whether anybody compares the record with the two ids that stand beside it
is not decided here.

*Observed* marks what was read in a file, which is named. *Worked out* marks a sum or a step of logic. *Judgment* marks an
opinion. **P1 to P13** mark values and rules that no accepted text gives: each is **proposed here, judgment**, and they stand
together under "Values this request proposes".

## The problem

All *observed*:

- B5.2 step 4, whole: `{v: 1, account_uuid, mailbox_hint: Inbox | Junk, received_hour, size_bucket, delivery_id}`. No
  encoding, no width, no byte order, no numbers for `Inbox` and `Junk`, no unit or start for `received_hour`.
- B5.2 step 5: "The bucket index is `size_bucket`." It does not say whether 4 KiB is 0 or 1.
- B7: "Envelope and routing decoders reject unknown versions." It says nothing of bytes left over or of a value out of range.
- SCR-007, Change 2, has a rule for associated data and excludes this one by name: "Three things keep their own form: the envelope's
  associated data and the input of the edge seal".
- SCR-037, group A: "*The routing record's bytes are not decided here.*" SCR-046 leaves them out too.
- `account` and `delivery_id` stand in `SealedRecord` (B5.2) and in the spool header (B5.3), and again inside `routing`. No
  text says that they must agree, or who looks.

## The decisions

### 1. Six fixed fields, 39 bytes, in the order of B5.2

**The record is its six fields in the order in which step 4 lists them, with nothing between them and nothing after them. It
has exactly 39 bytes. The one integer of more than one byte is big-endian. The two ids are their 16 bytes.** The table is under
"The layout".

- *Why a fixed layout.* SCR-044 and SCR-046 have the same form. SCR-037, group A: "A fixed layout, written by hand in
  `inkfold-wire`, needs nothing more." There is no `postcard`, no `serde`, no new crate and no new line in `xtask/layers.txt` for the
  codec.
- *Why big-endian.* SCR-044, decision 1 ("Integers are big-endian at their width") and SCR-046, decision 1, use the same order.
  SCR-007, Change 2, would give it too if it did not exclude this field.
- *Why the ids in text order.* SCR-007 (Change 2), SCR-036 (decision 6) and SCR-044 (decision 1) all have the 16 bytes "in the order in
  which the text form shows them". None of them covers this record, so it is P2.
- *One value has one form* (*worked out*): every field has a fixed place and width, and the reader refuses every length but 39. Two different
  records never have the same bytes, and a record that is read and written again gives the same bytes.
- *The stored bytes are kept, and nobody encodes the record again in order to open or check an envelope* (P12): not the vault's
  store, not whatever serves the bytes to a client, and not the client. The vault serves
  `receivedHour` and `sizeBucket` on their own (B5.6), so a client could be tempted to build the record from them. A record built again would
  hide that the stored bytes differ. SCR-007, Change 2, has the same rule for signed objects, and it does not cover this record. The draft
  `spec/crypto.md`, 4.7, has it as a reading.
- *A trap.* Here the account comes first and `delivery_id` last. In `SealedRecord` and in the spool header, `delivery_id` comes first.
  Both are 16 bytes and any value is allowed, so a reader cannot notice a swap. Tests 1 and 2 do.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) Fixed fields (recommended)** | About one line for each field. One length to check | A new field needs a new `v` |
| (b) Postcard, which the draft `spec/crypto.md`, section 5, expects | `allow inkfold-wire postcard`, "which reaches every client and the relay" (SCR-037), and a check that each number has its shortest form | The same |
| (c) `LP` before each field, as SCR-007, Change 2 | 48 bytes more, and six lengths that can only have one value | The same |

*Judgment*, high confidence. What would change it: a field of variable length before the first release.

### 2. The values

- **`v`** is one byte, `0x01` (P1). The value is B5.2's. It is the first byte in every version, so a reader can always
  tell a version it does not know. That is the rule of SCR-044, decision 2, for the spool file.
- **`mailbox_hint`** is one byte: `0x00` is Inbox and `0x01` is Junk (P3). The order is that of B5.2, counted from 0 like the bucket.
- **`received_hour`** is a `u32`: the whole hours since 1970-01-01 00:00 UTC, rounded down (P4, P5). It is Unix time in seconds divided by
  3,600.
  - *Why that start.* The example in B5.6, `"receivedHour":494112`, is then 2026-05-15 00:00 UTC: 494,112 / 24 = 20,588 days exactly
    (*worked out*). An example is no rule. SCR-038 (a draft) has the same unit and start, and ADR-005 (proposed) the same width.
  - *Every value is allowed* (P6). The reader has no clock, so it cannot call an hour wrong.
  - *Which moment* (P7): the edge's clock when it has read the end of the data, taken once for a message.
- **`size_bucket`** is one byte, 0 to 7 (P8):

  | Number | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
  |---|---|---|---|---|---|---|---|---|
  | Bucket | 4 KiB | 16 KiB | 64 KiB | 256 KiB | 1 MiB | 4 MiB | 16 MiB | 64 MiB |

  - *The authority* is the text of B5.2 step 5 as proposed below. The bucket type is in `inkfold-wire`, which cannot see `BUCKET_SIZES` in
    `inkfold-envelope`, so nothing in T05b ties the two lists together. Card T05c owes the test "index `i` of `BUCKET_SIZES` is bucket `i`".
  - *Cost.* A ninth bucket, or a number for "no bucket", needs `v` = 2. The question is live: B5.6 allows an upload of 72 MiB, above the
    largest bucket (OP-10).
  - The example `"sizeBucket":2` is then 64 KiB.
- **`account_uuid` and `delivery_id`**: any 16 bytes (P9). The reader does not look at the version bits of a UUID, and does not refuse
  zeros. Nothing in this request finds a wrong id.

**The set of records that a reader accepts under `v` = 1 is closed.** It accepts any 16 bytes and any hour, whatever type holds them later. A
rule about which id or which hour is plausible stands above the codec, at ingest or in the client, and never in it. Otherwise a stored
record would stop being readable, and its envelope with it (P6, P9).

No field is secret: B2.3 has the "Routing record" in the "vault database", readable by "vault, A4". So nothing is `Zeroizing`. The
record still names an account, so its `Debug` text and its errors show no field and no byte of it (INV-7, *reading*).

### 3. What a reader refuses, and in which order

**A reader takes a `Budget`, checks in this order and stops at the first refusal** (P10, P11). Offsets count from 0.

| # | Refused | Kind of error | Rests on |
|---|---|---|---|
| 1 | More bytes than the budget has | over the budget | INV-5; the rule of SCR-046, step 1 |
| 2 | No byte at all | cut short | There is no `v` to read |
| 3 | Byte 0 is not `0x01`, whatever the length | unknown version | B7 |
| 4 | Fewer than 39 bytes | cut short | decision 1 |
| 5 | More than 39 bytes | bytes left over | decision 1 |
| 6 | Byte 17 is not `0x00` or `0x01` | unknown mailbox | P3 |
| 7 | Byte 22 is above `0x07` | unknown bucket | P8 |

These are six kinds of error; 2 and 4 are one kind. None carries a value from the input.

- *The budget* is charged with the length of the whole input before any byte is read. A read that fails later has still spent that
  length. "Over the budget" takes nothing. This is how `open` of card T05a does it (*observed*, `crates/inkfold-envelope/src/lib.rs`). The
  record has no items and no depth, so bytes are enough. `inkfold-wire` has a `Budget` with `bytes`, `items` and `depth`: the reader
  uses it and changes `bytes` only.
- *Why `v` before the length.* A later version may have another length. It is then reported as an unknown version, and not as damage.
- *Nothing is reserved.* The record is read into fixed fields.
- *Known limit: a wrong value in the right form is accepted.* An encoder that writes the hour in little-endian gives a record that
  reads as another hour, and the two ids can be swapped. *Worked out:* 494,112 is `00 07 8a 20`; the bytes `20 8a 07 00` read as
  545,916,672. Only the tests with literal bytes find that.
- *The encoder cannot make a record that the reader refuses.* The mailbox and the bucket are types that hold only the allowed values. A
  number above 7 is an error where the bucket is made, and never cut to fit.

*Judgment*, high confidence.

### 4. The edge makes both copies of the ids from one pair of values

**The code that seals (card T12c4) makes the record and the `account` and `delivery_id` of `SealedRecord` from one pair of values, and
never from two sources** (P13). It is a rule for the writer and not a check. A test of T12c4 holds the edge to it (test 21).

The two ids stand in four places. *Observed:*

| Pair | Who compares | From |
|---|---|---|
| The name of the spool file and its header | the spool's reader: "Ids in the header that are not those of the name", damaged and kept | SCR-044, decision 5 |
| The spool header and `SealedRecord` | nobody has to: "`Deliver` takes its fields from the header" | SCR-044, "Effects elsewhere" |
| `SealedRecord` and the record inside `routing` | nobody, yet | see "What this does not decide" |

*Judgment*, high confidence.

## Values this request proposes

No accepted text gives these. Each is **proposed here, judgment**.

| # | Value or rule | Reason in one line | The other way |
|---|---|---|---|
| P1 | `v` is one byte, and stays the first byte in every version | As `ver` in B5.2 step 3 and B5.3, and SCR-044, decision 2 | A `u16`: one byte more for nothing |
| P2 | The bytes follow the order of step 4; both ids are 16 bytes, the account in the order of its text form | The accepted orders of SCR-007, SCR-036 and SCR-044, which do not cover this record | The order of `SealedRecord`: departs from the order that step 4 shows |
| P3 | Inbox is `0x00`, Junk is `0x01`, in one byte | The order of B5.2, counted from 0 like the bucket | 1 and 2, so that a zero byte is refused |
| P4 | `received_hour` is a `u32` | Four bytes last for some 490,000 years, and three have no Rust type | `u64`: four zero bytes more |
| P5 | Unix time in seconds divided by 3,600, rounded down: whole hours since 1970-01-01 00:00 UTC | The example of B5.6 is then a whole day in 2026 | Another start: the example then means nothing we can read |
| P6 | Every `u32` is a valid hour, and no later text adds a refusal under `v` = 1 | A reader without a clock cannot judge it | A range: a number nobody gave |
| P7 | The moment is the end of the data at the edge, taken once for a message | The first moment at which there is a message to receive | The moment of sealing: may differ between two recipients |
| P8 | `size_bucket` is one byte, 0 for 4 KiB to 7 for 64 MiB | "Index", and the place in a list as code counts it; card T05, OP-5, recommends it. A ninth value needs a new `v` | 1 to 8 |
| P9 | Any 16 bytes are an id for the reader, and no later text adds a refusal under `v` = 1 | No text says which are not, and a new refusal would orphan stored records | Refuse zeros, or check the UUID's version |
| P10 | The order of the refusals and the six kinds of error | `v` before any length, as SCR-044 and SCR-046 judge the version early | One error for all: a test cannot tell which rule acted |
| P11 | The budget is charged with the whole length first; a failed read has spent it; "over the budget" takes nothing | As card T05a, on SCR-046, step 1 | Charge 39 at most: a second rule beside T05a's |
| P12 | The stored bytes are kept, and nobody encodes the record again in order to open or check an envelope | What is authenticated is the bytes that came; a record built again would hide a difference | Build it again from its fields: the same bytes today, and a fault goes unseen |
| P13 | The edge makes both copies from one pair of values | The cheapest place to make a difference impossible | A check at the edge: it compares a value with itself |

## Proposed text for B5.2

In step 4, after the braces:

> The record is exactly 39 bytes: `v` (1), `account_uuid` (16), `mailbox_hint` (1), `received_hour` (4), `size_bucket` (1) and
> `delivery_id` (16), in this order, with nothing between them. `v` is `0x01`, and it is the first byte in every version.
> `account_uuid` is its 16 bytes in the order in which its text form shows them. `mailbox_hint` is `0x00` for Inbox and
> `0x01` for Junk. `received_hour` is a big-endian `u32`: Unix time in seconds divided by 3,600, rounded down, at the
> moment when the edge had read the end of the data. It is taken once for a message. `size_bucket` is 0 to 7 (step 5). The edge makes the record and the
> `account` and `delivery_id` of `SealedRecord` from the same two values.
>
> A reader takes a `Budget`, checks in this order, and stops at the first refusal. The length of the input is charged to the
> budget. An input that the budget does not cover is refused as over the budget before a byte of it is read, and takes nothing out of
> the budget. An input that is refused later has still spent its length. An empty input is
> refused as cut short. A first byte other than `0x01` is refused as an unknown version, whatever the length. Fewer than
> 39 bytes are refused as cut short, and more than 39 as bytes left over. Another `mailbox_hint` is refused as an unknown
> mailbox, and a `size_bucket` above 7 as an unknown bucket. These are six kinds of error. Every value of the other three fields is
> accepted, whatever type holds it: a rule about which id or which hour is plausible does not belong in this reader. The bytes are kept as they came: nobody encodes the record again in order to open or check an envelope.

In step 5, in place of "The bucket index is `size_bucket`.":

> The bucket index is `size_bucket`: 0 for 4 KiB, then one more for each bucket in this order, to 7 for 64 MiB.

## The layout

*Worked out* from the widths: 1 + 16 + 1 + 4 + 1 + 16 = 39.

| Offset | Length | Field | Allowed values |
|---|---|---|---|
| 0 | 1 | `v` | `0x01` |
| 1 | 16 | `account_uuid` | any |
| 17 | 1 | `mailbox_hint` | `0x00` Inbox, `0x01` Junk |
| 18 | 4 | `received_hour`, big-endian | any, `0x00000000` to `0xffffffff` |
| 22 | 1 | `size_bucket` | `0x00` to `0x07` |
| 23 | 16 | `delivery_id` | any |
| 39 | | the end | nothing may follow |

## Two example records

The values are made up. The ids are those of the examples in SCR-044.

**Record 1**: account `a0a1a2a3-a4a5-a6a7-a8a9-aaabacadaeaf`, Inbox, hour 494,112, 64 KiB, delivery id `00` to `0f`.

| Offset | Bytes | Field |
|---|---|---|
| 0 | `01` | `v` |
| 1 | `a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af` | `account_uuid` |
| 17 | `00` | Inbox |
| 18 | `00 07 8a 20` | 7 × 65,536 + 138 × 256 + 32 = 494,112 |
| 22 | `02` | 64 KiB |
| 23 | `00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f` | `delivery_id` |

**Record 2**: the same ids, Junk, hour 4,294,967,295, 64 MiB. It differs from record 1 at offsets 17 to 22 only, which are
`01` `ff ff ff ff` `07`.

## Tests that the build card must carry

The names can be improved; the cases cannot be dropped. "Record 1 with …" changes only the bytes named. Where no budget is named, it is
larger than the input.

**Card T05b, in `inkfold-wire`:**

| # | Input | Expected |
|---|---|---|
| 1 | The values of records 1 and 2, encoded | The bytes above, written in the test as literals: 39 bytes each |
| 2 | The bytes of records 1 and 2, read | Each field as above, the account and the delivery id each by name |
| 3 | A record of zeros after `01` (39 bytes) | Accepted: zero ids, Inbox, hour 0, 4 KiB |
| 4 | Each bucket from 0 to 7, written and read | Byte 22 is `00` to `07`, and the same bucket comes back |
| 5 | The numbers 8 and 255 made into a bucket | unknown bucket, the reader's own kind of error, and no record |
| 6 | The empty input | cut short |
| 7 | Record 1 cut to each length from 1 to 38 | cut short |
| 8 | Record 1 with one byte `00` behind it, and record 1 twice (78 bytes) | bytes left over |
| 9 | Byte 0 set to `00` and to each of `02` to `ff`, at the lengths 1, 38, 39 and 40 | unknown version |
| 10 | Record 1 with byte 17 set to each of `02` to `ff` | unknown mailbox |
| 11 | Record 1 with byte 22 set to each of `08` to `ff` | unknown bucket |
| 12 | Two faults: byte 17 `02` and byte 22 `08`; byte 17 `02` and one byte more; byte 17 `02`, cut to 38; byte 22 `08` and one byte more; byte 22 `08`, cut to 38 | unknown mailbox; bytes left over; cut short; bytes left over; cut short |
| 13 | Each of the 39 bytes of record 1 changed to each of its 255 other values: 9,945 inputs | 757 are refused, all at bytes 0 (255), 17 (254) and 22 (248). The other 9,188 are read and, encoded, give the changed bytes and not record 1 |
| 14 | `inv_5_…`: record 1 with a budget of 39 bytes, and of 38 | Read, and 0 bytes are left; over the budget, and 38 are left |
| 15 | `inv_5_…`: 39 bytes that begin with `02`, with a budget of 38, and of 40; record 1 with one byte more, with a budget of 39 | over the budget, and 38 are left; unknown version, and 1 is left; over the budget, and 39 are left |
| 16 | `inv_5_…`: any read with a budget of 0 items and 0 depth | The result does not change, and both numbers stay 0 |
| 17 | `inv_7_…`: the `Debug` text of record 1, and the `Debug` and `Display` text of each error | No byte of an id in hexadecimal or decimal, no hour |
| 18 | proptest: any two ids, any hour, each mailbox and bucket | What is written is 39 bytes and reads back the same |
| 19 | proptest: any bytes of length 0 to 100, half of them with `01` in front | No panic. What is accepted encodes to the same bytes |
| 20 | The fuzz target `routing_decode`, with records 1 and 2, record 1 cut to 38, and with one byte more as seeds | No crash. What is accepted encodes to the same bytes |

**Card T12c4, at the edge:**

| # | Input | Expected |
|---|---|---|
| 21 | A message to three accounts, sealed | In each of the three `SealedRecord`s, bytes 1 to 16 of `routing` are the bytes of `account`, and bytes 23 to 38 are those of `delivery_id`. The test cuts them out of `routing` itself and does not use the reader. Bytes 18 to 21 are the same in all three |

*A note for card T17a:* its own tests show that `email.received_hour` and `email.size_bucket` come from the record. For record 1 they are 494,112
and 2.

## What this does not decide

- **Whether anybody compares `account_uuid` and `delivery_id` of the record with the `account` and `delivery_id` beside it.** Under this
  request nobody compares. The edge seal covers `routing` and not the outer ids (B5.2 step 7), so the copy in the record is the one that a
  client can check. The outer copy only says where the vault stores and what it acknowledges. Two checks are owed, each by its own
  request:
  1. *The client's,* before it shows a message: the record's `account_uuid` is its own account, under a valid edge seal. It belongs to SCR-006,
     with the property that serves the routing bytes.
  2. *The vault's, at ingest.* It can only find a fault and not a lie, because a hostile edge writes both copies as it likes. It belongs to card
     T17, OP-7, with the `Nack` code of SCR-004.

  Until (2) is decided, T17a stores by the outer ids, as its draft card recommends. The only thing that then keeps one account's hour, bucket and id
  out of another account's database is that the edge makes both copies from one pair (P13), and the test of card T12c4 that holds it to
  that (test 21). If (1) comes without (2), a mismatch is acknowledged and then refused by the client: stored and never shown. So the request that decides (1)
  decides (2) with it, or says why not.
- **What the vault answers to a record that its reader refuses.** Such a record cannot be stored (*worked out*): `email.received_hour` and
  `email.size_bucket` are "NOT NULL" (B5.5), and both come only from the record. `Ack` comes after the commit (B5.5, "Commit protocol", step 4), so there is
  none. The answer in its place is for T17b and SCR-004.
- The envelope's plaintext (T05, OP-7), padding (OP-10), and what is left of O-15 after SCR-046: how the edge learns the suite of a
  `mek_pub`, whether the header is authenticated, what `content_sha256` covers, and whether V1 allows `0x0002` only.
- How a delivery id is made, and whether two accounts may share one (OP-8, O-21, AF-09). The record carries 16 bytes.
- Which bucket a content gets, what is measured, and what happens above 64 MiB (OP-10). A content without a bucket has no
  `size_bucket`, so no record can be made for it.
- The bytes under the edge seal, and the order of its `LP` (O-13, O-01).
- How a client gets the routing bytes, and whether it compares the hour and the bucket that the vault serves from its columns (B5.5, B5.6) with those of
  the record. Both are for SCR-006. The example in B5.6 asks for no property that holds the routing bytes (*observed*), and a client cannot open an
  envelope without them, because they are its associated data.
- The hour and the mailbox of mail that a client seals (`EncryptedEmail/import`; AF-08), and the hour of a bounce that the edge makes (B5.4). Neither has an end of
  the data at the edge, which P7 needs. The request that settles them adds to the sentence on the hour in B5.2 step 4, and not only to a card.
- In which crate the id type lives (T02b; SCR-036 leaves it open). The record holds two `[u8; 16]` until then, and
  the id type brings no refusal into the reader (decision 2).
- `vectors/routing.json` (B6.8). It is not made here (T05, OP-11).

## Open points of card T05

| Point | State once this is accepted |
|---|---|
| OP-5, the number of a bucket | **Closed**: 0 to 7 (P8) |
| OP-6, the bytes of the routing record | **Closed** |
| OP-9, limits and padding of the envelope | Closed for the length of `routing` only: 39 bytes in version 1. The cap on the envelope, the cap on `pkesk` and the padding of the envelope stay open |

OP-7, OP-8, OP-10 and OP-11 stay open.

## The text of the split in card T05

SCR-037, "Effects elsewhere": "T05's card must be split if group A is accepted, so that T17 need not wait for the envelope's plaintext".
T05c keeps its letter, because SCR-037 names it, so the plaintext becomes T05d. In the table of "Why the card is split", the row T05b is
replaced by two:

> | **T05b** | the routing record in `inkfold-wire`: its type, its encoder, its reader | proptest and fuzz (`routing_decode`) | SCR-047 |
> | T05d | the envelope's plaintext, as types with their encoding and limits | proptest and fuzz (`envelope_decode` widened to the plaintext) | `spec/wire/*.rs`; SCR-004 (not written); OP-7 to OP-9; the evidence of gate G3 for `postcard` |

In the row T05c, "the choice of a bucket and its number" becomes "the choice of a bucket", and it waits for OP-10 only.

The paragraph "T05b, the two structures" is replaced by:

> **T05b, the routing record.** SCR-047 has every byte, every refusal and tests 1 to 20. Nothing else is built.
>
> *Owns:* in `crates/inkfold-wire/`, one new module with the record, its reader, its encoder and an error type of its own, its tests, and the lines of
> `src/lib.rs` that name it; `fuzz/fuzz_targets/routing_decode.rs`, its entry in `fuzz/Cargo.toml`, its seeds in `fuzz/seeds/` with names that
> begin with `routing.`, and its words in `fuzz/words.dict`. In `crates/inkfold-envelope/src/lib.rs`, two comments only: the one that says that the fields come with T05b, and the one
> on `BUCKET_SIZES` that says that the numbers are not decided. In `xtask/src/gates.rs`, `("inkfold-wire", "routing_decode")` and the length of the list; in
> `xtask/gates.txt`, the `fuzz-smoke` line. `plan/status/T05b.md`.
>
> *Shape:* the reader uses the `Budget` of `inkfold-wire`. The record derives neither `Serialize` nor `Deserialize`: the rules of that crate
> for JSON types do not apply to it. The mailbox and the bucket are types that hold the allowed values only. `Debug` is written by hand and shows no field. The byte
> order stands in one place.
>
> *Dependencies:* none new. No line of `xtask/layers.txt` changes. `allow inkfold-ingest inkfold-wire` (SCR-037) comes with T17a.
>
> *Not in this card:* the plaintext, padding, picking a bucket, reading a clock, making an id, comparing the ids with any other copy, joining the record to `seal`, a vector file.
>
> **T05d, the envelope's plaintext.** The plaintext of B5.2 step 3 as types, in `inkfold-envelope`, with an encoder and a decoder that takes a `Budget` and
> refuses bytes left over and a value out of range. It adds the accepted line `allow inkfold-envelope postcard serde` (SCR-037, group C). The fuzz target `envelope_decode` is widened to it. An outline, not to be built.

To the paragraph "T05c, padding" is added:

> It owes the test that index `i` of `BUCKET_SIZES` is bucket `i` of `inkfold-wire` (SCR-047).

In "Which later cards each part unblocks", T17 and T19 stay with T05b, without "but see OP-4", and T12, T24 and T49 wait for T05b and T05d.

**Other lines of card T05 that go stale** (line numbers of the file on `69-t05a-envelope` at `4011c60`):

| Line | Now | After |
|---|---|---|
| 4 to 5, 225 | T05b and T05c are the outlines | T05c and T05d are. T05b is released when the CTO says so |
| 44, 46 | the bucket's number and the bytes of the record are not fixed | Fixed, by SCR-047 |
| 55 | `spec/wire/*.rs`, "each field of the two structures", for T05b | The plaintext only, for T05d |
| 56 | `vectors/envelope.json` and `vectors/routing.json`, for T05b | The envelope's for T05a and T05d, the record's for T05b |
| 127 | "both are open (OP-5, OP-10)" | The number is fixed; picking a bucket is open (OP-10) |
| 163, 164 | `postcard` and `serde`, for T05b | For T05d |
| 30 | "T05b adds types in front of T05a" | T05d does |
| 162 | `inkfold-wire` as a dependency of `inkfold-envelope`, "T05b only" | T05b does not touch that crate's dependencies |

**SCR-037's "T05b".** Where it means the envelope's plaintext, it now reads T05d: gap 8 in its table, group C in "What each decision unblocks", and "the first card that
uses" the line `allow inkfold-envelope postcard serde`. In group A it means the routing record and stays T05b. SCR-037 is not edited.

*The fuzz gate.* `routing_decode` is one more target than `main` has when the card is built, and the seconds for each follow from the count
(`fuzz_seconds` in `xtask/src/gates.rs`).

## Effects elsewhere

- **SCR-044.** Nothing in it changes. With a version 1 record, `routing` has 39 bytes and `hdr_len` is 117 + 39 = 156 = `0x009c`. Its bound of 65,418
  bytes stays the spool's own, because the spool does not look inside. The `routing` of its two example files, 5 bytes and none, is no valid record.
- **SCR-046 and T05a.** `seal` and `open` take the routing bytes as they are. The caller hands the encoder's bytes to `seal` in
  `RoutingBytes`, and nothing more is built for it. In `plan/status/T05a.md` the sentence "**T05b** adds types in front of `seal` and behind `open`" is then true of T05d
  only. In the code, nothing changes but the two comments.
- **Card T17** (draft). Its OP-4 is answered. Its OP-7 stays open, and its recommendation, to store by the outer ids, holds until it is decided.
- **SCR-038** (draft). Its decision 1 has the same unit and start for `email.received_hour`, so neither has to give way. Its decision 7 lets T17a take a decoder from
  its caller; that is no longer needed.
- **SCR-004 and SCR-006** (not written). Each owes a check or an answer named under "What this does not decide".
- **Card T12c4.** It makes the record from the verdict (`mailbox_hint`), the clock, the bucket of T05c and the two ids. P7 and P13 bind it, and it
  carries test 21.
- **Layer lines.** `inkfold-wire` needs none for the record. Whoever makes or reads one needs a line for `inkfold-wire`:

  | Line | Card that adds it | Accepted? |
  |---|---|---|
  | `allow inkfold-ingest inkfold-wire` | T17a, which reads the record | Yes, SCR-037, group A. Not in `xtask/layers.txt` yet |
  | `inkfold-wire` in the line of `edge-smtpd`, which on `main` has `inkfold-smtp-codec inkfold-obs tokio` | T12c4, which makes the record | **No accepted text gives it** |
  | `inkfold-wire` for `edge-out`, which has no line at all | T24, if it makes the record of a bounce ("sealed like inbound mail", B5.4) | **No accepted text gives it** |
  | `inkfold-wire` for the import tool, which B4 does not list | T49, if it makes the record of an imported message | **No accepted text gives it** |

  SCR-037 leaves "The lines of the other binaries" to their cards and points to SCR-011, Change 3, which is a draft.
- **`spec/crypto.md`** (draft). 4.7 becomes exact but for O-21. Point 1 of section 5's list, "The postcard form of the routing record", goes.
- **`contracts.lock`.** No change: no file under `spec/` or `vectors/` is added.
- **Stored data.** None to convert: no code writes a routing record today (*observed* on `main` at `89eb5b7`).

## Not checked

- No code of the project was run and none was written. The layout, both examples, and the cases of tests 1 to 4, 6 to 15, 18 and 19 were run against a small model, written for this request outside the repository by the same author. It is no independent check.
- SCR-007, SCR-036, SCR-037, SCR-038 and SCR-043 were read in the parts named here and not whole. So were cards T12, T14, T15 and T17.
- Whether card T19 reads the record or only the two columns. `allow inkfold-jmap inkfold-wire` is accepted either way (SCR-037, group A).
- That a client cannot get the routing bytes was read from the example in B5.6 only. `spec/jmap.md` does not exist.
- No outside standard was opened. No cryptographer has read this.

## The row in `docs/company/decisions.md`

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | SCR-047 accepted: the bytes of the routing record. Exactly 39 bytes in the order of B5.2: `v` (1), the account (16), the mailbox (1; Inbox 0, Junk 1), the hour (a big-endian `u32`, Unix time in seconds divided by 3,600, rounded down), the bucket (1; 0 for 4 KiB to 7 for 64 MiB) and the delivery id (16). A reader takes a `Budget`, checks in one order and refuses with one of six kinds of error. The edge makes the record and the two ids beside it from one pair of values, and nobody compares them yet: the client's check is owed with SCR-006, the vault's with card T17 and SCR-004. Card T05 is split again: T05b is the record alone, and the envelope's plaintext becomes T05d. | CTO, under the CEO's delegation | B5.2 names the fields and gives no bytes, and the bytes are the associated data of the envelope, so T05b and T17a could not be built. A layout by hand, although the SCR-036 and SCR-037 rows reject one: those were for bodies with fields of variable length and for types shared by many crates. This record is six fields of fixed width, so a hand layout has one form for each value and nothing to parse, as in SCR-044 and SCR-046; SCR-037, group A, says of this record that a fixed layout by hand in `inkfold-wire` "needs nothing more", and that postcard would need a line that reaches every client and the relay. One Fable 5.2 check of the draft, a second read by the same checker of the changes made after it, and the CTO's read of the whole text; after the second read the CTO changed only what its findings D1 to D5 asked for, the sentence on the fuzz gate, the status lines and this row. A protected part (the sealing format). Not reviewed by a cryptographer. | Postcard; a comparison of the ids at ingest in this request (it changes no byte, touches the EVP semantics, and needs a `Nack` code and an end for the refused record that no accepted text gives). | Thirteen values and rules (P1 to P13) are this request's own, because no accepted text gave them. After real mail is stored, P2 to P5 and P8 change only with a new `v`, and the place of `v` cannot change. |
