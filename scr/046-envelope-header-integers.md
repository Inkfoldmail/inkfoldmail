# SCR-046: The two integers of the sealed envelope's header

- Status: accepted by the CTO under the CEO's delegation on 2026-12-29, after one Fable 5.2 check of the first text ("accept after fixes"), the same checker's diff-only read of the corrected text ("accept"), and the CTO's read of the whole text. It is a wire format: **not reviewed by a cryptographer**, and the review of B6.9 stays owed before real mail. `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: CTO (Fable 5.2), drafted by an agent (Opus 5.6)
- Spec sections changed: B5.2, step 3 "Envelope": added text after the layout. The layout itself stays
- Protected parts touched: B0.9, "the sealing format (B5.2)"
- Human review needed: the CTO accepts it under the CEO's delegation (`CLAUDE.md`, the SCR rule), after a Fable 5.2 check.
  It is a wire format, so the review of B6.9 stays owed before real mail. **Not reviewed by a cryptographer**
- Sources: B0.8 (D2), B1.2 (INV-5), B5.2, B6.6 and B7; `spec/crypto.md` (draft), 4.6, O-01, O-14 and O-15; SCR-007
  part 1 (Changes 2, 4 and 10; "Effects elsewhere"); SCR-036 (decision 1); SCR-044 (accepted, on branch `60-card-t14b`, not
  on `main`); the draft of card T05 (branch `25-card-t05`, local), OP-2 and deliverable 2; the drafts of cards T12
  (branch `61-card-t12bc`) and T17 (branch `37-card-t17`, local); `hpke.rs` and `labels.rs` in
  `inkfold-crypto`, on `main` at `2f77901`; the Fable 5.2 check of this request and the CTO's rulings on it, 2026-12-29

## Summary

The header of the sealed envelope has two `u16` fields, and B5.2 gives no byte order for them. Two engineers would write
different bytes, so card T05a cannot be built. This request makes both big-endian. It also fixes the order of a
reader's checks: an unknown suite, a suite that is not the suite of the caller's key and a length that is not the
suite's are each refused before HPKE is called.

*Observed* marks what was read in a file, which is named. *Worked out* marks a sum or a step of logic, which is shown.
*Judgment* marks an opinion. *Reading* means that the spec is silent and the sentence is how this request reads it.

## The problem

All *observed*:

- B5.2 step 3: `"VE" | ver 0x01 | suite u16 | enc_len u16 | enc | ct`. No byte order.
- B7: "Envelope and routing decoders reject unknown versions." It says nothing about an unknown suite or a wrong length.
- `spec/crypto.md`, 4.6: "Failure cases for a reader are not stated beyond those of section 4.4." Section 4.4 is HPKE.
- SCR-007, "Effects elsewhere", leaves "the integers of the `"VE"` header (O-15)" to SCR-004. `scr/README.md` has SCR-004
  as "Not written".

## The decisions

All were recommendations until this request was accepted.

### 1. Both integers are big-endian

**`suite` and `enc_len` are big-endian `u16`.**

*Why.* It is the order that the accepted requests name (*observed*; SCR-044 is accepted by the CTO on a branch and is
not on `main`). None of them covers this header, and SCR-007 part 1 is accepted for building with test keys only:

- SCR-007, Change 10, stores the same number beside the MEK: "The HPKE suite number of B6.6 as a big-endian u16". One number
  then has the same two bytes in both places.
- SCR-007, Change 2: "Unsigned integer | Big-endian, at the width that the object's definition states". It is about signed
  bytes and associated data, and leaves out "the envelope's associated data".
- SCR-036, decision 1, for the length of an EVP frame: "Big-endian, four bytes."
- SCR-044, decision 1, for the spool file: "Integers are big-endian at their width."

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) Big-endian (recommended)** | One order for every integer of fixed width that the project writes out by hand | None |
| (b) Little-endian | A second order beside the others, and a value to turn round between the MEK and the envelope | Stored envelopes keep it, so a change needs a new `ver` |

*Judgment*, high confidence. What would change it: an accepted text that names the other order for this header. None was
found.

### 2. An unknown suite and a wrong `enc_len` are format errors

**A reader refuses a `suite` that B6.6 does not list, and an `enc_len` that is not the length of an encapsulation of the
named suite. It does so before any call to HPKE. Each of the two refusals is an error of its
own kind (decision 4 and the proposed text list all seven).**

What the code gives (*observed*, `hpke.rs`): in `Suite::encapsulation_len`, "`Self::X25519 => 32`" (`0x0001`) and
"`Self::XWing => 1120`" (`0x0002`). `open` compares the length itself, before it calls the library, and answers `EncapsulationLength`. So
a wrong length never opens an envelope today either. What is new is where it is refused, and the name of the error.

*Why here and not in `open`:*

- The envelope's associated data is `routing_bytes` only (B5.2), so the header is not in it. With this rule, and those for the magic
  and `ver`, a header has exactly one valid form for each suite (*worked out*: every one of its seven bytes is compared with a
  fixed value). With the check for the wrong suite in decision 4, one valid header cannot be swapped for the other, and a
  changed header is refused without leaning on HPKE. This does not answer whether the header is authenticated (decision 3).
  It holds only while each suite has one fixed length of `enc`. A suite without one brings the question back.
- The rule needs no private key, only the suite of the key. A reader that is given no suite is not defined here.
- An unknown suite has to be refused here in any case. `open` takes a `Suite`, which has two values, and `hpke.rs` has
  no way from a number to a `Suite` (*observed*).

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) Refuse both in the reader (recommended)** | One comparison more, with `Suite::encapsulation_len`. The two lengths are not written out again | Suite `0x0003` (B6.6) brings its own length. An older reader refuses it as unknown |
| (b) Refuse the suite, leave `enc_len` to `open` (the draft of T05) | One comparison less. The format rests on a check in another crate | The same bytes. Whoever changes `open` must know that the format needs its check |
| (c) Drop `enc_len`, since the suite fixes it | One field less | Changes the layout that B5.2 fixes. Out of proportion here |

*Judgment*, high confidence for the suite, medium for `enc_len`: (a) and (b) accept the same envelopes. What would change
it: a suite whose encapsulation has no fixed length.

### 3. SCR-004 keeps the rest of O-15

**This request takes two things from O-15: the byte order, and what a reader does with a wrong `enc_len`. Everything else
in O-15 stays with SCR-004:**

- how the edge learns which suite a `mek_pub` belongs to;
- whether the header is authenticated;
- what `content_sha256` covers, before or after padding;
- whether V1 allows suite `0x0002` only.

*How the texts join.* SCR-007, line 377, on the byte order of `LP` in the edge seal: "SCR-004 decides, with the rest of
the edge seal (O-13) and the integers of the `"VE"` header (O-15)." Once this is accepted, read that line without its last
part: the integers are decided here. The `LP` of B5.2 step 7 and O-13 stay with SCR-004. SCR-007 is not edited. The row of SCR-004
in `scr/README.md` does not name the header, so it stays too.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) Only these two points (recommended)** | T05a can be built | SCR-004 finds the header fixed, and may still ask for a new `ver` |
| (b) All of O-15 here | T05a waits for questions about the KeyBundle and the padding that it does not touch | One request less |
| (c) Wait for SCR-004 | T05a waits for the redesigns | The same |

*Judgment*, high confidence. What would change it: an answer in SCR-004 that alters the first seven bytes.

### 4. The order of a reader's checks

**A reader takes a `Budget` and checks in this order. It stops at the first refusal.**

1. The length of the whole container is charged to the `Budget`. If the budget does not cover it, nothing is read: over the budget.
2. Fewer than 7 bytes: cut short.
3. The magic is not `"VE"`: wrong magic.
4. `ver` is not `0x01`: unknown version (B7).
5. `suite` is not in B6.6: unknown suite. If it is listed but is not the suite of the caller's key: wrong suite.
6. `enc_len` is not the length that the suite fixes: wrong length.
7. Fewer than `enc_len` bytes follow the header: cut short.
8. Only now HPKE. `ct` is all that follows `enc`.

**No memory is reserved on the word of `enc_len`, and no byte is taken by it before step 7.**

- *Why this order.* `ver` comes before every field whose meaning it could change, as in SCR-044, decision 2 (accepted, not on
  `main`). `suite` comes before `enc_len`, because it says what `enc_len` must be. INV-5: "Every untrusted parser is bounded in bytes, items, depth and
  time". The format has no items, no depth and no loop, so bytes are enough (*worked out*).
- ***The wrong suite* is a rule that no spec text has.** It is a *reading* in the draft of T05, and this request would put it into
  B5.2. Private keys of both suites have 32 bytes (`hpke.rs`, `PRIVATE_KEY_LEN`), so the key's length does not show the
  mistake. Without the rule, a key could be used under the other suite's algorithm. The other way is to leave it to the card.
  Ruled by the CTO: yes (ruling 2, below).
- *What the rule binds later.* A key has one suite. A move to `0x0003` therefore means a new MEK, and the old key still opens
  only envelopes of its own suite.
- *Why seven kinds of error, when SCR-007, Change 4, has one.* Change 4 is about a stored wrap of the ARK. Its text: "A refusal
  before opening and a failure to open are two different errors, `Refused` and `Open`." `Refused` covers, among others, a wrong length or first
  byte, a `factor_kind` or `factor_id` that is not the caller's, and a version below the caller's lowest. Change 4 gives no reason
  against telling these apart (*observed*). Here they are told apart, because no refusal depends on a secret:
  - *Over the budget* and *cut short* depend on the container's length, the caller's budget and `enc_len`. The other five
    depend on header bytes, which stand in the clear, and *wrong suite* also on the suite of the caller's key (*worked out*
    from the steps above). No step reads a byte of the key.
  - The suite of the key is no secret either. The vault relays the KeyBundle that holds `mek_pub` (B5.1 for the field, B5.3 for the relay), and the length of a public key
    shows its suite: 32 bytes for `0x0001` and 1,216 for `0x0002` (*observed*, `Suite::public_key_len`).
  - So the kind of error tells nothing that is secret (*judgment*, as in the Fable 5.2 check). HPKE still gives one error, `Open`, for a
    message that does not open.
  - *Limit.* If a later suite has a public key of the same length as another, the length no longer tells the two apart. The
    request that adds the suite looks at this again.
- *A `ct` that is too short* needs no rule. HPKE refuses it with `Open` (the test `a_ciphertext_cut_short_is_refused`).
- *Nothing can be left over*, since `ct` has no length of its own (*reading* of the layout).
- *No limit is set.* No accepted text caps an envelope. The caller gives the number (T05, OP-9).

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) One fixed order (recommended)** | Each test knows which error to expect | A new `ver` is reported as that, whatever follows it, in any container of 7 bytes or more |
| (b) The same refusals in any order | Free choice. An input with two faults gives different errors in two readers | A new version may be reported as a wrong length |

*Judgment*, high confidence. What would change it: a reader that gets the envelope in pieces. None is planned here.

## Proposed text for B5.2

In step 3, after the layout and before "The postcard plaintext is":

> `suite` and `enc_len` are big-endian. `suite` is a number of B6.6, and `enc_len` is the length of `enc`, which the suite
> fixes: 32 for `0x0001` and 1,120 for `0x0002`. `ct` is everything after `enc`.
>
> A reader takes a `Budget`, checks in this order, and stops at the first refusal. The length of the container is
> charged to the budget, and a container that the budget does not cover is refused before a byte of it is read. Fewer
> than 7 bytes are refused as cut short. A wrong magic is refused. Another `ver` is refused as an unknown version. A
> `suite` that B6.6 does not list is refused as an unknown suite. A listed `suite` that is not the suite of the
> caller's key is refused as a wrong suite. An `enc_len` that is not the suite's is refused as a wrong length. Fewer
> than `enc_len` bytes after the header are refused as cut short. Only then is HPKE called. Nothing is reserved on
> the word of `enc_len`. These are seven kinds of error, each different from the others and from a failure of HPKE:
> over the budget, cut short, wrong magic, unknown version, unknown suite, wrong suite and wrong length.

## The layout

`N` is `enc_len`. The offsets are *worked out* from the widths in B5.2: 2 + 1 + 2 + 2 = 7.

| Offset | Length | Field | Suite `0x0001` | Suite `0x0002` |
|---|---|---|---|---|
| 0 | 2 | magic | `56 45` | `56 45` |
| 2 | 1 | `ver` | `01` | `01` |
| 3 | 2 | `suite` | `00 01` | `00 02` |
| 5 | 2 | `enc_len` = N | `00 20` | `04 60` |
| 7 | N | `enc` | 32 bytes | 1,120 bytes |
| 7 + N | the rest | `ct` | from offset 39 | from offset 1,127 |

*Worked out:* 32 = 2 × 16, so `00 20`. 1,120 = 4 × 256 + 96, and 96 = 6 × 16, so `04 60`. 7 + 32 = 39 and
7 + 1,120 = 1,127.

## One example, byte by byte

A made-up envelope under suite `0x0002`. *Worked out* by hand.

| Offset | Byte | What it is |
|---|---|---|
| 0 | `56` | `V` |
| 1 | `45` | `E` |
| 2 | `01` | version 1 |
| 3 | `00` | `suite`, high byte |
| 4 | `02` | `suite`, low byte: `0x0002` |
| 5 | `04` | `enc_len`, high byte: 4 × 256 = 1,024 |
| 6 | `60` | `enc_len`, low byte: 96. Together 1,120 |
| 7 to 1,126 | not shown | `enc`: whatever HPKE gives. It is new at each seal |
| from 1,127 | not shown | `ct`: whatever HPKE gives |

The header is `56 45 01 00 02 04 60`. In little-endian it would be `56 45 01 02 00 60 04`. This reader refuses that as an
unknown suite, `0x0200`.

## Tests that card T05a carries

The names can be improved; the cases cannot be dropped. "Refused before HPKE" means that the error is the reader's own
and not an `HpkeError`.

1. For each suite, the first seven bytes of a sealed envelope are those of the table above. The test writes them out as
   literals.
2. For each suite, each of the seven header bytes is changed to each of its 255 other values. All are refused before HPKE,
   each with the error that decision 4 names.
3. Suites `0x0000`, `0x0003`, `0x0100`, `0x0200` and `0xffff`: unknown suite.
4. A listed suite that is not the one of the caller's key, in both directions: wrong suite.
5. For each suite, an `enc_len` of 0, one less, one more, the other suite's length, the two bytes swapped, and 65,535: a wrong
   length. Each with enough bytes behind it, so that only the length is wrong.
6. A container cut at every length. Below 7 bytes, and below 7 + `enc_len`: cut short, before HPKE. From there on: `Open`.
7. Inputs with two faults give the error that comes first in decision 4. One case for each neighbouring pair of steps that can
   both fail.
8. `inv_5_…`: a budget of exactly the container's length passes, and one byte less is refused as over the budget,
   also for an input whose magic is wrong.
9. `inv_5_…`: a header of seven bytes with `enc_len` 65,535, and one with the suite's own length and nothing behind it, are
   refused and no panic follows. That nothing is reserved is shown by the code, which borrows from the input; the review
   checks it.
10. The fuzz target `envelope_decode` has seeds with both headers, and with the swapped one.

## What this does not decide

- The rest of O-15 (decision 3), and re-wrapping (O-14).
- The bytes of the routing record and of the envelope's plaintext, and any cap on the envelope (T05, OP-6, OP-7 and OP-9).
- The byte order of `LP` in the edge seal (O-01 for B5.2 step 7, O-13).
- Which suite a sealer picks. The caller names it.
- The label, which is `labels::ENVELOPE` on `main`, and `info` and `aad`, which stay as B5.2 has them.
- B7. Its sentence on unknown versions stays as it is, and the rule on suites stands in B5.2.

## Effects elsewhere

- **Card T05a.** OP-2 is answered. Deliverable 2 says "An `enc_len` that is not the suite's needs no rule here: `hpke::open`
  refuses it with `EncapsulationLength`." That sentence goes, and the list of errors gains this one. The step from a number to a
  `Suite` is written in `inkfold-envelope`, because the card may not touch `hpke.rs`.
- **SCR-004.** It no longer owns the two integers. It keeps what decision 3 lists. Whoever applies this request and SCR-004
  to B5.2 step 3 joins the texts. This text stands between the layout and the plaintext sentence.
- **`spec/crypto.md`.** O-15 loses the byte order and the last point of its "Silent on". The row 'Integers in `"VE"`' in section 5
  gets the order. 4.6 gets the failure cases.
- **Card T12c4** (seal and store). It gets the container from T05a and writes no header of its own. It still waits for the
  suite of a `mek_pub`.
- **Card T17** (ingest). No effect: its draft lists "reading the envelope" as not in the card, and does not allow
  `inkfold-envelope` in T17a. The vault keeps the bytes as they are, so a wrong header is found by the client.
- **The spool file.** No effect: it carries the envelope as bytes, with its length in `lens` (B5.3). In `SealedRecord` it is
  `envelope: Vec<u8>` (B5.2).
- **Stored data.** None to convert: `inkfold-envelope` is empty on `main` (*observed*).

## Not checked

- No code of the project was run. The headers are worked out by hand, and a one-line script that packs the numbers gave the
  same bytes. The lengths are read in `hpke.rs`.
- `spec/crypto.md`, SCR-007 and SCR-036 were read by the drafter in the parts that touch this header. The Fable
  5.2 check read them whole and found no sentence that contradicts a decision here. The drafts of T12 and T17
  were read only where they name the envelope. Card T33, which O-15 also lists as blocked, was not looked at.
- The length of the tag and the smallest `ct` are not stated here, because no text read for this gives them for the envelope.
- No outside standard was opened.

## Ruled by the CTO

Both on 2026-12-29, as recommended. The request was accepted on the same day (the status line).

1. **Ruled: yes.** The reader refuses a wrong `enc_len` before any call to HPKE, and does not leave it to `open` (decision 2,
   option (a)). Both ways accept the same envelopes.
2. **Ruled: yes.** The "wrong suite" rule belongs in B5.2, and it is an error of its own. A client that holds keys of two
   suites can then tell "take the key of the other suite" from "this app is too old". Two keys of one suite are not told
   apart by the header; that is O-12.
