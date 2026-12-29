# SCR-085: What the vault answers to a record it does not store, and its check of the two ids

- Status: **proposed.** The CTO has taken points S1 to S5 as the working reading on 2026-12-29 ("Rulings"). It is accepted only after the independent check of a protected part is back. Cards may be built on it until then, and T17b2 merges only after the acceptance. `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.3 ("Semantics", the frame `Nack`)
- Protected parts touched: B0.9, EVP semantics (B5.3). The commit order (B5.5) and the sealing format (B5.2) are applied and not changed
- Human review needed: none beyond the CTO, after the independent check that a protected part gets. Nothing here is cryptographic
- Sources, accepted: B3.2, B3.3, B5.3, B5.5; SCR-036, 038, 043, 047, 054, 055, 061. Not authority: AF-11, VB-20, ruling X-64 and X-67 ("working reading … not in force"), ADR-019 (proposed)
- Contract files: none changes, so `contracts.lock` needs no line
- Line numbers: `main` at `d3b5077`; the quoted files are the same at `783eb9e`

*Worked out* is arithmetic or derived from the quoted text. *Judgment* has no source.

## Summary

SCR-004 is not written and waits for three redesigns. Card T17b needs four small things that accepted texts leave to it: a code for each refusal, a value for
`retry_after_s`, the answer to a routing record that cannot be read, and the check that the ids inside `routing` are those beside it. This request takes those
four, one point on counting, and a correction to the memory table of SCR-054. Everything else stays with SCR-004.

Why it cannot wait: "T17b does not ship without it" (`scr/061-jmap-methods.md:695`), and nine results of the insert have no answer that T17b may use
(`scr/038-account-database-for-mail-from-the-edge.md:283`).

## Decisions

### 1. The check: the ids in `routing` must be the ids beside it

At the `Deliver` frame, before a byte of a part is used, the vault reads `routing` with the reader of SCR-047. It refuses the record with `Nack` if the reader
refuses it, if `account_uuid` is not `account`, or if `delivery_id` is not `delivery_id`.

| Option | If the two differ | Cost |
|---|---|---|
| **(a) Refuse with `Nack` (recommended)** | Nothing is stored in a wrong account. The edge keeps the mail | The record is tried every 600 s and keeps its place in the edge's table, until somebody acts (SCR-043, open question 1) |
| (b) Store by the ids beside it | One account's hour, bucket and id lie in another's database, and the edge deletes its copy: "the mail is lost to its owner" (`scr/061`, 3.1) | None that shows |
| (c) Store by the ids inside | The `Ack` must carry the outer ids, so the edge deletes a file for a record that was stored under another key | The key of a repeat is no longer the one of B5.3 |

- **It finds a fault and not a lie.** "a hostile edge writes both copies as it likes" (`scr/047-routing-record-bytes.md:276`). It is no defence against a compromised edge, and no text may call it one.
- A real repeat always passes: a spool file does not change, and SCR-047 closes the set of records that `v` = 1 accepts. So the check in front of the look-up of the id never costs a stored record its `Ack` (*worked out*).
- The check of hour and bucket against anything else is not added.

*Confidence:* high for (a) over (b). *What would change it:* a rule that ends a bad record at the edge would remove the cost of (a).

### 2. The codes

**No code allows the edge to delete a record.** An unknown code, 0 included, means "try later" (SCR-043, sentence 7, which stays true for every code here).

| `code` | Name | The vault says it when | Who can do something |
|---|---|---|---|
| 1 | vault full | result 3, no space left | the operator |
| 2 | mailbox full | result 5, over the quota | the member, or an administrator |
| 3 | no such account | result 7 | the operator |
| 4 | account not ready | result 6, no mailbox; result 4, not migrated, while no migration runs | the member's first device; the operator |
| 5 | try again | result 8, busy; 10, the body failed (a stopped record too); 11, the blob file is gone; four records in work; a copy whose first delivery was not stored | nobody: it passes |
| 6 | bad record | over the limits of SCR-054; `routing` cannot be read; the ids differ | the operator: a fault of the edge |
| 7 | vault failure | 9, over the budget (our own mistake: the limits were checked before); 12, the commit failed; 13, any other failure; the thread of the record ended without a result | the operator |

- Results are those of SCR-038, decision 5. Results 1 and 2 are `Ack`. Result 4 while a migration runs has no answer (B5.3).
- 0 is never sent, so that a forgotten value shows. Numbers from 8 on are free, and a new one needs no new `proto`, because an unknown code already has a meaning (*judgment*).
- `CommitFailed` is 7 and not 5: the mail comes again either way, and a commit that fails for another reason than space is something an operator must hear of.
- The ids of the record go into the answer as they stood **beside** `routing`, also for code 6: the edge knows the record by these.

| Option | For | Against |
|---|---|---|
| **(a) Seven codes by who can act (recommended)** | AF-11 asks for "distinct codes for over quota, disk full and migration" | Code 2 tells the edge that a mailbox is full |
| (b) One code | Least to build | SCR-047 and SCR-061 ask for a code for the check; a full disk and a full mailbox look alike for ever |
| (c) One for each of the 13 results | Nothing is merged | The edge would learn the inside of the store, and nobody acts on the difference |

*What a compromised edge learns.* It can already ask whether an account exists and, "by repeating it with other sizes, the free space" (`scr/038…:364`). With (a) it need not guess. B5.1's `452 4.2.2` needs
the same fact at the edge (AF-11, not built). *Judgment*, and the ruling on S3 rests on it. What would change it: a wish to hide quota state from the edge; then 2 becomes 5.

### 3. `retry_after_s` is 0

**The vault sends `retry_after_s` 0 with every `Nack` in this version.** Then the record waits its own step: 5, 10, … 600 s (SCR-043, sentences 5 and 6).

| Option | Cost |
|---|---|
| **(a) The vault writes 0 (recommended)** | With a full disk a new record is sent about 150 times in its first day in place of 144 (*worked out*: 8 sends in the first 635 s, then one each 600 s) |
| (b) 600 for codes 1, 2, 3, 4 and 6 | A number for a gain of 4%. A disk that has room again after a minute waits ten |
| (c) (a), and the edge takes at most 600 | Guards against a vault that is wrong. It changes `Window::nack` and these merged tests: in `crates/inkfold-evp/tests/sending/window.rs` `the_longest_wait_a_nack_can_ask_for_is_taken_as_sent`, `a_nack_with_a_long_wait_is_one_step_of_the_backoff_too`, and the model in `link.rs`; in `edge-spool` the tests that pass 900 and 7,200. A card of T15 would own it, not T17 |

The bound that SCR-043 left open ("136 years at most") has no case left while the only vault writes a constant 0. **A later request that sends another value brings the bound with it.** High confidence.

### 4. A place is taken until the call into the store has returned

SCR-055 allows "at most four records at a time" in work for each edge key, "those of ended links included". SCR-054 says: "A record of an ended link that had not
arrived whole is dropped and takes no place" (`scr/054-deliver-bytes.md:239`).

*The gap.* When the disk hangs, the call that writes the body does not come back, although the link is gone. That call still holds up to 1,113,994 bytes of small
fields (SCR-054, "Memory") and a thread. If its place were free, a flapping link would add four such calls each time, without end. This breaks INV-5 and the test that both requests ask for ("memory stays flat").

**Added: a record keeps its place until the call into the store has returned.** For a link that is cut on a healthy disk this is a moment. Any further delivery of the same record meanwhile is a copy of it (SCR-055).

*Other way:* a second count for such calls. One more number for the same limit. High confidence in the gap, high in the remedy.

### 5. The order

SCR-054, decision 8, with two rows put in. Rows 1 to 4 (close) and 6 to 9 are unchanged.

| # | Check | Then |
|---|---|---|
| 5 | The limits | `Nack` 6 |
| **5a** | `routing` cannot be read | `Nack` 6 |
| **5b** | An id differs | `Nack` 6 |
| 6 | A copy of a record in work | The answer of that record: `Ack` if it is stored, else `Nack` 5 |
| 7 | Four in work | `Nack` 5 |
| 8, 9 | What the store says | Decision 2 |

A known id is asked for in row 8, so after the check. While a migration runs, rows 5a to 9 are not reached: the vault reads the record to its end, keeps nothing and does not answer.

## Worked bytes

`Nack` for `delivery_id` `00` to `0f` and account `a0` to `af`, code 6, by SCR-036 (*worked out*: `len` is 1 + 16 + 16 + 1 + 1 = 35, the smallest):

```
00 00 00 23 83
00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af
00 06
```

No byte of a frame changes, and no limit.

## Tests that the build cards carry

| # | Test | Card |
|---|---|---|
| 1 | Each of the 13 results gives the answer of decision 2; a new result does not compile until somebody decides | T17a |
| 2 | Record 1 of SCR-047 with each byte of the two ids changed, on either side: `Nack` 6 with the outer ids, no message, and no file of the inner account changes | T17b2, T17a |
| 3 | A `routing` for each error of SCR-047's reader: `Nack` 6; the link stays, and the next record is stored | T17b2, T17b3 |
| 4 | The bytes above | T17b3 |
| 5 | Calls into the store that hang, records that are not whole, 1,000 links one after another: never more than four calls | T17b2, T17b4 |
| 6 | The buffer of the reader with a `SubmissionKey` of the largest size between two pieces: 1,048,580 bytes, and no more ("Effects elsewhere") | T17b1 |

## Text the spec gains, B5.3, "Semantics"

> The vault reads `routing` when the `Deliver` frame has arrived. If it cannot be read, or if its account or its delivery id is not the one beside it, the vault stores nothing and answers `Nack`. This finds a fault of the edge and does not protect against a hostile one.
>
> `code` in a `Nack` is 1 (the vault has no space), 2 (over the quota), 3 (no such account), 4 (the account cannot take mail yet), 5 (try again), 6 (a bad record) or 7 (another failure of the vault). 0 is never sent. The edge treats every code, also an unknown one, as "try later", and none allows it to delete a record. `retry_after_s` is 0 in this version.
>
> A record is in work until the vault's call into its store has returned, also when its link has ended and it had not arrived whole.

The last sentence replaces "is dropped and takes no place" in SCR-054's section "Memory" for that case.

## What this does not decide

What ends a record that is refused for ever (SCR-043, open question 1; X-64 and X-67 are not in force); what the edge does with a code beyond "try later", and `452 4.2.2` at `RCPT` (AF-11); a
suspended account (no accepted text says that ingest should know of it, and it does not); the edge seal at ingest (O-13; the vault may not link `inkfold-crypto`); how a delivery id is made (AF-09); the mail of an account that has ended;
the rest of SCR-004.

## Effects elsewhere

- **SCR-004** loses these points. **SCR-047**, "What this does not decide", point 2 and the answer to an unreadable record: decided here. **SCR-061**, 3.1: the vault's check exists.
- **`crates/inkfold-evp/src/frame.rs`**: the comment on `Nack` ("No text gives `code` a meaning yet") is corrected once this request is accepted, by T17b1 or, if that is merged before, by T17b2.
- **ADR-019** (proposed), point 7, calls "no such account" final. Here it is not.

### The memory table of SCR-054, corrected

SCR-054 counts 131,083 bytes for the reader: one whole piece (65,544) and its second form (65,539). It left out that another frame may stand between two pieces of a record. The largest is a `SubmissionKey`, with a `len` of 1,048,576 (SCR-036, decision 8). *Worked out:* the whole frame is 4 + 1,048,576 = 1,048,580 bytes, and its body, without `len` and type, is encoded again in 1,048,575. **Together 2,097,155.**

| Name | In SCR-054 | Corrected | Of 120 MB |
|---|---|---|---|
| M-fields | 4,455,976 | 4,455,976 | 3.7% |
| M-reader | 4,587,059 | **6,553,131** | 5.5% |
| M-copies | 9,043,035 | **11,009,107** | 9.2% |

- These are the lengths of what is held. They are true only if the reader's buffer never has more room than its frame. The buffer of `Incoming` grows as a `Vec` does, so a frame that comes in small reads can take nearly twice its size. T17b1 bounds the growth and measures the buffer in a test.
- The reader exists once for each link. No limit and no frame changes. A smaller limit for `SubmissionKey` would remove most of it; nobody has measured a real one, and it is not proposed here.
- The pieces on their way to the disk are not in either column: with two for each of the four records, 524,288 bytes more, 11,533,395 together (card T17b2).

## Rulings

By the CTO on 2026-12-29, as the working reading. *Judgment* unless marked.


| # | Point | Ruling | Confidence of the draft |
|---|---|---|---|
| S1 | Refuse a record whose ids differ | Yes, both ids | High |
| S2 | Seven codes, none of them final | Yes | Medium-high |
| S3 | Tell the edge that a mailbox is full (code 2) | Yes: it can already find it out by trying | Medium |
| S4 | `retry_after_s` 0, no bound at the edge now | Yes | High |
| S5 | A place until the call has returned | Yes | High |

## Row for `docs/company/decisions.md`

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| | SCR-085 accepted: the vault refuses a record whose routing record cannot be read or names another account or delivery id than the frame; seven codes for `Nack`, none of which lets the edge delete; `retry_after_s` is 0; a record is in work until the call into the store has returned; the memory table of SCR-054 is corrected. | CTO, under the CEO's delegation | T17b needs an answer for each refusal, and SCR-004 waits for the redesigns. | Store by the outer ids; one code; a bound at the edge now. | The check finds a fault and not a lie. What ends a bad record stays open. Protected part (EVP semantics). |

## Not checked

Nothing was built or run, and no memory was measured. ADR-019 and the resolutions were read in part. Whether an operator can act on code 3 or 6 with today's tools was not looked at.
