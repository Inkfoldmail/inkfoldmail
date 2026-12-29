# SCR-085: What the vault answers to a record it does not store, and its check of the two ids

- Status: **proposed.** The CTO took points S1 to S5 as the working reading on 2026-12-29 ("Rulings"). The independent Fable 5.2 check of the first text said "accept after changes"; this text has the changes, and the check has not confirmed them yet. Cards may be built on it until the acceptance, and T17b2 merges only after it. `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.3 ("Semantics", the frame `Nack`)
- Accepted requests changed: SCR-043, sentences (5) and (7); SCR-054, decision 5 (a copy), decision 8 (rows 5 and 6, and two new ones) and "Memory"; SCR-055, Change 2 (a copy). "What is replaced" lists the sentences
- Protected parts touched: B0.9, EVP semantics (B5.3). The commit order (B5.5) and the sealing format (B5.2) are applied and not changed
- Human review needed: none beyond the CTO, after the independent check that a protected part gets. Nothing here is cryptographic
- Sources, accepted: B3.2, B3.3, B5.3, B5.5; SCR-036, 038, 043, 047, 054, 055, 061. Not authority: AF-11, VB-20, ruling X-64 and X-67 ("working reading … not in force"), ADR-019 (proposed)
- Contract files: none changes, so `contracts.lock` needs no line
- Line numbers: `main` at `d3b5077`; the quoted files are the same at `783eb9e`

*Worked out* is arithmetic or derived from the quoted text. *Judgment* has no source.

## Summary

SCR-004 is not written and waits for three redesigns. Card T17b needs four small things that accepted texts leave to it: a code for each refusal, a value for
`retry_after_s`, the answer to a routing record that cannot be read, and the check that the ids inside `routing` are those beside it. This request takes those
four, a greatest wait at the edge, one point on counting, and a correction to the memory table of SCR-054. Everything else stays with SCR-004.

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

**No code allows the edge to delete a record.** An unknown code, 0 included, means "try later". SCR-043 had this in sentence (7), but only "until a table of codes exists". This is that table, so sentence (7) ends by its own words, and **the new sentence in "Text the spec gains" replaces it** without a condition.

| `code` | Name | The vault says it when | Who can do something |
|---|---|---|---|
| 1 | vault full | result 3, no space left | the operator |
| 2 | mailbox full | result 5, over the quota | the member, or an administrator |
| 3 | no such account | result 7 | the operator |
| 4 | account not ready | result 6, no mailbox; result 4, not migrated, while no migration runs | the member's first device; the operator |
| 5 | try again | result 8, busy; 10, the body failed (a stopped record too); 11, the blob file is gone; four records in work; a copy whose first delivery was not stored | nobody: it passes |
| 6 | bad record | over the limits of SCR-054; `routing` cannot be read; the ids differ | the operator: a fault of the edge |
| 7 | vault failure | 9, over the budget (our own mistake: the limits were checked before); 12, the commit failed; 13, any other failure; the thread of the record ended without a result | the operator |

- Results are those of SCR-038, decision 5. Results 1 and 2 are `Ack`. While a migration runs no record gets an answer (decision 5).
- 0 is never sent, so that a forgotten value shows. Numbers from 8 on are free, and a new one needs no new `proto`, because an unknown code already has a meaning (*judgment*).
- `CommitFailed` is 7 and not 5: the mail comes again either way, and a commit that fails for another reason than space is something an operator must hear of.
- The ids of the record go into the answer as they stood **beside** `routing`, also for code 6: the edge knows the record by these.

| Option | For | Against |
|---|---|---|
| **(a) Seven codes by who can act (recommended)** | AF-11 asks for "distinct codes for over quota, disk full and migration" | Code 2 tells the edge that a mailbox is full |
| (b) One code | Least to build | SCR-047 and SCR-061 ask for a code for the check; a full disk and a full mailbox look alike for ever |
| (c) One for each of the 13 results | Nothing is merged | The edge would learn the inside of the store, and nobody acts on the difference |

*What a compromised edge learns* (*worked out*). A full quota is refused early, on the announced lengths (SCR-054, decision 8, row 8), and the edge may stop a record (SCR-054, decision 4). So with any code at all it can find an account's room by announcing sizes, with nothing stored.
Codes 2, 3 and 4 add that it need not tell "full" from "no such account" or "not ready" by other means. The ruling on S3 rests on this. What would change it: a wish to hide quota state from the edge; then 2 becomes 5.

### 3. `retry_after_s`: the vault sends 0, and the edge takes at most 600

**The vault sends `retry_after_s` 0 with every `Nack` in this version.** Then the record waits its own step: 5, 10, … 600 s (SCR-043, sentence 6).

**The edge takes at most 600 seconds from any `Nack`,** whatever the frame says. 600 is the longest step of the backoff in B5.3 and no new number. The frame stays as it is, and a larger value is no error: it counts as 600.

*Why the bound.* Today the edge takes any value, up to 4,294,967,295 s, which is 136 years. One wrong `Nack` parks a record for that long, and only a restart of the edge's process ends the wait. **Nobody is told:** the wait is one step of the backoff, and the notice of a record that may be bad
counts eight (SCR-043, duty 5). With the bound a record that is refused again and again has its eight steps after at most 80 minutes of waits (8 × 600 s, *worked out*), so the edge counts it.

| Option | Cost |
|---|---|
| (a) The vault writes 0, no bound at the edge | Right only while the vault is |
| (b) 600 for codes 1, 2, 3, 4 and 6 | A number for a gain of 4%. A disk that has room again after a minute waits ten |
| **(c) The vault writes 0, and the edge takes at most 600 (ruled)** | One line in `Window::nack`, and merged tests change |

**The brake that is given up.** SCR-043 says of a full vault disk: "Until then the vault's brake is a long `retry_after_s`" (`scr/043…:781`). "Then" is the codes, and they are here. This request drops that brake: the vault does not use it, and the edge no longer obeys it beyond 600 s.
*The price, worked out:* with a full disk a new record is sent about 150 times in its first day (8 sends in the first 635 s, then one each 600 s), against 144 with 600 from the start. "No space" is learned late (row 9), so **each time the whole body can travel again**, for every record that waits. A brake for the whole link would be a new rule; nothing here forbids one, and SCR-004 can add it.

**Who builds it: a part of card T15, which has no name yet.** Not T17. It owns:

- `Window::nack` in `crates/inkfold-evp/src/sending.rs`: the smaller of `retry_after_s` and `LONGEST_WAIT`;
- in `crates/inkfold-evp/tests/sending/`: `the_longest_wait_a_nack_can_ask_for_is_taken_as_sent` and `a_nack_with_a_long_wait_is_one_step_of_the_backoff_too` (`window.rs`), and the model of the property test (`link.rs`, which draws waits up to `u32::MAX`). They keep their purpose and get the new times;
- in `crates/edge-spool/src/link/tests/steps.rs`: `an_answer_in_the_last_second_puts_the_notice_off`, which sends 7,200 and then waits 7,000 s. The three `Nack`s with 900 in `sending.rs` and `steps.rs` seem to pass as they are (*worked out*, not run);
- the two comments under "Effects elsewhere".

*Confidence:* high.

### 4. A place is taken until the call into the store has returned

SCR-055 allows "at most four records at a time" in work for each edge key, "those of ended links included". SCR-054 says: "A record of an ended link that had not
arrived whole is dropped and takes no place" (`scr/054-deliver-bytes.md:239`).

*The gap.* When the disk hangs, the call that writes the body does not come back, although the link is gone. That call still holds up to 1,113,994 bytes of small
fields (SCR-054, "Memory") and a thread. If its place were free, a flapping link would add four such calls each time, without end. This breaks INV-5 and two tests that the requests ask for: "memory stays flat" on a flapping link (`scr/054…:301`), and "never more than four are held" (`scr/055…:433`).

**Changed: a record keeps its place until the call into the store has returned.** If no call began, because the record was refused before, was stopped, or lost its link before `pkesk` and `envelope` were whole, the place is free at that moment.

**Changed with it: what a copy is.** SCR-054 (decision 5, and row 6 of decision 8) and SCR-055 (Change 2) speak of a copy of a record that is "still being committed". Now it is a copy of any record **in work**, also of one that never arrived whole and whose link is gone, while its call runs. The copy takes no place and its body is dropped. Its answer:

| The first delivery | The copy gets |
|---|---|
| was whole, and is stored | `Ack`, once the copy is whole too |
| was whole, and is not stored | `Nack` 5 |
| was not whole; its call has returned | **`Nack` 5, never `Ack`.** A record that was not whole cannot end as stored: the store never got its last byte (SCR-054, decision 7) |

For a link that is cut on a healthy disk the call returns at once, because the body's reader ends with an error when the link ends. A repeat that comes in that instant costs one `Nack` 5 and one step.

**The price.** Four calls that never return hold all four places of that edge key, and only a new start of the vault's process frees them. The edge's repeats of the four are copies without an answer, so its own four places stand still too: **no mail from that edge arrives, while `Ping` is answered.** On a disk that hangs nothing could be stored anyway.
The only signals are the vault's notice after 3,600 s (card T17b3, deliverable 9) and the edge's notice of four places without an answer (SCR-043, the caller's duty 5).

*Other way:* a second count for such calls. One more number for the same limit. High confidence in the gap, high in the remedy.

### 5. The order

SCR-054, decision 8, with two rows put in. Rows 1 to 4 (close) are unchanged. Row 5 gets its code. **Row 6 is changed** (decision 4). Rows 7 to 9 keep their checks and get their codes.

| # | Check | Then |
|---|---|---|
| 5 | The limits | `Nack` 6 |
| **5a** | `routing` cannot be read | `Nack` 6 |
| **5b** | An id differs | `Nack` 6 |
| 6 | A copy of a record **in work** (before: of one "that is still being committed") | As the table of decision 4 |
| 7 | Four in work | `Nack` 5 |
| 8, 9 | What the store says | Decision 2 |

A known id is asked for in row 8, so after the check.

**While a migration runs, no answer goes out, for row 5 either.** Rows 5 to 9 are not reached: the vault reads each record to its end, keeps nothing of it and says nothing, and answers `Ping`. Rows 1 to 4 still close. When the migration ends, the link closes once (SCR-043, sentence 9), and the edge sends again what had no answer.
B5.3 has only an `Ack` that is withheld and no refusal for that time, so a record over the limits waits like the others and gets its `Nack` 6 afterwards.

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
| 7 | Four records in work that end in another order than they came, one stored and three refused, in each order: every answer carries the ids of its own record | T17b3 |
| 8 | A first delivery that was not whole, its link gone, its call still running, then its copy: `Nack` 5 once the call has returned, never `Ack` | T17b2 |
| 9 | A copy that is not whole, or is stopped, when its first is stored: no `Ack` before it is whole; `Nack` for the stopped one | T17b2, T17b3 |
| 10 | A migration, with a record over the limits and one whose `routing` cannot be read: no answer, one close | T17b3 |
| 11 | `retry_after_s` 0, 600, 601 and the largest: the record waits its step, 600 s, 600 s, 600 s | the part of T15 |

## Text the spec gains, B5.3, "Semantics"

> The vault reads `routing` when the `Deliver` frame has arrived. If it cannot be read, or if its account or its delivery id is not the one beside it, the vault stores nothing and answers `Nack`. This finds a fault of the edge and does not protect against a hostile one.
>
> `code` in a `Nack` is 1 (the vault has no space), 2 (over the quota), 3 (no such account), 4 (the account cannot take mail yet), 5 (try again), 6 (a bad record) or 7 (another failure of the vault). 0 is never sent. The edge treats every code, also an unknown one, as "try later", and none allows it to delete a record.
>
> The vault sends `retry_after_s` 0 in this version. After a `Nack` the record waits for `retry_after_s`, of which the edge takes at most 600 seconds, or for one step of its own backoff, whichever is longer, counted from the arrival of the `Nack`. It keeps its place. Other records do not wait for it.
>
> A record is in work from its `Deliver` until it has its outcome. If the vault's call into its store has begun, the record is in work until that call has returned, also when its link has ended and it had not arrived whole. If no call has begun, it is in work until it is refused or stopped or its link ends. A copy of a record in work takes no further place: the vault drops its body. When the
> first is no longer in work, the copy gets `Ack` if the first is stored and the copy is whole, and `Nack` if the first is not stored or the copy was stopped.
>
> While a migration runs, the vault answers no `Deliver`, neither with `Ack` nor with `Nack`.

### What is replaced

| Accepted text | Now |
|---|---|
| SCR-043, sentence (5), "after a `Nack` the record waits for `retry_after_s` or for one step …" | The third paragraph: the same with "at most 600 seconds" |
| SCR-043, sentence (7), "until a table of codes exists, the edge treats every `code` as 'try later'" | The last sentence of the second paragraph |
| SCR-054, "Memory", "A record of an ended link that had not arrived whole is dropped and takes no place" | The fourth paragraph, if its call has begun. Otherwise it stays |
| SCR-054, decision 5, "A copy of a record that is still being committed", and row 6 of decision 8 | The fourth paragraph |
| SCR-055, Change 2, "A copy of a record that it is still committing takes no further place: it drops the body and answers when that commit has ended" | The fourth paragraph |
| SCR-054, decision 8, row 5, while a migration runs | The fifth paragraph: no answer |

## What this does not decide

What ends a record that is refused for ever (SCR-043, open question 1; X-64 and X-67 are not in force); what the edge does with a code beyond "try later", and `452 4.2.2` at `RCPT` (AF-11); a
suspended account (no accepted text says that ingest should know of it, and it does not); the edge seal at ingest (O-13; the vault may not link `inkfold-crypto`); how a delivery id is made (AF-09); the mail of an account that has ended;
the rest of SCR-004.

## Effects elsewhere

- **SCR-004** loses these points and the bound on `retry_after_s`. **SCR-043**, "Found by the checks": the two rows on decisions 10 (the brake) and 11 (136 years) are settled by decision 3. **SCR-047**, "What this does not decide", point 2 and the answer to an unreadable record: decided here. **SCR-061**, 3.1: the vault's check exists.
- **Card T15** gets one more part (decision 3). It also corrects two comments, once this request is accepted: `crates/inkfold-evp/src/frame.rs`, "No text gives `code` a meaning yet, or `retry_after_s` a bound", and `crates/edge-spool/src/link.rs:366`, "`code` has no meaning yet". The code of the edge goes on not reading `code`.
- **ADR-019** (proposed), point 7, calls "no such account" final. Here it is not.

### The memory table of SCR-054, corrected

SCR-054 counts one whole piece (65,544) and its second form (65,539) for the reader, 131,083 bytes together. It left out that another frame may stand between two pieces of a record. The largest is a `SubmissionKey`, with a `len` of 1,048,576 (SCR-036, decision 8). *Worked out:* the whole frame is 4 + 1,048,576 = 1,048,580 bytes, and its body, without `len` and type, is encoded again in 1,048,575. **Together 2,097,155.**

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
| S4 | `retry_after_s` | The vault writes 0, **and the edge takes at most 600 s**. The draft had no bound; the CTO changed this after a second reading of the link, because one `Nack` can park a record for up to 136 years without a notice | High |
| S5 | A place until the call has returned | Yes | High |
| | During a migration | No answer goes out, `Nack` 6 included | |

## Row for `docs/company/decisions.md`

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| | SCR-085 accepted: the vault refuses a record whose routing record cannot be read or names another account or delivery id than the frame; seven codes for `Nack`, none of which lets the edge delete; the vault sends `retry_after_s` 0 and the edge takes at most 600 s from any `Nack`; a record is in work until the call into the store has returned; the memory table of SCR-054 is corrected. | CTO, under the CEO's delegation | T17b needs an answer for each refusal, and SCR-004 waits for the redesigns. | Store by the outer ids; one code; no bound at the edge. | The check finds a fault and not a lie. What ends a bad record stays open. The brake of SCR-043 for a full disk is given up: whole bodies travel again every 600 s. Four calls that hang stop the mail of that edge until the vault starts again. Protected part (EVP semantics). |

## Not checked

Nothing was built or run, and no memory was measured. ADR-019 and the resolutions were read in part. Whether an operator can act on code 3 or 6 with today's tools was not looked at.
