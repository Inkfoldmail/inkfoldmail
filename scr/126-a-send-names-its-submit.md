# SCR-126: A `Send` names the `Submit` that it answers

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-30**, to take effect when this file is on `main`. It changes a protected part (B5.3): read whole by the CTO; its Fable 5.2 check is back (of the draft, off the repository, before pull request 319; the review posted on pull request 319 is the second); change 5 was rewritten after the first check, as that check asked, and is covered by the review of pull request 319. Not reviewed by a cryptographer (nothing here is cryptographic) or any other human
- Date: 2026-12-30
- Author: drafted for the CTO by an agent
- Spec sections changed: **B5.3** (the fields of `Submit`, the value of `Send`, one sentence of "Semantics", all as SCR-005 leaves it). B5.4 and B5.5 are not changed
- Accepted requests changed: SCR-005, sections 2, 3 and 4 and change 3; SCR-096, "`SubmitStop` for a `Send` in time" and "Cards"
- Protected parts touched (B0.9): **the EVP frames and semantics (B5.3).** Nothing is stored
- Invariants: none is changed
- Human review needed: the CTO, done as above. Nothing here touches a cryptographic choice
- Sources: SCR-005; SCR-096; SCR-036 (the form of a number, the frozen frames); `plan/status/T25b1.md`, "A pinned limit"; `crates/inkfold-evp/src/{out,frame}.rs`
- Line numbers: `main` as read on 2026-12-30. `005:90` is line 90 of `scr/005-outbound.md`, `096:184` of `scr/096-unknown-is-not-asked-and-a-store-that-went-back.md`

*Worked out* is a step of logic. *Judgment* has no source. *Measured* is quoted from `plan/status/T25b1.md` and was not run again. *Modelled* is **a model by script, not product code.**

## The problem

A member can be told `refused`, which SCR-061 calls safe to send again, while the message goes out. `plan/status/T25b1.md`:

1. `Submit` 1, no answer for 120 s, `Submit` 2. Now the `Send` of `Submit` 1 comes. A status names its submission and not its `Submit`, so it passes for the answer to `Submit` 2, and the pieces go.
2. The vault asks a third time, and the `Send` of `Submit` 2 passes for the answer to that. The pieces go again, behind `Submit` 3.
3. The edge refuses the first body and takes the second. The vault hears `Refused`, and the row is final.

*Measured* there: with a verdict that may change, 387 of 4,817 states say a false "safe to send again".

*Modelled* (one submission, one account, a body as one frame, up to 3 frames each way and 4 `Submit`s, a verdict that may change; faults: a new start of `edge-out`, a new store, a dropped status). "Stuck": a `sending` row that cannot end without a fault or a new `OutStore`.

| Design | Faults | States | False `refused` | Stuck |
|---|---|---|---|---|
| SCR-005 as accepted | none | 575 | 15 | 0 |
| The vault sends one whole body for each `OutStore` | none | 422 | 0 | 132 |
| The same | a new start of `edge-out` | 3,469 | 85 | 143 |
| The edge keeps its refusals and repeats them | a new store | 1,661 | 16 | 0 |
| **This request** | none; drop; new start; new store; all three | 412; 670; 1,800; 1,092; 6,108 | **0** | **0** |
| This request without "answers in the order read" | none | 804 | 38 | 0 |

## The changes

**1. Section 3, the row `0x87` (`005:90`). Now:** "`submission_id: [u8; 16]`, `account: Uuid`, `key_id: [u8; 32]`, `size: u32` (1 to 75,497,472)", `len` "66 to 69". **Proposed:** "`submission_id: [u8; 16]`, `account: Uuid`, `key_id: [u8; 32]`, `size: u32` (1 to 75,497,472), `ask: u64` (1 or more)", `len` "67 to 79". An `ask` of 0 is a broken frame.

The `len`, *worked out* from SCR-036's form (a `u64` is 1 to 10 bytes): 1 + 16 + 16 + 32 + (1 to 4) + (1 to 10).

**2. Section 3, code 1 (`005:102`). Now:** "| 1 | `Send` | 0 | Unknown id, there is room: send the pieces | no |". **Proposed:** "| 1 | `Send` | the `ask` of the `Submit` that it answers | Unknown id, there is room: send the pieces | no |". A `Send` with the value 0 is a broken frame. The `len` of `0x03` does not change (35 to 44).

**3. Section 3, the conversation (`005:130`, the last sentence). Now:** "**A late answer is still good, except `Send`:** every status names its submission, but a piece names none." **Proposed:** "**A late answer is still good, except `Send`.**"

**4. Section 3, the conversation (`005:131`). Now:** "**Pieces go only for the submission whose `Submit` was the vault's last, and only within its 120 s.** A `Send` that comes later is ignored, and no `SubmitStop` answers it, since that could end the body of another. The vault sends its header again first." **Proposed:** "**Each `Submit` that the vault writes, a repeat too, has an `ask` greater than every one that it wrote since it started. Pieces go only for a `Send` that names the account and the id of the vault's last `Submit` on that link and carries its `ask`, within its 120 s, and once.** Any other `Send` is ignored, and no `SubmitStop` answers it, since that could end the body of another. The vault sends its header again first. The vault hears the frames of a link in the order in which they came." **Added:** "At the largest `ask` the vault writes no `Submit` until it starts again."

**5. Section 4, added behind the table (`005:166`):**

> **The edge answers in the order in which it read.** `edge-out` says its answers in the order in which it read the frames that they answer: the answer to each `Submit`, and the verdict of each whole body (lines 6 to 9). So the verdict of a whole body goes before the answer to a `Submit` that was read behind that body. It may read on meanwhile, **but it decides the answer to a `Submit` (lines 1 to 5) only when every body that it read before that `Submit`, on this connection or an earlier one, is stored or given up.** **When its connection closes, `edge-out` gives up every answer that it has not said; none is said on a later connection.** A body that it had stored is answered from the journal (line 1). `edge-spool` passes the frames on in the order in which it got them, the `ask` unchanged; the `Later` that it says itself (section 2) carries none.

Reading on keeps `edge-spool` from being held up, so that no `Ack` of incoming mail waits (`005:78`).

**6. The example (`005:141`, `005:142`). Now:** "`Submit     00 00 00 44 87  00…0f  a0…af  40…5f  f0 a2 04`" and "`Send       00 00 00 23 03  00…0f  a0…af  01 00`". **Proposed,** **by hand, to be checked by the build:**

```
Submit     00 00 00 45 87  00…0f  a0…af  40…5f  f0 a2 04  01
Send       00 00 00 23 03  00…0f  a0…af  01 01
```

**7. B5.3, "Semantics" (`005:401`), added:** "A `Send` names the `Submit` that it answers, and pieces go only for the answer to the last one."

**8. SCR-096 (`096:184`). Now:** "\"In time\" means: it answers the vault's last `Submit`, within its 120 s, and no pieces went for it yet." **Proposed:** "\"In time\" means: it names the account and the id of the vault's last `Submit` on that link and carries its `ask`, within its 120 s, and no pieces went for it yet." **`096:197`, now:** "by the id of the vault's last `Submit`"; **proposed:** "by the `ask` of the vault's last `Submit`, with its account and id". **`096:259`, now:** "It judges \"in time\" by the id of its last `Submit`." **Proposed:** "It judges \"in time\" by the `ask` of its last `Submit`, with its account and id."

**9. Section 2, what a closed socket drops (`005:80`). Now:** "and at `edge-out` the open body." **Proposed:** "and at `edge-out` the open body and every answer that it has not said."

## What stays true

**"A refusal leaves no trace,** because nothing was sent. A repeat is checked again." (`005:170`) stays as it is. The edge writes nothing for a refusal, and SCR-097 ("Deliberately not stored") is not changed.

## The wire

`Submit` (`0x87`) grows by `ask: u64`, the last field. Code 1 of `OutStatus` (`0x03`) carries it in `value`. No new frame, no version step, no data at rest.

A `Submit` without an `ask` and a `Send` with the value 0 are broken frames and close the link. On `main` no program takes or passes `0x87` or code 1 yet (`crates/edge-spool/src/link/tests/reading.rs:168`, `crates/inkfold-ingest/src/link.rs:190`).

What a frame of the old form decodes to (*worked out* from `crates/inkfold-evp/src/out.rs` and `frame.rs`; not run): an old `Submit` of `len` 66 is `FrameError::Length`; of 67 to 69 it is `FrameError::Body`, because the body ends before the `ask` (a number delimits itself, so it cannot be read as a shorter `size` and an `ask`); an old `Send`, `01 00`, is `FrameError::Body`.

No version step is needed: only `Hello` and `Welcome` are frozen across values of `proto` (SCR-036, decision 3).

## Why it holds

*Worked out; modelled above and below.* The vault writes a new `Submit` only when no body is open: behind the whole body, behind its `SubmitStop`, or behind an `OutStore` or a lost link that closed it; a half body is dropped at the edge by the next `Submit` or with the connection (`005:80`, `005:132`). The edge answers in the order in which it read and decides the answer to a `Submit` only when every earlier body is stored or given up. So before the `Send` that carries the new `ask`, the vault has heard the verdict of every earlier whole body, or that verdict was never said or was lost; and if that body was stored, the answer is the journal's and not `Send`. If the vault heard `Refused`, the row is final and that `Send` gets `SubmitStop`. If the verdict was lost, the vault said nothing to the member. So no second body is under way when a `Refused` is believed, and no `KeyExpired` is said of a submission that is stored.

An `ask` that starts again after a restart of the vault does no harm: the link is new, `edge-spool` drops the frame that it holds (`005:80`), and `edge-out` gives up every answer that it has not said (change 5).

### The two holes that change 5 closes

A second model adds a link that ends and returns, a restart of the vault that sets `ask` back to 1, and `KeyExpired` as an answer (one submission, 3 frames each way, 4 `Submit`s). It is **a model by script, not product code**, and it is not a re-run of the table above: a `Submit` read behind a body looks into the journal, so its counts differ.

| Faults | What the edge does | States | False `refused` | False `keyExpired` | Contradiction | Stuck |
|---|---|---|---|---|---|---|
| none | answers decided when read; no `KeyExpired`, and no link that ends while `edge-out` lives (the two holes cannot be reached) | 368 | 0 | 0 | 0 | 0 |
| new start, new store, drop | the same | 4,027 | 0 | 0 | 0 | 0 |
| vault restart | owed answers given up | 942 | 0 | 0 | 0 | 0 |
| link ends and returns | owed answers given up | 573 | 0 | 0 | 0 | 0 |
| all five | owed answers given up | 11,031 | 0 | 0 | 0 | 0 |
| link ends and returns; vault restart | the whole queue kept, in order | 1,171; 3,226 | 0 | 0 | 0 | 0 |
| link ends and returns | **an owed verdict said later** | 1,721 | **67** | 0 | 0 | 0 |
| vault restart | **the same** | 2,804 | **104** | 0 | 0 | 0 |
| link ends and returns | **an owed body only stored later** | 1,132 | **44** | 0 | 0 | 0 |
| none | `KeyExpired`, **decided when read** | 735 | 0 | 0 | **25** | 0 |
| drop | the same | 868 | 0 | **25** | 25 | 0 |
| new start | the same | 3,150 | 0 | 0 | **131** | 0 |
| none; all five | `KeyExpired`, decided when said | 548; 16,777 | 0 | 0 | 0 | 0 |

A contradiction is a `KeyExpired` for a message that the edge said it has: the row becomes `unknown` (`crates/vault-core/src/outbox/row.rs:340-343`).

## Alternatives

| Alternative | Judged |
|---|---|
| A rule at the vault: one whole body of a submission for each `OutStore` | Leaves rows stuck (`NotYet`, a late `Send` then `Later`, a dropped verdict), and can itself give the false `refused` across a new start of `edge-out` (*modelled*) |
| The edge keeps each refusal on its disk and repeats it | A new record on the edge's disk, a change of the merged store (SCR-097), and the false `refused` stays possible at a new store (*modelled*) |

## Tests that the build cards must carry

1. The wire card (`inkfold-evp`): the two frames byte for byte; an `ask` of 0 and a `Send` with 0 refused, read and written.
2. T25c2: the three steps above send one body; `Submit` 5, 120 s, `Submit` 6, `Send` 5: no piece; a new start of `edge-out` between two repeats: one body.
3. T25c2: a walk of `crates/vault-core/src/outbox/row/tests/walk.rs` with the number and a verdict that may change finds no false `refused`, and still finds one without the number.
4. T24c: a `Submit` that is read while a whole body is judged is answered behind that body's verdict; `Send` echoes the `ask`.
5. T15i: the `ask` passes unchanged; its own `Later`.
6. T24c: a `Submit` read while a body is judged, and the body is then stored: the answer is `Accepted` from the journal, never `Send` or `KeyExpired`.
7. T24c: the connection closes while a body is judged: no verdict of it is said on the next connection, a `Submit` there is answered only when that body is stored or given up, and a stored one gets `Accepted`.
8. T15i: frames pass in order.

## Effects elsewhere

The wire card first; then T25c1, T25c2, T15i and T24c. Card T25's "Limit that stays" goes. `plan/status/T25b1.md`, "A pinned limit": the ruling that it asks for is this request.

## Not checked

Nothing was built or run in the repository. The example bytes and "67 to 79" are by hand. The first model is small: one submission, one account, a body as one frame (no half-written body, no `SubmitStop`), no `KeyExpired`, no store that went back, no restart of the vault; it is not the walk of `walk.rs`. A restart of the vault is in the second model only. Two submissions interleaved, a store that went back and `edge-spool` are argued by hand. Neither model tests the walk's code.
