# SCR-096: The vault never asks about an `unknown` submission, and it stores that the edge's store went back

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29, after a Fable 5.2 check and its delta check. Not reviewed by a cryptographer.**
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO
- Spec sections changed: B5.4 ("Submission states") and B5.5 (`outbound_store` in `system.db`), both as SCR-005 leaves them
- Accepted requests changed: SCR-005, the summary, sections 6 and 8, the tables "Twice, or not at all" and "The model", ruling R3, changes 2, 3 and 4, tests 3 and 12
- Protected parts touched (B0.9): the EVP semantics (B5.3), as SCR-005 sets them between the edge and the vault: when a `Submit` is repeated (1m, the sentence in "Semantics" itself), which answers count, and when a `SubmitStop` goes out. No byte of a frame changes
- Human review needed: none beyond the CTO, after the delta check. Nothing here is cryptographic
- Sources: SCR-005; SCR-061; cards T16c5 and T25; `docs/company/decisions.md:117`. **Not merged, and named so where used:** pull request 158 (card T25b1) at `94af1a8`
- Line numbers: `row.rs` is `crates/vault-core/src/outbox/row.rs` at `94af1a8`; `:n` alone is `scr/005-outbound.md`; all but `row.rs` are `main` at `431bd9d`

*Worked out* is a step of logic from the quoted text. *Judgment* has no source. *Measured* was run; "The walk" says how.

## Summary

SCR-005 lets the vault go on asking the edge about a submission that is `unknown` only because 21 days have passed. To do that safely the vault would have to store which `unknown` rows may be asked about, and SCR-005 has no column for it. **This request takes the asking away:** the vault never asks about an `unknown` row, whatever the reason. No column is needed.

A second fact does need a column: that the edge's store once came back with a lower number. `outbound_store` gets `went_back`.

## The problem

**Asking about an `unknown` row.** Section 8 has three reasons for `unknown` (`:254-256`). After `Lost` or a contradiction (case 2) the vault must not ask. After 21 days alone (case 3) it goes on asking. The row does not show which it was. If the two are mixed up (*worked out*):

1. The edge took the message, its journal is damaged, and it says `Lost`. The row becomes `unknown`, and the edge gets its `OutDone`.
2. The key ends, and the edge removes the journal.
3. The vault asks. The edge knows neither the id nor the key, and answers `KeyExpired`.
4. The member reads that sending again is safe. The message may have arrived.

There is a second gap. The question goes "with the header alone" (`:256`), and the header has a `size` of which 0 "is a broken frame" (`:96`). The table keeps size 0 for a row without a blob, so the header could not be built.

**A store that went back.** For the same store with a lower number, "No submission becomes `sending`, and every `sending` row is unresolved, until another store appears" (`:244`). `outbound_store` (`:416`) cannot say so. *Worked out:*

1. The vault has heard 300. The edge has accepted 303; the last three `Accepted` were lost, so their rows are `sending`.
2. The edge's disk is put back to a copy with 299. The vault sees it and stops.
3. The vault starts again, and what was only in memory is gone. The disk is put back once more, to a copy with 301.
4. 301 is not below 300, so all looks well. The vault asks about number 302. That store does not know it: it takes the message a second time, or answers `KeyExpired`, falsely.

A row cannot carry this, because "unresolved" is "asked of each row each time and never swept once" (`:229`). A single put-back to a copy that is not below 300 stays unseen, as section 8 says (`:246`).

## Change 1: the vault never asks about an `unknown` row

**What it costs.** A row that is still `sending` and unsettled 21 days after it was made, and that the edge never took, stays `unknown` for good, with the warning that it may arrive twice. Asking could have shown "not sent".

- The 21 days count from `created` and not from `sending`. A message that was `queued` for 20 days, became `sending` and lost one answer is in this case after one more day. A deferral or a suspended account can end the same way.
- A message that never became `sending` is not touched. It stays `queued`, and ends as `keyExpired`, truthfully (`:228`).
- A message that the edge did take is not touched either. The edge reports `Delivered` and `Undelivered` by itself until `OutDone` (`:220`), and both still end an `unknown` row.
- For a row that the edge had confirmed, a contradiction found after the 21 days is not told to the operator.

**What it gains.** No stored value has a wrong side that is a false "safe to send again". No `unknown` row can become `keyExpired` or `refused`, whatever is lost or put back. The header of a row without a blob is never needed.

**The CEO's decision is kept** (`docs/company/decisions.md:117`): "yes, clear "unknown" status with a "send again" button and a warning that it may arrive twice".

### The texts of SCR-005 that change

**1a. Section 6, the row `unknown`** (`:201`)

- **Now:** "Never sends it. A final code still ends it"
- **Proposed:** "Never sends it and never asks about it. `Delivered` and `Undelivered` still end it"

**1b. Section 6, "On each status"** (`:204`)

- **Now:** "*First, whose store?* `Send`, `Later`, `NotYet`, `Accepted`, `KeyExpired` and `Refused` count only for a row whose `edge_store` is the current store and that is not unresolved by case 1 or 2 of section 8. **For the other rows only `Delivered` and `Undelivered` are heard,** and `Lost` gets its `OutDone` and changes nothing."
- **Proposed:** "*First, is it a `sending` or `unknown` row that is unresolved (section 8), for whatever reason?* **Then only `Delivered` and `Undelivered` change it.** `Lost` gets its `OutDone` and changes nothing, a `Send` in time gets `SubmitStop`, and no other code is heard. The table is for all other rows."

The rest of the paragraph stays. A final row is never unresolved (`:252`), so the table's column "Row final" holds for a final row of any store. For a row that is `held` or `queued` the text at `:218` stays the rule: nothing changes, and there is no reply.

**1c. Section 6, the head of the table** (`:206`)

- **Now:** "Row `sending`, or `unknown` by case 3 only"
- **Proposed:** "Row `sending` that is not unresolved"

**1d. Section 6, `Send`, first cell** (`:208`)

- **Now:** "Sends the pieces. If the row is `unknown` or its blob is gone: `SubmitStop`"
- **Proposed:** "Sends the pieces. If its blob is gone: `SubmitStop`"

The other two cells of that line, `SubmitStop` for a final row and for no row, stay as accepted.

**1e. Section 8, case 3** (`:256`)

- **Now:** "The vault goes on asking, with the header alone, if the store is still the same. It can still hear the truth."
- **Proposed:** "The vault stops asking. If the edge took the message, it still reports the result by itself."

**1f. Section 8, the sentence behind the cases** (`:258`)

- **Now:** "So a row stays plain `sending` for 21 days at most, and in case 3 a returning link settles it. In cases 1 and 2 nobody will ever know."
- **Proposed:** "So a row stays plain `sending` for 21 days at most. After that, only a `Delivered` or `Undelivered` that the edge still sends can settle it. Without one nobody will ever know, also when the edge never had the message."

**1g. Section 8, the end of the paragraph on the state** (`:260`)

- **Now:** "A final code that still comes replaces `unknown`."
- **Proposed:** "A `Delivered` or `Undelivered` that still comes replaces `unknown`."

**1h. Ruling R3** (`:348`)

- **Now:** "After a lost answer or a restart: the same id again, whatever the time."
- **Proposed:** "After a lost answer or a restart: the same id again, until the row is unresolved."

**1i. Change 2, the text for B5.4** (`:382`), two places

- **Now:** "and is never sent again by the vault; a final status still replaces the state."
- **Proposed:** "and is never sent again by the vault; `Delivered` or `Undelivered` still replaces the state."
- **Now:** "It never asks a new store about a submission of an old one, and of an answer about such a submission it takes only `Delivered` and `Undelivered`."
- **Proposed:** "The vault never asks the edge about an unresolved submission, and of the answers about one it takes only `Delivered` and `Undelivered`."

**1j. Change 2, the sentence for SCR-061 on `keyExpired`** (`:391`)

- **Now:** "or when the row was relayed, and the edge's current store, which is the one that it was relayed to and has not gone back, answers `KeyExpired`, because that store has no journal of it."
- **Proposed:** "or when the row is `sending` and not unresolved, and the edge's current store, which is the one that it was relayed to and has not gone back, answers `KeyExpired`, because that store has no journal of it."

**1k. Test 3** (`:439`)

- **Now:** "every row ends if its store is the same."
- **Proposed:** "if its store is the same, every row ends, or it is `unknown` after its 21 days and the edge never took it."

**1l. Test 12** (`:448`)

- **Now:** "no `Submit` of it carries pieces;"
- **Proposed:** "no `Submit` of it goes out; `KeyExpired`, `Refused` and `Accepted` do not change it;"

**1m. Change 3, the text for B5.3, "Semantics"** (`:401`). Protected

- **Now:** "repeated with the same id until the edge answers;"
- **Proposed:** "repeated with the same id until the edge answers or the submission is unresolved;"

**1n. The summary, sentence 2** (`:18`)

- **Now:** "**After a lost answer or a restart the vault asks again with the same id.**"
- **Proposed:** "**After a lost answer or a restart the vault asks again with the same id, until the row is unresolved: 21 days after the message was made, another store, or a store that went back.**"

**1o. The summary, sentence 4** (`:20`)

- **Now:** "So the vault notices when the whole journal was lost, and then an outcome can be unknown for good."
- **Proposed:** "So the vault notices when the whole journal was lost, and then an outcome can be unknown for good. It can also be so for a message that is still unsettled 21 days after it was made."

**1p. The table "Twice, or not at all", a new line behind V7** (`:288`)

> | V8 | V2, V3 or V7, and the row is still `sending` and unsettled 21 days after it was made | no | **possible**: if the edge never took it, it was not sent. If the edge took it, the edge goes on by itself | `unknown`; then the end, if the edge reports one |

**1q. "The model", the line "The rules"** (`:481`)

- **Now:** "| The rules | 115 | none | none | none |"
- **Proposed:** "| The rules | 115 | none | none | none. Replaced by the walk of SCR-096, which has the 21 days: 722 of 4,014 states never settle, all `unknown`, none with a journal or a copy out |"

The figure is from "The walk" below: *measured* by the drafter on a changed copy of the code of pull request 158, and not run again by the reviewer.

The table `submission` stays as SCR-005, change 4, has it.

## Change 2: `outbound_store.went_back`

**Now** (`:416`): "CREATE TABLE outbound_store(seq INTEGER PRIMARY KEY, store BLOB NOT NULL CHECK(length(store)=16), accepted INTEGER NOT NULL CHECK(accepted>=0));"

**Proposed:**

> ```sql
> CREATE TABLE outbound_store(seq INTEGER PRIMARY KEY, store BLOB NOT NULL CHECK(length(store)=16), accepted INTEGER NOT NULL CHECK(accepted>=0), went_back INTEGER NOT NULL CHECK(went_back IN(0,1)));
> ```

**Now** (`:419`): "When another store appears, `seq` goes up by one and `store` and `accepted` are replaced, also if that store was there before."

**Proposed:**

> When another store appears, `seq` goes up by one, `store` and `accepted` are replaced and `went_back` becomes 0, also if that store was there before. When the current store names a number lower than `accepted`, `went_back` becomes 1 and `accepted` stays; it is 1 until another store appears. The first store has `seq` 1. Every write that names a store names `seq` and `went_back` too. The row is changed in place and never deleted and inserted again.

| Step | `went_back` | `row.rs` |
|---|---|---|
| The first store, or another one, also one that was there before | 0 | 169-177 |
| An `OutStore` with the current name and a lower number | **→ 1** | 178-183 |
| An `OutStore` with the current name and any other number; every `Accepted` | unchanged | 179, 197-202 |

- **It has no default,** because 0 is the unsafe side. That guards an insert only: an update that forgets the column keeps the old value. So the comparison and the 1 are one statement, and another store is one statement that names all four columns.
- **Why never delete and insert.** *Measured:* after a delete, an insert without `seq` gets 1 again, and a second row is taken. No `CHECK` refuses either.
- The code of the link writes it, before any row is compared with the store. No command and no restart clears it.

*Measured* in the command line of SQLite 3.54.0, in memory: a lower number and then another store, each as one `UPDATE`, give the values above; an insert without `went_back`, and the value 2, are refused.

**Old rows:** there are none. The table is not in `spec/*.sql`, in `contracts.lock` or in a crate on `main`, so no migration is needed.

## `SubmitStop` for a `Send` in time is safe for every final row

SCR-005 disagrees with itself here. The cell says `SubmitStop` for every final row (`:208`); the sentence before the table lets `Send` count only for a row of the current store (`:204`). The code follows the sentence. **The cell is right, and 1b removes the disagreement.**

"In time" means: it answers the vault's last `Submit`, within its 120 s, and no pieces went for it yet.

| Case | What the `SubmitStop` can end |
|---|---|
| The row is of the current store | The body of this submission, which nobody wants any more |
| Another store has appeared, or the store went back, and its `Send` answers a repeat that crossed the `OutStore` | The same: an open body of this submission at the edge that is there now |
| The connection was closed in between | Nothing. The frame, or the open body, is dropped (`:80`, `:132`) |
| Two `Submit` of this submission are under way | At most the second body of the same submission |
| Another submission's `Submit` went out later | Nothing of it. Then this `Send` is not in time (`:131`), and a `SubmitStop` that is already on its way arrives before that `Submit` |
| The row was cancelled and never relayed | Cannot happen without a restored vault. Then as the first line |

A `SubmitStop` never touches a journal, so it cannot undo an accepted message. The same holds for a row that became `unknown` after its last `Submit`, so 1b gives it the same answer; the delta check walked that too. No unsafe case was found.

**All of it rests on how "in time" is judged: by the id of the vault's last `Submit`.** Test 5 pins that.

## The walk

*Measured* on a copy of `row.rs` and its tests outside the repository, with `rustc` and stand-ins for the two id types. The copy without changes gives the figures of the handoff of T25b1. The model has one submission, one recipient, and up to three frames to the vault and two to the edge, also across a change of store.

| Run | States | False "safe to send again" | Too many copies | Never final |
|---|---|---|---|---|
| Pull request 158 as it is, no fault | 4,211 | 0 | 0 | 0 |
| The same, with lost, put back and damaged stores | 40,755 | 0 | 0 | 23,316 |
| Change 1 and the `SubmitStop` above, no fault | 4,014 | 0 | 0 | 722 |
| The same, with lost, put back and damaged stores | 39,156 | 0 | 0 | 23,378 |
| The harder case: *every* `Send` for a row that is not `sending` counts as in time, no fault | 4,133 | 0 | 0 | 764 |
| The same, with the faults | 40,873 | 0 | 0 | 24,089 |

**The 722 and the 764 are the cost of change 1 and nothing else:** in each of them the row is `unknown` when it is next looked at, the edge has no journal, and no copy is out.

*Not in the model:* a second submission (the table above argues that), a restart of the vault that forgets `went_back`, and a restored vault.

## Alternatives

| For | Alternative | Judged |
|---|---|---|
| Asking | A column `asks` in `submission` (the first text of this request) | Works. It keeps the truth for a rare case, at the price of a stored value whose wrong side is a false "safe to send again", and of a rule for the `size` of a header without a blob. *Not taken*, by the CTO's ruling |
| Asking | `edge_store` `NULL` for a row that may not be asked | The same, and the safety rule hides in a `NULL` |
| Asking | Work it out from `updated`, `created` or the blob | Fails. A `Lost` after the 21 days leaves the same times, and no `unknown` row has a blob |
| `went_back` | Keep it in memory and find it again at each `OutStore` | Fails in the order above |
| `went_back` | Set `accepted` to the largest number | Works for an honest edge, but destroys the number that the operator needs |
| `went_back` | Mark every `sending` row at once | Fails: the rows are in other databases without a common transaction (`:229`) |

## Tests that the build cards must carry

1. **T16c5:** both sides of the `CHECK`; an insert without `went_back` is refused; the value is the same after the database is closed and opened.
2. **T16c5:** over the first store, a lower number, another store, and an earlier store again: `seq` never goes down and never starts again.
3. **T16c5:** the table never has two rows.
4. **T25b1:** an `unknown` row, whatever made it so, never sends a `Submit`, and only `Delivered` and `Undelivered` change it.
   - A `Send` in time for an `unknown` row gives `SubmitStop`.
   - A `Send` in time for a final row gives `SubmitStop`: of the current store, of another one, and of one that went back.
5. **T25c**, beside test 17 of SCR-005: `Submit` X; X becomes `unknown`; `Submit` Y; then the late `Send` for X. No `SubmitStop` goes out, and Y is taken whole.
6. **T25c:** the order above: 300 heard, `OutStore` 299, the vault starts again, `OutStore` 301. Nothing leaves, and every `sending` row is unresolved. Then another store: new submissions leave, old rows are not asked.
7. **T25c:** a row is `sending`, the link is down until 21 days after `created`, and comes back: no `Submit` of it leaves. If the edge had taken it, its `Delivered` makes the row `delivered`.

## Effects elsewhere

### SCR-005

Its file is not edited here. On acceptance the texts of changes 1 and 2 replace those quoted.

### The code of T25b1 (pull request 158)

Ruled by the CTO: pull request 158 merges as reviewed, and card T25b2 makes these changes before anything reads the column. No database with `asks` exists outside tests.

- **`row.rs`:** `asks` is removed: `State::Unknown` has no field (35-40, 214-217, 266-268, 297, 301, 316, 342). `begin` has no arm for it (247). `Accepted` only gives up the blob (334-338). The texts at 110-112 and 222-223 no longer speak of a row that "still asks".
- **`row.rs:320`, one line: it follows the cell.** Each `Send` in time is answered: pieces if the row counts and has its blob, else `SubmitStop`.
- **`tests.rs`:** the constant `ASKS` goes. *Measured*, these need new expectations: `a_final_row_keeps_its_first_result`, `a_row_that_is_unknown_by_its_age_only_hears_every_status_and_sends_no_pieces`, `an_unresolved_row_hears_only_the_results`, `only_what_the_edge_has_not_confirmed_is_asked_again`.
- **`tests/walk.rs`:** `with_its_store_every_row_ends_and_no_answer_is_false` follows the new test 3 (1k). The floor of 40,000 states is above the 39,156 measured. The broken rule `RowForgets` has nothing left to forget; a vault that asks about `unknown` rows and believes the answer takes its place.
- **`plan/status/T25b1.md`:** blocker A goes, B stays. Readings C and D are now the rule for all `unknown` rows. Reading E is reversed. F points to the duty below. Item 7 and the walk's table change.

### Cards

- **T16c5:** the line of `outbound_store` above, and `submission` as SCR-005 has it. The CTO places the lines.
- **T25b2:** it removes `asks`, as listed above. Its calls return `edge_store` and `created` too ("Ruled by the CTO", 1).
- **T25c:** it reads the row first and the store after it, and never repeats a `Submit` for an `unknown` row. It judges "in time" by the id of its last `Submit`.
- **T25: the card is amended on acceptance.** This pull request does not edit it. The text for "T25d: what it has to answer":

> - **When the vault's databases and the edge's store no longer fit together.** A `sending` row is asked about only if its `edge_store` is the current `seq` and the store has not gone back. Each of these four cases can make that look true when it is not. The edge then answers `KeyExpired` for a message that may have arrived, or takes it a second time. T25d closes all four before a restored vault may ask or send:
>   1. **`system.db` is lost.** The numbers start at 1 again, and an old row with `edge_store` 1 matches a store that it never saw.
>   2. **`system.db` is an older copy, and gives out numbers a second time.** Copy at `seq` 5, rows relayed to 6 and 7: the next two stores are 6 and 7 again.
>   3. **`system.db` is an older copy that lost a `went_back`.** The store looks well if its number has caught up with the older `accepted`.
>   4. **An account's database is an older copy** in which a row is `sending` that has since heard `Lost` or a final code. Its journal may have left the edge, also that of a message that was delivered.
> - *A cheap sign, which does not find all of it:* a row whose `edge_store` is greater than the current `seq`, or that has one while no store is known, proves that `system.db` is behind. Equal numbers prove nothing.
> - *Not in danger:* `unknown` rows. The vault never asks about them.

### The member and the client

The state, the button and the warning do not change. An `unknown` submission can still become `delivered`, or `failed` with `undelivered`. It can no longer become `failed` with `keyExpired` or `refused`.

## What this does not decide

- What the edge does with a refusal that it takes back later (the handoff of T25b1, "Open: a false `refused`"). The walk still finds it.
- How a restored vault is recognised, and what the operator confirms (T25d).
- The version of `system.db` that gets `outbound_store`.

## Ruled by the CTO, 2026-12-29

1. **The calls without a user also return `edge_store` and `created`.** The list in `docs/company/decisions.md:114` ("ids, ciphertext, size, key id, hold time and state, and nothing else") does not name them, and the rule cannot work without them (`row.rs:48-57`). The list is the CTO's reading, so no decision of the CEO is needed. The CTO writes the line in the decisions log and tells the CEO.
2. **A `Send` in time for an `unknown` row gets `SubmitStop`** (1b).

Nothing is open.

## Draft row for the decisions log

> | 2026-12-29 | **SCR-096 accepted: the vault never asks the edge about an `unknown` submission, and `outbound_store` gets `went_back`.** Only `Delivered` and `Undelivered` still change an `unknown` row. A `Send` in time for a row that is final or `unknown` gets `SubmitStop`. `went_back` says that the edge's store came back with a lower number, and stays 1 until another store appears. Card T25 gets four cases for T25d. | CTO, under the CEO's delegation | No stored value has a wrong side that tells the member a false "safe to send again"; a store that caught up would look well after a restart | A column `asks`; `went_back` in memory only | None known. The cost: a row that is still `sending` and unsettled 21 days after it was made, and that the edge never took, stays `unknown`, with the warning, for good |

## Not checked

- The changed `row.rs` was a probe and is not in the repository. The card's engineer writes the real one.
- The store's table was tried in SQLite's command line, not through `rusqlite`.
- The order in which a store catches up is worked out by hand.
- The code of the edge for these frames (T24c) is not built.
