# SCR-096: Two stored facts of a submission: whether the vault still asks, and that the edge's store went back

- Status: proposed. The CTO has ruled that both facts are stored, and that this request is accepted before card T16c5 writes the tables and before T25b2 and T25c are released
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO
- Spec sections changed: B5.5 (table `submission`; table `outbound_store` in `system.db`), both as SCR-005, change 4, leaves them
- Accepted requests changed: SCR-005, change 4 (two columns, one check) and one cell of the table in section 6
- Protected parts touched (B0.9): the EVP semantics (B5.3), through change 3 only: when a `SubmitStop` goes out. No byte of a frame changes. The commit ordering of B5.5 is applied and not changed. INV-11 (B1.2) only through open point 1
- Human review needed: none beyond the CTO, after the Fable 5.2 check that a protected part gets. Nothing here is cryptographic
- Sources: SCR-005, sections 3, 4, 6, 7, 8 and change 4; SCR-061 (table `submission`); cards T16c5 and T25; `docs/company/decisions.md:114`. **Not merged, and named so where used:** pull request 158 (card T25b1) at `94af1a8`, its handoff `plan/status/T25b1.md`, and its Fable 5.2 review, which read `7b7a878`
- Line numbers: `row.rs` is `crates/vault-core/src/outbox/row.rs` at `94af1a8`; all others are `main` at `431bd9d`

*Worked out* is a step of logic from the quoted text. *Judgment* has no source.

## Summary

The rules of SCR-005 need two facts that its tables cannot hold. One belongs to a submission: whether an `unknown` one is still asked about. The other belongs to the edge's store: that it once came back with a lower number. This request gives each a column. Without the first, a member can be told "safe to send again" of a message that may have arrived.

## The problem

### `asks`: two kinds of `unknown`

SCR-005, section 8, names three reasons why a row is unresolved (`scr/005-outbound.md:254-256`):

> 1. its `edge_store` is not the current store, or the current one went back;
> 2. the edge said `Lost`, or contradicted itself;
> 3. 21 days (1,814,400 s) have passed since `created`. […] The vault goes on asking, with the header alone, if the store is still the same. It can still hear the truth.

All three give the state `unknown`, but the vault treats them differently. By section 6 (`:204`), `Send`, `Later`, `NotYet`, `Accepted`, `KeyExpired` and `Refused` "count only for a row whose `edge_store` is the current store and that is not unresolved by case 1 or 2 of section 8", and its table has a column for "`unknown` by case 3 only" (`:206`).

Case 1 can be worked out each time from `edge_store` and the current store. **Case 2 cannot be worked out from anything in the row.** What goes wrong if it is forgotten (*worked out*; the test `a_lost_row_never_believes_a_later_key_expired` of pull request 158 has the same order):

1. The edge took the message. Its journal is damaged, and it says `Lost`. The row becomes `unknown`, and the edge gets its `OutDone`.
2. The key ends, and the edge removes the journal.
3. The vault takes the row for one of case 3 and asks. The edge knows neither the id nor the key and answers `KeyExpired`.
4. The row becomes `failed` with `keyExpired`. The member reads that sending again is safe. The message may have arrived.

The type in pull request 158 therefore has `Unknown { asks: bool }`, with the words "**It has to be stored:** a row that forgot a `Lost` would believe a later `KeyExpired`" (`row.rs:35-40`).

**The direction of the flag:** true means "unknown by its age only, so go on asking". `Lost` and a contradiction make it *false*, for good.

### `went_back`: a lower number is seen once and counts until another store

Section 8 (`scr/005-outbound.md:244`), for the same store with a lower number:

> The operator is told. No submission becomes `sending`, and every `sending` row is unresolved, until another store appears

The table of change 4 (`:416`) has `seq`, `store` and `accepted`. `accepted` stays at the highest number heard (`:238`), so an edge that still names a lower number is found again at each `OutStore`. An edge that has reached the number again is not. *Worked out:*

1. The vault has heard 300. The edge has accepted 303; the `Accepted` of the last three were lost, so their rows are `sending`.
2. The edge's disk is put back to a copy with 299. The vault sees it and stops.
3. The vault starts again, and a fact that was only in memory is gone. The disk is put back once more, to a copy with 301.
4. 301 is not below 300, so all looks well. The vault asks about number 302. That store does not know it: it takes the message a second time, or answers `KeyExpired`, falsely.

A row cannot carry this instead: "unresolved" is "asked of each row each time and never swept once" (`:229`), so a row that nobody looked at in step 2 is still `sending` in step 3. `Store::went_back` in pull request 158 says "This stays until another store appears, so the caller has to keep it" (`row.rs:66-67`).

A single put-back to a copy that is not below 300 stays unseen, as section 8 says (`:246`). This request does not change that.

## Changes

### Change 1: `submission.asks`

**Now** (SCR-005, change 4, `:407`): "`edge_store INTEGER,` between the two, and at the end one more check, `CHECK(state<>'sending' OR edge_store IS NOT NULL)`."

**Proposed:** behind `edge_store`, one more column, and one more check at the end:

> ```sql
> asks INTEGER NOT NULL DEFAULT 0 CHECK(asks IN(0,1))
> CHECK(asks=0 OR (state='unknown' AND edge_store IS NOT NULL))
> ```

| | |
|---|---|
| Meaning | 1: the row is `unknown` by case 3 only, and the edge never confirmed it. The vault asks again while the store is the same, and every answer counts. 0 in an `unknown` row: only `Delivered` and `Undelivered` change it |
| Default | 0. It is the safe side: a wrong 0 costs an answer that nobody asks for, a wrong 1 can believe a false `KeyExpired` |
| Values | 1 only in the state `unknown`. In every other state 0, which the check enforces |

**What sets and clears it.** Each step is one transaction with the change of the state, the blob and the charge.

| Step | `asks` | `row.rs` |
|---|---|---|
| The row is made; every step among `held`, `queued`, `sending`, `canceled` | 0 | |
| `sending` with its blob, of the current store, which did not go back, and 21 days since `created` → `unknown` | **0 → 1** | 215-217 |
| The same without its blob (the edge confirmed it) → `unknown` | 0 | 215-217 |
| `sending`, but the store is another one or went back → `unknown` | 0 | 214 |
| `sending`, and the edge says `Lost` or contradicts itself → `unknown` | 0 | 314-317, 341-343 |
| `unknown` that asks, and hears `Lost` or `Accepted`: stays `unknown` | **1 → 0** | 314-317, 334-336 |
| `unknown` that asks, and hears `Delivered`, `Undelivered`, `KeyExpired` or `Refused`: final | **1 → 0** | 304-311, 340-349 |
| `unknown` that asks, and the store changes or goes back | stays 1 and has no effect: nothing is asked, and only the results are heard | 247, 262-264, 301 |

- **It never goes from 0 to 1 in a row that is already `unknown`.**
- Two of these steps are readings of T25b1 that its handoff lists as accepted by the CTO: a row that the edge confirmed is not asked after its 21 days (C), and `Accepted` ends the asking (D). In both the edge has the message and reports by itself (`:200`). *What it loses:* a contradiction about such a row is not told to the operator.
- After `Lost` the change to 0 is committed before `OutDone` is sent. That is SCR-005's order ("after the commit `OutDone`", `:213`), and here is a reason for it.
- `updated` is "When `state` last changed" (SCR-061, section 5). A change of `asks` alone does not touch it.

### Change 2: `outbound_store.went_back`

**Now** (SCR-005, change 4, `:416`): `outbound_store(seq, store, accepted)`.

**Proposed:** one more column at the end:

> ```sql
> went_back INTEGER NOT NULL CHECK(went_back IN(0,1))
> ```

| | |
|---|---|
| Meaning | 1: the current store named a number below the highest that the vault had heard of it |
| Default | **None, so whoever writes the row has to say it.** 0 is the unsafe side: a write that replaced the row and forgot the column would allow sending again |

| Step | `went_back` | `row.rs` |
|---|---|---|
| The first store, or another store, also one that was there before: the row is replaced and `seq` goes up | 0 | 169-177 |
| An `OutStore` with the current name and a lower number | **→ 1** | 178-183 |
| An `OutStore` with the current name and any other number; every `Accepted` | unchanged | 179, 197-202 |

**The sentence behind the table, now** (`:419`): "When another store appears, `seq` goes up by one and `store` and `accepted` are replaced, also if that store was there before."

**Proposed:**

> When another store appears, `seq` goes up by one, `store` and `accepted` are replaced and `went_back` becomes 0, also if that store was there before. When the current store names a number lower than `accepted`, `went_back` becomes 1 and `accepted` stays; it is 1 until another store appears.

- **Nothing but another store clears it.** No command and no restart does.
- The code of the link writes it, in the transaction that handles the `OutStore`, before any row is compared with the store. SCR-005 has the rule on the writer already (`:419`).
- It is a fact of the store and not of a row, so it is in `system.db` and there is one of it.

### Change 3: one cell of SCR-005, section 6

**Now** (`:208`), for `Send` and a final row: "`SubmitStop`".

**Proposed:** "`SubmitStop` if the row's `edge_store` is the current store and that one has not gone back; else nothing".

**Why.** The sentence in front of the table (`:204`) lets `Send` count "only for a row whose `edge_store` is the current store", and "A frame that is not heard changes nothing". Sentence and cell disagree for a final row of an earlier store, and for one that was cancelled and never relayed. The code follows the sentence (`row.rs:301`, `320`; reading E of the handoff). No piece goes out either way, and the edge drops an open body at the next `Submit` (`:132`).

## The two tables, whole

SCR-061's line, with SCR-005, change 4, and this request:

```sql
CREATE TABLE submission(id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=16), blob_id BLOB UNIQUE, size_bytes INTEGER NOT NULL CHECK(size_bytes>=0), key_id BLOB NOT NULL CHECK(length(key_id)=32), edge_store INTEGER, asks INTEGER NOT NULL DEFAULT 0 CHECK(asks IN(0,1)), rcpt_count INTEGER NOT NULL CHECK(rcpt_count BETWEEN 1 AND 100), hold_until INTEGER, state TEXT NOT NULL CHECK(state IN('held','queued','sending','delivered','failed','canceled','unknown')), failure TEXT CHECK(failure IN('keyExpired','refused','undelivered')), created INTEGER NOT NULL, updated INTEGER NOT NULL, CHECK((state='failed')=(failure IS NOT NULL)), CHECK((blob_id IS NULL)=(size_bytes=0)), CHECK(state NOT IN('held','queued') OR blob_id IS NOT NULL), CHECK(state NOT IN('delivered','failed','canceled','unknown') OR blob_id IS NULL), CHECK(state<>'sending' OR edge_store IS NOT NULL), CHECK(asks=0 OR (state='unknown' AND edge_store IS NOT NULL)));
CREATE TABLE outbound_store(seq INTEGER PRIMARY KEY, store BLOB NOT NULL CHECK(length(store)=16), accepted INTEGER NOT NULL CHECK(accepted>=0), went_back INTEGER NOT NULL CHECK(went_back IN(0,1)));
```

*Measured* in the command line of SQLite 3.54.0, in memory: both lines are taken; `sending` → `unknown` with `asks` 1 → `asks` 0 → `failed` works; refused are `asks` 2, `asks` `NULL`, `asks` 1 without an `edge_store`, `asks` 1 in `delivered`, and a store without `went_back`.

**What a reader of an old row sees.** There are none. Neither table is in `spec/*.sql`, in `contracts.lock` or in a crate on `main`, so both columns come with the first `CREATE` lines and need no migration. This is why the request goes before T16c5. *Worked out*, if a column were added later instead: an old `unknown` row would read `asks` 0 and be asked no more, which is safe. An old store could only be given 0, which is not.

## Alternatives

| For | Alternative | Judged |
|---|---|---|
| `asks` | **Set `edge_store` to `NULL` when an `unknown` row no longer asks** (an idea in the handoff) | **Works, not taken.** The checks allow it, and a row without a store is never "of the current store", so nothing but the results is heard. After such a row becomes final, a late `Send` gets nothing in place of `SubmitStop`, which is harmless (change 3). *What it loses:* `edge_store` no longer means "the store that was current when `sending` was set" (`scr/005-outbound.md:193`), nobody can see later which store it was, and a safety rule hides in a `NULL`. Open point 3 |
| `asks` | Work it out from `updated` and `created` (21 days between them) | Fails. A `Lost` that comes after the 21 days leaves the same two times |
| `asks` | Work it out from the blob | Fails. No `unknown` row has one |
| `asks` | An eighth state | Works, but the list of states is the client's too (SCR-061), and the member sees no difference. A closed list would grow for a detail of the vault |
| `asks` | Never ask about an `unknown` row | Needs no column, but takes back section 8, case 3: "It can still hear the truth" |
| `went_back` | Keep it in memory and find it again at each `OutStore` | Fails in the order above: a store that has caught up looks well after a restart of the vault |
| `went_back` | Set `accepted` to the largest number, so that every later one is lower | Works for an honest edge. It destroys the number that the operator needs, and hides a fact in a number |
| `went_back` | Mark every `sending` row at once | Fails. The rows are in other databases without a common transaction, and SCR-005 rules "never swept once" (`:229`) |

## Tests that the build cards must carry

1. **T16c5:** every new `CHECK`, one row on each side; a store without `went_back` is refused.
2. **T16c5:** each step of the two tables above, written, the database closed and opened, and read back equal.
3. **T25b2:** a row that asks hears `Lost`, the vault starts again, `KeyExpired` comes: the row stays `unknown`. The same with `Accepted` in place of `Lost`.
4. **T25c:** a crash between the commit of `Lost` and `OutDone`: the edge repeats `Lost`, it gets its `OutDone`, and the row stays as it is.
5. **T25c:** the order of `went_back` above: 300 heard, `OutStore` 299, the vault starts again, `OutStore` 301. Nothing leaves, and every `sending` row is `unknown`. Then another store: `went_back` is 0, new submissions leave, old rows are not asked.

## Effects elsewhere

- **SCR-005.** Change 4 gets the two columns and the check, and section 6 the corrected cell. Its file is not edited here.
- **T16c5** (`plan/tasks/T16.md:681`). "Deliverables" names "`edge_store` and the state `unknown` from SCR-005"; the two columns join them. The CTO places the `CREATE` lines and the hashes in `contracts.lock`.
- **T25b1** (pull request 158). No change to its rules: `Unknown { asks }` and `Store::went_back` are the two columns.
- **T25b2.** *Begin* and *settle* write `asks`, and the row that they judge has to carry it (open point 1).
- **T25c.** It reads the row first and the store after it, writes `went_back` before it judges a row, and keeps asking only rows with `asks` 1.
- **T25d: numbers that start again.** The first store gets `seq` 1 (`row.rs:176`). If `system.db` is lost and an account's database is kept, the numbers start at 1 again, an old row with `edge_store` 1 matches a store that it never saw, and that store's `KeyExpired` is believed. This holds for a `sending` row **and for an `unknown` row with `asks` 1**; one with `asks` 0 is safe. An older copy of `system.db` can also have lost a `went_back`. **Closing this is T25d's duty**, before a restored vault may send. No column here does it.
- **The member and the client: nothing changes.** `asks` and `went_back` are in no answer of `EmailSubmission/get`. Both kinds of `unknown` show the same: the message may or may not have gone out, with "send again" and the warning that it may arrive twice (the CEO's answer C1). A row that asks can still become `failed` with `keyExpired` or `refused`, and then "send again" needs no warning. That is why a wrong 1 is the dangerous fault.

## What this does not decide

- What the edge does with a refusal that it takes back later (the handoff of T25b1, "Open: a false `refused`").
- How a restored vault is recognised, and what the operator confirms (T25d).
- How often a row with `asks` 1 is asked, and when it stops. SCR-005 names the backoff of B5.3 and no end.
- The version of `system.db` that gets `outbound_store`, and an index for the rows that ask.

## Open for the CTO

Points 2, 3 and 4 can change the `CREATE` lines, so they are needed before T16c5; the lines above assume 2(a), the column of 3 and no default. Point 1 is needed before T25b2 only.

1. **May the calls without a user return `asks`?** They return "ids, ciphertext, size, key id, hold time and state, and nothing else" (`docs/company/decisions.md:114`). The rule also needs `edge_store` and `created` of the row (`row.rs:48-57`), which that list does not name either.
   (a) Read all three as part of "state": facts of the vault about its own sending, with nothing about the message. **Recommended**, medium-high, with a line in the decisions log. (b) Ask the CEO. (c) Judge the row inside `inkfold-store`, so that nothing more is returned; the rule of T25b1 then moves out of `vault-core`.
   *What would change it:* a reading that the CEO's yes covers the listed words only; then (b).
2. **Which `size` does the header of a row that asks carry?** Found while writing this. `Submit` has a `size` from 1 to 75,497,472, and "A `size` of 0 […] is a broken frame" (`scr/005-outbound.md:90`, `:96`). A row that asks has no blob, and `CHECK((blob_id IS NULL)=(size_bytes=0))` makes its size 0. So the question "with the header alone" (`:256`) cannot be built from the row.
   (a) Send 1. The edge answers a known id from its journal, by id and account, and else `KeyExpired`, because the key has ended (section 4, lines 1 and 2); a `Send` would get `SubmitStop`. **Recommended**, medium: no new column, but a frame that states a false size. (b) A third column that keeps the size. (c) Let `size_bytes` stay in a row that asks; then everything that adds up charges must leave it out.
   *What would change it:* an edge that compares the size of a known id. SCR-005 asks for no such check.
3. **A column for `asks`, or `edge_store` `NULL`?** The column is recommended, medium-high: it can be read and checked. The other needs one column less and is safe too.
4. **No default for `went_back`?** Recommended, high. With `DEFAULT 0` it would look like `asks`, but a forgotten value would then allow sending.

## Draft row for the decisions log

> | (date) | **SCR-096 accepted: two stored facts of outgoing mail.** `submission.asks` says whether the vault still asks the edge about an `unknown` submission: only if its 21 days are over and nothing else is wrong. `outbound_store.went_back` says that the edge's store came back with a lower number, and stays until another store appears. SCR-005's cell for `Send` and a final row is corrected. | CTO, under the CEO's delegation | A row that forgot a `Lost` would tell the member that sending again is safe; a store that caught up would look well after a restart | `edge_store` `NULL` in place of `asks`; `went_back` in memory only | None known. Open points 1 to 4: (rulings) |

## Not checked

- No product code ran, and the tests of pull request 158 were read and not run. The two `CREATE` lines were tried in SQLite's command line, not through `rusqlite`.
- The order in "`went_back`" is worked out by hand. The walk of T25b1 has a store that was put back, but no restart of the vault that forgets it (*read in the handoff's table of runs*).
- Whether the edge's code (T24c, not built) compares the `size` of a known id.
