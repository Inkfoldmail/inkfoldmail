# SCR-038: The account database for mail from the edge

- Status: accepted by the CTO under the CEO's delegation, 2026-12-29, after three checks and one delta read by agents that did not write it (the last two by Opus 5.6, which the CEO allowed that day until Fable 5.2 is available). Decision 6 rests on the CEO's own answers of 2026-12-29. Shredding is not part of it. **Read with [SCR-105](105-amendments-from-the-store-and-member-cards.md), 2026-12-30,** which amends decisions 1 and 5; its item A, on decision 6, is a working reading and open with the CEO
- Date: 2026-12-28
- Author: agent (Opus 5.6) for the CTO
- Spec sections changed: B5.5 (values, units, one line of SQL, "Commit protocol", cross-database rule 3, "`/changes`"), B5.3 ("Semantics", two sentences), B1.2 (the words of INV-11), B2.3 (how long two data stay), B10.1 (the account-data rule), B11.7 and B11.9 (the same rule, repeated), B4 (the words for `inkfold-ingest`). The new file `spec/account.sql`. The project rules file `CLAUDE.md`, one sentence
- Protected parts touched, all B0.9: the commit ordering and the `/changes` design, retention included (decisions 3, 4, 5); the EVP semantics (5, 8; 7 and 9 each add a case without an answer); the coding rules, B10.1 (6). INV-11 (6). The schema (1, 2, 9; decision 2 changes a `CREATE` line)
- Human review needed: none beyond the CTO for decisions 1 to 9 and 11; the cryptographer for shredding. Decision 6 changes the words of INV-11 and of the account-data rule in `CLAUDE.md`. The CEO allowed the exception for the four calls on 2026-12-29 ("yes allow the INV-11 exception for the four store calls"). The CEO allowed the account database pool underneath them the same day; the check is made above it, by `account(auth)` or by one of the four calls
- Sources: three checks of this draft, 2026-12-28 and 2026-12-29 ("the check"); the cards T16 and T05 (on `main`), T17, T18 and T32 (on their branches); SCR-043, SCR-044 and SCR-047 (accepted); findings AF-08, AF-09, AF-12, AF-23, AF-30, R-25, R-37, R-41; ADR-019 and ADR-020 (both Proposed)

*Measured* means run for this request or by its checks, in SQLite 3.54.0 or 3.50.4 on the build machine. Neither is the SQLite that
`rusqlite` 0.44.0 brings (3.55.0, card T16). The third check ran the SQL in 3.55.0, without `rusqlite`. *Recalled* means from memory and not checked. Every recommendation is
*judgment*. A value marked **proposal** is not in the spec.

## Summary

The vault keeps one database file for each account. B5.5 gives its tables and the order in which a message is
committed. It does not give the numbers that go into the columns, and in several places its text contradicts itself or
loses data. So card T16b (the account database) and card T17a (ingest) cannot be written out.

This request proposes ten decisions, 1 to 9 and 11. **One `CREATE` line of B5.5 changes: `quota` gains two checks (decision 2). No other table, column or
index changes.** The rest is fixed values, the first rows of a new account (two counters and the quota), and sentences. Other changed lines are shown only
for options that are not recommended. Shredding, which was decision 10, is not proposed now. It stands under "Later, with the cryptographer (B6.9)".

## What B5.5 fixes today

The tables that a delivery from the edge touches, quoted:

```sql
CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1), limit_bytes INTEGER NOT NULL, used_bytes INTEGER NOT NULL DEFAULT 0, CHECK(used_bytes<=limit_bytes));
CREATE TABLE mailbox(id INTEGER PRIMARY KEY, role TEXT, enc_name BLOB NOT NULL, parent_id INTEGER REFERENCES mailbox, sort INTEGER NOT NULL DEFAULT 0);
CREATE TABLE email(id INTEGER PRIMARY KEY, blob_id BLOB UNIQUE NOT NULL, pkesk BLOB, envelope BLOB NOT NULL, routing BLOB NOT NULL, received_hour INTEGER NOT NULL, size_bucket INTEGER NOT NULL, size_bytes INTEGER NOT NULL, thread_hint BLOB, edge_sig BLOB NOT NULL, seal_epoch INTEGER NOT NULL, created_change INTEGER NOT NULL);
CREATE INDEX email_thread ON email(thread_hint);
CREATE TABLE email_mailbox(email_id INTEGER REFERENCES email ON DELETE CASCADE, mailbox_id INTEGER REFERENCES mailbox, PRIMARY KEY(email_id,mailbox_id)) WITHOUT ROWID;
CREATE INDEX em_mb ON email_mailbox(mailbox_id,email_id);
CREATE TABLE changelog(type INTEGER, change_id INTEGER, item_id INTEGER, op INTEGER, PRIMARY KEY(type,change_id,item_id)) WITHOUT ROWID;
CREATE TABLE state(type INTEGER PRIMARY KEY, last_change INTEGER NOT NULL, min_retained INTEGER NOT NULL);
CREATE TABLE ingest_dedupe(delivery_id BLOB PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID;
```

`push_outbox` belongs to the commit too: step 2 says "insert previews into `push_outbox`". See decision 5.

The commit protocol, quoted:

> 1. Write the blob to a temporary file → `fsync` → rename → `fsync` the directory.
> 2. One transaction in the account database: insert the email and its links, bump `state`, append to `changelog`, add to `used_bytes`, insert previews into `push_outbox`, record `ingest_dedupe`. The `CHECK` on `quota` makes the quota atomic.
> 3. Commit.
> 4. Send `Ack` to the edge.

### What is missing or contradictory

| # | Gap | Found by | Decision |
|---|---|---|---|
| 1 | No value for `changelog.type`, `changelog.op`, `state.type`; no key for `meta`; no unit for any time column | T16 OP-8 | 1 |
| 2 | Nothing says which schema version an account file has. The log is in `system.db`, and no transaction covers both files | T32 OP-7 | 1 |
| 3 | An exact arrival time stands beside the coarse `received_hour` | T16 OP-15; R-41 | 1 |
| 4 | "Add to `used_bytes`" does not say what is counted, or when it is given back | T16 OP-9; R-25 | 2 |
| 5 | The `CHECK` refuses a new limit below the present use | T16 OP-9 | 2 |
| 5a | The `CHECK` accepts negative values, so a wrong giving-back goes unseen | the check, *measured* | 2 |
| 6 | The query can cut inside one change and lose the rest. It names no type and no order | T16 OP-10; T18, deliverable 8 | 3 |
| 7 | A client ahead of the vault is told that nothing changed | T18 OP-9 | 3 |
| 8 | An id can be given twice: SQLite gives the highest `email.id` again after that row is deleted | this request, *measured* | 3 |
| 9 | "Retention is 90 days", and no column holds a date | T16 OP-11 | 4 |
| 10 | The blob is written before a repeat or a full quota is found. Each new try leaves a blob for an hour | T17 OP-2 | 5 |
| 11 | Nothing says what a repeat is answered with | T17 OP-2 | 5 |
| 12 | B4 gives the commit protocol to two crates | T17 OP-3 | 5 |
| 13 | Previews are deferred from V1 and have no limit, but step 2 stores them | T17 OP-15; AF-12 | 5 |
| 13a | A sweep beside an insert can delete the body of a message that is then committed and acknowledged | the check | 5 |
| 14 | INV-11 wants a user's `auth`. Ingest has no user | T16 OP-16; T17 OP-5; AF-30 | 6 |
| 15 | `received_hour` and `size_bucket` are "NOT NULL" and exist only inside `routing`, which the vault may not decode | T17 OP-4; T05 OP-4 | 7 |
| 16 | "30 days" for a delivery id, against "no age limit" (ADR-019 point 6) | T16 OP-14; T17 OP-14 | 8 |
| 17 | Mail needs an Inbox, `enc_name` is "NOT NULL" and encrypted, and nobody is named who makes it | T16 OP-13 | 9 |
| 18 | A file deletion cannot be part of a database transaction; the envelope stays readable; copies made before an upgrade have no age limit | T16 OP-12; AF-23; R-37 | later |
| 19 | `edge_sig` is "NOT NULL", and mail sealed by a client has none | T16 OP-20; AF-08 | 11 |

## The decisions

### 1. Values and units

Three parts, all invisible to a user and expensive to change once real mail is stored.

**Types and operations.** Options:

- **A (recommended).** `type`: 1 is Mailbox, 2 is EncryptedEmail. `op`: 1 created, 2 updated, 3 destroyed. **Proposal.**
  Reason: B5.6 has `/changes` for these two types only. Cost: none. Invariant: none.
- B. Text in place of numbers. Cost: changes the column types. Invariant: none.

A delivery writes one entry: type 2, created. It writes no Mailbox entry, because the `mailbox` row does not change.
If `spec/jmap.md` later puts message counts into a Mailbox, a delivery must log type 1 as well. That changes code
and no table.

**`meta` and the schema version.** Options:

- **A (recommended).** `meta` has no key in V1; a key needs a change request. The version of an account file is SQLite's own
  `user_version` field: 1 for the first schema, set in the same transaction as the tables. A file with a lower number is
  reported as not migrated, one with a higher number is refused. The store finds this out, not the pool: it
  reads `user_version` on the connection it is given, before anything else, because it owns the schema and its number. A file with number 0 and no table is one that *create* did not finish (decision 6). For a delivery
  the answer is "not migrated" too. A higher number is result 13. **Proposal.** Reason: it can be read before any table
  exists. *Measured*: it is undone by a rollback and is carried over by `VACUUM INTO`. Cost: the version is not visible as a
  row. Invariant: none.
- B. A `meta` key, for example `schema_version`. Cost: a name and a value format to fix, and a file without tables needs a
  rule of its own. Invariant: none.

What the rows in `system.db` then mean is T32 OP-7 and stays with T32b.

**Time columns.** `account.db` has seven. Options:

- **A (recommended).** **Proposal:**

  | Column | Unit | Written by |
  |---|---|---|
  | `email.received_hour` | whole hours since 1970-01-01 00:00 UTC | T16b |
  | `ingest_dedupe.at` | the same, rounded down | T16b |
  | `upload.expires`, `submission.hold_until`, `submission.updated`, `device.created`, `push_outbox.created` | whole seconds since 1970-01-01 00:00 UTC | T16c and later |

  Reason: the example in B5.6 (`"receivedHour":494112`) is 15 May 2026, 00:00 UTC, when it is counted this way (calculated). An hour in
  `ingest_dedupe.at` removes one of the exact times that R-41 names. Cost: no exact arrival time for support.
  Invariant: none; it serves threat model B2.3.
- B. Seconds everywhere except `received_hour`. Cost: R-41 stays as it is. Invariant: none.

R-41 is not closed by A. The modification time of a blob file still shows the moment of arrival, and the sweep needs it (T16
OP-15). Whether the last five should be rounded is for the cards that write them.

Confidence: high that the numbers must be fixed here, high on the types, medium on `user_version`. What would change it: T32b
needing more than one number for each file.

### 2. What the quota counts

- **A (recommended).** `size_bytes` is the stored length of the body, `pkesk`, `envelope` and `routing` together, padding included.
  For mail, `used_bytes` rises by `size_bytes` in the commit transaction and falls by it in the transaction that deletes the row. Uploads are charged too: B5.6 has
  "quota charged in the upload transaction". Their rule comes with T16c. **Proposal.** Reason: `fsck` can recount it from what is stored, mail and uploads together, and no part of variable length is free. Card T16
  recommends the same without `routing`, which had no length limit then; it is 39 bytes now (SCR-047).
  Cost: padding is charged. A body just over 16 MiB is stored, and charged, as 64 MiB. The vault cannot charge the true size,
  because hiding it is the purpose of the padding. The client has to explain that. Invariant: none.
- B. The body only. Cost: envelopes are free, and they have no size limit (AF-32, R-25). Invariant: none.
- C. The size of the files on disk. Cost: cannot be added up inside one transaction. Invariant: none.

**A limit below the present use.** *Measured*: the `CHECK` refuses it. Options:

- **A (recommended).** Keep the `CHECK` and refuse the change. The store answers with a typed "the limit is below the use". Cost: a full mailbox cannot be frozen by
  lowering its limit. Invariant: none.
- B. Drop the `CHECK` and compare in code. The changed line:

  ```sql
  CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1), limit_bytes INTEGER NOT NULL, used_bytes INTEGER NOT NULL DEFAULT 0); -- the last CHECK is gone
  ```

  Cost: removes the protected sentence "The `CHECK` on `quota` makes the quota atomic". Invariant: none.

**The order, so that `system.db` never keeps a refused limit.** B5.5: "the limit comes from the system database through an intent."

1. The admin's change writes an `intent` that holds the new limit. `account.quota_bytes` keeps the old value.
2. `vault-core` calls the store's *set the limit* (decision 6). The account's file takes the new limit, or refuses it.
3. Taken: one transaction in `system.db` sets `quota_bytes` and marks the intent `applied`. Refused: the intent is marked `failed` and `quota_bytes` is not touched. The administrator learns only
   "refused: the mailbox holds more than the new limit", through `vault-core`.
   With any other result the intent stays `pending` and `quota_bytes` is not touched. `vault-core` tries again while it runs, and not only at the next start. What ends an intent whose account is gone is T32c's.

**The order between intents.** Each intent carries a sequence number: its `id`, which rises. Intents are marked and never deleted, so no number comes back. The intents of one account are applied in that order. A newer one waits while an
older one is `pending`, so an older intent is never applied over a newer one. *Measured*: without this rule an old limit of 500, replayed after a new one of 600, wins.

**After a crash.** `vault-core` replays the pending intents at start, in order, and again while it runs. `fsck` does the same each week. The same limit is accepted a second time (*measured*), because the file already enforces it. A limit that was refused
before the crash may be taken after it, if the use has fallen. That is what the administrator asked for. While an intent is `pending`, the account's file holds the limit in force, and `system.db` holds the last one that was completed.

T16b builds the call of step 2. Steps 1 and 3 and the replay are T32c's, and the message is T34's. **Test duties:** for T32c, two intents for one account with a crash after every step, and the newer limit always wins; for T16b, the same limit
set twice.

**Negative values.** *Measured*: the `CHECK` of B5.5 accepts `used_bytes = -100`. Options:

- **A (recommended). This adds to a `CREATE` line of B5.5: it is a schema change.** The changed line, with two new checks:

  ```sql
  CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1), limit_bytes INTEGER NOT NULL CHECK(limit_bytes>=0), used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0), CHECK(used_bytes<=limit_bytes));
  ```

  *Measured*: giving back more than was used, a negative limit, a limit below the use and a charge over the limit are each refused; a limit equal to the use is accepted. The store
  also refuses a `size_bytes` below 0, in code only, and T16b tests that: *measured*, a delivery of size -5 is stored and lowers the use. *Measured*: text and fractions pass both checks, so the store binds integers only. Cost: a wrong giving-back makes the deletion fail, where it would have gone unseen. Invariant: none.
- B. The same rule in code only. Cost: a mistake in that code is what the check is there to find. Invariant: none.

**Who gives the limit.** The caller of *create* passes it. The store never opens `system.db`.

**A trap.** *Measured*: with no row in `quota`, the update changes nothing and reports no error, so the account has no
limit. The commit must check that exactly one row changed, and fail if not.

Confidence: medium. What would change it: users surprised by the padding in the pilot.

### 3. `/changes` without a hole

*Measured* with the query of B5.5 and `LIMIT 3`: one change with five items returned three. The next call, from that change id, skipped
the other two for ever. With entries of two types in the table it also returned both.

- **A (recommended).** Every changed item takes a `change_id` of its own, one above the last for its type. The query becomes:

  ```sql
  SELECT change_id, item_id, op FROM changelog
   WHERE type = :type AND change_id > :since
   ORDER BY change_id, item_id LIMIT :max + 1;
  ```

  The row beyond `max` only tells whether there is more. `state` is read in the same read transaction. Cost: a request that
  changes 256 messages takes 256 numbers. Invariant: none. No line of the tables changes.
- B. One `change_id` for each request, and a page ends at the last change that fits whole (card T18a builds that rule). Cost: a
  change larger than `max` can never be served, and needs an error. Invariant: none.
- C. A state string that names the change and the item. Cost: changes "State is `base32(last_change)`", which is protected. Invariant: none.

With A, T18a's rule stays as a second guard and never has to act. These sentences go with it:

- `since > last_change` is answered with `cannotCalculateChanges`. Otherwise a client that is ahead, after a restore, is told that
  nothing changed. This does not catch a vault that has since passed the client's number; that is for SCR-006.
- `min_retained` is the lowest `since` that can still be answered. It starts at 0. **Proposal**; the reason: the first change is 1, and nothing is removed.
- The id of a new item is the `change_id` that created it, so `email.id` equals `created_change`. **Proposal**; the reason: within the life of one file, change ids never repeat. *Measured*:
  without such a rule SQLite gives the id of the last message again after it is deleted, and one id would mean two messages.

- After a restore from a backup `last_change` goes back, and ids are given again. That goes to SCR-006, together with the state.
- Mailboxes take their ids by the same rule, the first two included, and raise `state` for type 1. So do rows that a test makes.

**A duty of T16b's tests.** *Measured*: the primary key `(type, change_id, item_id)` accepts two items in one `change_id`, so only code holds the rule. T16b has a test that fails when two entries of one
type share a `change_id`, after every kind of write it makes.

Confidence: high in the fault, high in the remedy. What would change it: a client that needs all changes of one request in one page.

### 4. Ninety days without a date

- **A (recommended).** Read "90 days" as a minimum. T16b removes no entry, and `min_retained` stays 0. Cost: about 17 bytes for each
  entry (*measured*, one million created entries). An account at the tested ceiling of 500,000 messages with five entries for
  each, an assumption, holds about 43 MB. That a message with some id existed stays visible after it is deleted. Invariant: none.
- B. A date on each entry. The changed line:

  ```sql
  CREATE TABLE changelog(type INTEGER, change_id INTEGER, item_id INTEGER, op INTEGER, at INTEGER NOT NULL, PRIMARY KEY(type,change_id,item_id)) WITHOUT ROWID; -- "at" is new
  ```

  Cost: one column, a few bytes for each entry, and one more record of when a member acted. Invariant: none.
- C. A small table with the last `change_id` of each day. Cost: a new table; about 90 rows for each type. Invariant: none.

If trimming is wanted later, C is the cheaper of the two: a day after the table is added, entries start to have an age, and
entries from before count as made on that day. So waiting loses nothing.

This rewrites a protected sentence, "Retention is 90 days". Its two new sentences are part of what is proposed now. Otherwise T16b would depart from the spec from day 91 of the
first install.

Confidence: high that waiting is safe, medium that V1 never needs trimming. What would change it: a measured log size in the
pilot that matters, or a promise to members that deletion leaves no trace.

### 5. The commit protocol

**Where the duplicate check stands.** Options:

- A. The text as it is: the blob first, and the transaction finds the repeat. Cost: every repeat writes up to 64 MiB that stay for an
  hour. On a full disk a repeat is refused although its message is stored, so the edge keeps it and tries again. Invariant: none.
- **B (recommended).** A read in front of step 1, and the same check again inside the transaction. The four steps and their order stay.
  - *Before step 1*, the store asks in this order: is the delivery id known; is there a mailbox for it; would it pass the limit?
    A known id, a missing mailbox or a full quota ends the call before the body is read.
  - *Inside the transaction*, which takes the write lock at its start, the store asks for the id and the mailbox again. These checks and the `CHECK` on
    `quota` decide. The first read only saves work. (B9 wants the quota inside the transaction, and it is.)

  Cost: one short read for each delivery. Two deliveries of one id at the same moment can still both write a blob; the
  second one rolls back and deletes its own. Invariant: none.
- C. Open the transaction before the blob is written. Cost: a slow link holds the account's only writer while a body arrives.
  It changes the protected order. Invariant: none.

**The answers.** The `Nack` codes and waiting times stay with SCR-004.

This is the complete list of results of the insert call. Card T17a's `match` has one arm for each and needs no catch-all.

| # | The store reports | Ingest answers |
|---|---|---|
| 1 | committed | `Ack` |
| 2 | stored already: the id is in `ingest_dedupe` from a committed transaction | `Ack`. Nothing is stored, the first body stays, and the quota is not asked. **New sentence** |
| 3 | no space left, from the blob, from SQLite, or at the commit itself | `Nack`: refuse, and the edge tries again (B3.3; card T17, deliverable 4) |
| 4 | not migrated: the file is a database with a lower schema number, 0 included | no answer (B5.3) |
| 5 | over the quota | no answer |
| 6 | no mailbox with that role. The store asks for it by a query of its own, before step 1 and again inside the transaction, and does not read it from a failed insert | no answer |
| 7 | no such account: no directory, no `account.db`, or a file too short to be a database | no answer |
| 8 | busy: no connection or no write lock in time | no answer |
| 9 | over the budget for the body | no answer |
| 10 | the body's reader failed, an early end or another number of bytes than announced included | no answer |
| 11 | the blob file is gone: at the rename, or when the insert looks for it | no answer |
| 12 | the commit failed for another reason than space | no answer |
| 13 | any other failure of the disk or the database, a schema number above 1 and a blob id that is taken included | no answer |

"Over the quota" is the failed `CHECK` of `quota` in the `UPDATE`, or the read in front. If step 1 fails, step 2 is not begun: finding the file later does not prove that it is on the disk (T16a).

"No answer" for 5 to 13 is right for T17a only, as its card says. From T17b, SCR-043 binds: each gets a `Nack` or a closed link, with the codes of SCR-004. "No answer" stays for 4 only while a migration runs. A file that *create*
did not finish is no migration: four deliveries for such an account would stop everybody's mail.

After a failed commit, a full disk included, it is not known whether it took effect. The next delivery finds the id or stores the mail. The edge sends again after a `Nack` or a new link (SCR-043). A `Nack` is safe there, because the edge keeps the mail.

For a repeat, the options are: **`Ack` (recommended)**, at no cost, invariant: none; or a `Nack` or silence, at the cost that the edge keeps the record for
ever and four such records fill its window, invariant: none.

For a full disk, B3.3 fixes the `Nack`. The only choice is what counts as full. **Recommended:** a blob, a statement in SQLite and the commit, whichever reports no space. Cost: the store has
to tell that failure apart from others. The other way, the blob only, leaves the edge without an answer when the database is what fails. Invariant: none for both.

**When step 2 does not commit.** If step 2 ends before `COMMIT` is sent, for any reason, the store rolls the whole transaction back and deletes the new blob at once. If that `ROLLBACK` fails, the blob stays and the account is no longer settled; the sweep takes the blob later if no row names it. A failed statement, a repeat found inside the transaction and a missing blob file are such reasons. *Measured*: SQLite
itself leaves the transaction open after a failed statement. When the script went on to `COMMIT`, a message over the limit was stored with no charge. On a full disk SQLite has already rolled back, so the store asks whether a transaction is open before it sends `ROLLBACK`.

**When the `COMMIT` itself fails.** Once `COMMIT` was sent and failed, the blob stays, because a row may refer to it, whatever a `ROLLBACK` after it reports. An account is *settled* when `PRAGMA wal_checkpoint(TRUNCATE)` has succeeded on it and did not
answer "busy". A failed `COMMIT` or a failed rollback takes the account out of the settled ones. For an account that is not settled, every call first takes the writer and runs that checkpoint. *Create* does so only for a file that is a database: with no file, or one too short, there is nothing to settle. A call that lacks the result answers "any other failure": *create* for "busy", *sweep* for "no space left". If settling fails, the call ends with "busy",
"no space left" or "any other failure", and nothing is deleted. *Measured* in SQLite 3.55.0: after a failed sync at the commit the row is not visible, and it is back
after a crash, with its delivery id. Closing and opening the writer does not change that while a reader is open. A `TRUNCATE` checkpoint that is not busy does, also with a reader open and idle. **T16b owes a test**: with a failure put in at the
store's own call of `COMMIT`, the blob stays, the checkpoint is run before anything else, and the sweep deletes nothing while it is busy.

**A new process.** An account is also unsettled when a process uses it for the first time. While it is unsettled, the insert too never answers "stored already", because the row it finds may stand in log bytes that no sync has covered.
*Measured* in SQLite 3.55.0, with a switch in place of `fsync`: a process ended before the sync of its `COMMIT`, or was killed after that sync failed. The new process sees the row. Opening the file, the look-up and a repeat sync no file at all.
A `TRUNCATE` checkpoint syncs the log, the directory and `account.db`, and then the row is in `account.db`. If its first sync fails, it reports an error, and a second try succeeds. This shows which syncs SQLite asks for, not what a power cut does.
That a power cut could then lose acknowledged mail is *judgment*: the edge deletes its copy after the `Ack`. The usual cost is one checkpoint for each account and process. **T16b owes a second test**: a process ends between the write and the sync of a commit,
or as near to that as a test without `unsafe` can come; the new process runs the checkpoint before it says "stored already".

On a full disk, the checkpoint may itself fail (*recalled*); then a repeat gets no `Ack` until there is room, and nothing is lost.

**The sweep beside an insert.** The blob gets its final name before the write lock is taken. If the clock steps forward an hour, or the delivery waits an hour for the writer, the
sweep can find the blob old and not referred to, and delete it. The delivery then commits its row and is acknowledged, and the body is gone. Two rules close this, in either order of events:

- the sweep of an account runs inside that account's write transaction;
- the insert, after it takes the write lock and before it commits, checks that its blob file is there. If it is not, it rolls back and reports "the blob file is gone" (11 in the table).

Cost: the sweep stops the account's only writer while it holds the lock. So it takes the lock for each question, and the transaction ends right after the deletion, or after the answer "referred to". SQLite does not queue writers (*recalled*), so a lock held from one question to the
next could keep a delivery waiting for the whole walk. T16a's sweep asks its question through a function of the caller and then deletes by itself, so T16b changes it a little. It is in the same crate. T16a's code, on `main`, asks its callers for the same two rules. Invariant: none.

**A second writer.** The transaction starts with `BEGIN IMMEDIATE`, and the connection has a busy timeout. `rusqlite` sets 5 s (card T32a), and the store changes no setting of a leased connection. *Measured*: without one, a second writer fails at once with "database is locked". A
transaction that first reads and then writes fails even with a timeout, when another commit came between. This request gives no number for the wait for a lease. The card sets it, and tests a second writer. The pool has one writer for each
account (B5.5), so the usual wait is for the pool's lease, and the timeout is the guard behind it. "Busy" is 8 in the table.

**Who owns which step.** Recommended: `inkfold-store` owns steps 1 to 3 as one call, and `inkfold-ingest` owns step 4 and the check that the
whole body arrived. Then no other crate touches a blob or a row. Cost: B4's words for `inkfold-ingest` change. It supports INV-11. The other way, ingest driving
each step, needs the blob interface to be public. That weakens INV-11.

The insert call takes: the account, the delivery id, the role, the hour and the bucket, `pkesk`, `envelope`, the routing bytes, `edge_sig`, `seal_epoch`, the length of the body, the body as a reader, a `Budget`, and the time now, which the store rounds down to the hour for `ingest_dedupe.at`.
The `blob_id` comes from the source of random bytes that `vault-core` passes when it makes the type of the call. `size_bytes` is the announced length of the body plus the lengths of `pkesk`, `envelope` and `routing`. The store counts the bytes that it writes. If the count is not the announced length, it stores nothing and reports 10. The reader of T17a turns an early end into an error, and the count is the guard behind it.
The store holds no connection while the body arrives: it gives back the one it read with in front, and takes the writer after step 1.

**Previews.** Recommended: while V1 has no previews (ADR-020), the store writes none and ignores any that arrive. Losing one loses a hint and
never mail. The other way, building the text, needs a limit (AF-12) and a card that empties the table (T26); until then
rows pile up. Invariant: none for both. INV-14 concerns the relay and stays as it is. ADR-020 is Proposed, so a "yes" here covers this sentence only.

**One case without an `Ack`.** T17a decodes the routing record before it calls the store. A repeat whose record no longer decodes never reaches the id check. That can happen only when the decoder has changed.

Confidence: high on B, on the repeat and on the owner; medium on previews. What would change it: previews coming back into V1.

### 6. How ingest reaches an account without a user

This is INV-11. Every way in that is not `MessageStore::account(auth)` is a second door.

- **A (recommended).** `inkfold-store` has four calls for the vault itself, each a separate type with no method that reads an account, except that *insert a delivery* reads the push handles of the account it writes to (amended on 2026-12-29: SCR-077, decision 3(a)):
  - *create*: makes a new `account.db` with its first rows. Refused if one exists;
  - *insert a delivery*: the call of decision 5;
  - *sweep*: removes leftover blobs of one account;
  - *set the limit*: gives one account a new quota limit (decision 2).

  **Allowed by the CEO** on 2026-12-29 for these four calls. A fifth call without a user needs a new answer. For the start of the vault there is one (the CEO, 2026-12-29): SCR-072, change 7.

  **What they return.** Outcome codes, and for the sweep counts: never a row, an id or bytes of an account. One exception (SCR-077, decision 3(a)): with *committed*, for a new message in the Inbox, *insert a delivery* gives back the account's push handles, each with its device's id.

  | Call | Results |
  |---|---|
  | *insert a delivery* | the 13 of decision 5; the one for *committed* carries the push handles, 16 at most (SCR-077) |
  | *create* | made; exists already; no such account (no directory); no space left; any other failure |
  | *sweep* | done, with the number of files deleted and of files with a strange name; not migrated; no such account; busy; any other failure |
  | *set the limit* | set; the limit is below the use; not migrated; no such account; busy; no space left; any other failure |

  **Who hears them.** The codes are facts about one account, so no code reaches a member. An administrator learns only "refused: the mailbox holds more than the new limit", through `vault-core`. Ingest hears the results of the insert. Metrics count
  them without the account's id (INV-7).

  **What a holder can learn.** Insert: whether the account exists, is migrated and has the mailbox; whether a given delivery id was ever stored; and, by repeating it with other sizes, the free space. *Set the limit*: by repeating it, how much is used. An
  administrator who changes a limit again and again can learn that too. Each try leaves an intent, and each that succeeds changes the limit. *Create*: whether the account has a database. *Sweep*: how many leftover and strange files it has. No call gives a row, a body, an envelope or a count of messages. *Insert a delivery* also tells how many devices of the account have a handle, and the handles, but only after it has stored a new message there (SCR-077).

  **What they can change.** Each changes an account without a user: insert adds mail and uses quota, create makes a file, sweep deletes files, *set the limit* changes what the account may hold. The safety rests on who holds the types.

  Cost: Rust cannot let one named crate alone make a type (*recalled*), and `inkfold-jmap` may use the store. So `cargo xtask check-layers` gains a check (below). Touches INV-11: its words change, its aim does not.
- B. An `AuthContext` for the system, passed to `account(auth)`. Cost: ingest, which reads bytes from the edge, could then read every
  mailbox. It keeps the words of INV-11 and breaks its aim.
- C. Ingest opens the database file itself. Cost: a second copy of the SQL, and no type to test. Breaks INV-11.

Cards T16 and T17 ask for the insert call only. An administrator's change of a limit has no user of that account either. The sweep has the same problem, because it runs on a timer and has no user. The first rows need the create call.

**Who makes the types.** `vault-core` makes each of the capability types once at start and hands it to the one crate that uses it. The insert goes to `inkfold-ingest`. The other three are used by `vault-core` itself.
No other crate can construct one:

- the fields are private, so no crate outside the store can write a value of the type. The compiler holds this;
- each type has one making function of its own (`Type::…`). It has to be public, because `vault-core` is another crate, and Rust cannot open it to one crate only (*recalled*). The CI check holds this part;
- no other public item of the store returns one of the types.

**The CI check.** It fails when any crate but `vault-core` names a making function; when any crate but `vault-core` and `inkfold-ingest` names the insert type; when any crate but `vault-core` names one of the other three; and when a public item of the store, other than the
making functions, returns one of the four. So no JMAP handler (`inkfold-jmap`) and no admin code can take one by name. `inkfold-store`, which defines them, is outside the first three rules. So is test code, which means `#[cfg(test)]` and `tests/` only. The check lives inside
`xtask check-layers`, so the list of gates in B10.4 stays (*judgment*).

**How the card proves it.** T16b has one test that must not compile (a value written from outside the store), and one bad example for each rule of the check, which the check must refuse: a making function named in `inkfold-ingest`, a type named in `inkfold-jmap`, and a store function that returns one.

**What the check cannot see.** It reads names. `vault-core` can wrap a call in a closure or a trait object and hand that to a JMAP handler, and no name check finds it. Only the review of the card that wires `vault-core` (T20) does. That card has to say so.

**Who calls *create*:** `vault-core` only. The admin crate never names it (`xtask/layers.txt` has `never inkfold-admin-api inkfold-store`). When an account is added, `vault-core` acts on what the system database says.

**A half-made file.** *Measured*: a process killed inside *create* leaves a file with version 0 and no table. Before that, making the file can leave one of 0 bytes. *Create* looks at what it finds. A file too short to be a database, and no blob file in the account: it deletes the file and starts again. The pool never holds such a file open.
It deletes SQLite's `-wal` and `-shm` files first and the database file last, so that a crash in between leads to the same case again, and an old log never stands beside a new file. It does so too when the database file is missing, so that a log left alone is never joined to the new file.
Version 0 and no table, and no blob file: it makes the tables in that file, in one transaction, and deletes nothing. A "blob file" is a file with a final name below `blobs`; temporary files do not count.
With a blob file there, the answer is "exists already", also when the database file is missing: a real account whose file was lost and came back empty looks the same. A database with a table or another version is "exists already" too, and nothing in it is changed; settling may move rows from the log into the file. A file that cannot be opened or settled is "any other failure", and is not changed.

**The test.** These calls have no caller with a role, so "every method × own, other and admin ids" does not fit them. The cross-account matrix gains instead: each call for account A leaves every file of account B
byte for byte the same, and no result type can carry bytes, ids or rows of an account, but the push handles of the account that was written to (SCR-077).

**The words that change.** The exception, in the same words in both places. *These are the words of this request's own time. For the push handles (SCR-077) and the start of the vault (SCR-072, change 7) the CEO allowed two more exceptions on 2026-12-29; their words for `CLAUDE.md` are in pull request 155:*

> The only exception (CEO decision, 2026-12-29: "yes allow the INV-11 exception for the four store calls") is four calls of `inkfold-store` that take no user: create an account's database, insert a delivery from the edge, sweep leftover blobs, and set the quota limit.
> The account database pool underneath may open a file without checking who asks (CEO decision, 2026-12-29); the check is made in the code above it. By SCR-038 the four calls return outcome codes and counts, never a row, an id or bytes of an account; only `vault-core` makes their types, and `inkfold-ingest` may name the insert type and may not make it.

- B10.1, after "Account data is reached only through `MessageStore::account(auth)`."
- The project rules file `CLAUDE.md`, after "Account data only via `MessageStore::account(auth)`." Until the sentence is there, a pull request that builds the four calls breaks a hard rule. The
  edit travels in the pull request of this request.
- INV-11 (B1.2), "Enforced by": "per-account databases opened only via `MessageStore::account(auth)`, **or by four calls of the store that take no user and return only outcome codes and counts (B10.1)**; admin handlers have no
  account-database type in scope".
- B11.7 (the copy of the rules file) and B11.9 (the reviewer's brief) repeat the rule. Each gains "(exception: B10.1)".

The last words of INV-11, on admin handlers, are not fully true today: the pool is an account-database type that admin code can name (SCR-037, group J, open). This request does not settle that.
The CEO allowed the pool itself on 2026-12-29; the check is made above it, by `account(auth)` or by one of the four calls.
Migration, copies and `fsck` also open databases without a user; that is T32 OP-11 and SCR-001.

Confidence: high on the shape, medium on the CI check. What would change it: a type arrangement that lets the compiler enforce it.

**Amendment by the CTO, 2026-12-29 (card T16b4), stricter only:** in product code of `inkfold-store` the name of a making function stands only in its definition, no `macro_rules!` there says `Self`, and no macro call inside an `impl` of a sealed type contains `Self`. Outside the making function, `Self` stands in such an `impl` only as `Self::name(`, a call. A sealed struct has a body in braces and no `pub` field, and it may derive `Debug` and nothing else.

### 7. `received_hour`, `size_bucket` and the mailbox

The store takes the three values as arguments and stores the routing bytes as they came. So T16b does not depend on this decision. T17a does.

- **A (recommended).** The type of the routing record lives in `inkfold-wire`, and `inkfold-ingest` may use that crate. **SCR-037, group A, decides this and carries the words for B4** (accepted on 2026-12-28).
  This request changes nothing in B4 for it. INV-3 is kept: the vault still never links `inkfold-crypto`.
- B. The edge sends the three values beside the record. Cost: changes the protected frame, and the copies can disagree with the authenticated bytes.
  Invariant: none.
- C. The vault takes its own clock and the length of the body. Cost: after an outage every message shows the hour the vault came back, and the
  choice between Inbox and Junk is still missing. Invariant: none.

The bytes of the record are SCR-047's (accepted on 2026-12-29), and card T05b builds the type and its reader in `inkfold-wire`. T17a calls that reader and has no decoder of its own.
`email.received_hour` is the record's hour, the unit and start of decision 1. `email.size_bucket` is its bucket, 0 to 7, where 0 is 4 KiB. The mailbox `0x00` is the role `inbox` and `0x01` is `junk`;
the store makes that step and takes an enum with two values, not a text. No number of the record is refused for being implausible (SCR-047, P6 and P9).
A record that the reader refuses is not stored and gets no `Ack`. The store files the mail under the ids of the delivery, not those inside the record (T17 OP-7, open).

Confidence: high. What would change it: nothing known.

### 8. How long a delivery id is kept

- A. 30 days, as B5.3 says. Cost: a record that waits longer on the edge and is sent again is stored twice. ADR-019 (Proposed) lets records wait without
  a limit. Invariant: none.
- **B (recommended).** V1 removes no id, also after its message is deleted. Cost: about 28 bytes for each id (*measured*, 200,000
  random ids). At the tested 50,000 messages a day that is about 0.5 GB a year for the whole install. The ids show how many messages an account
  received, and in which hour, for the life of the account. B2.3 says "message life" for the routing record and JMAP state, so it gains a line. Invariant: none.
- C. Remove an id when the edge says it no longer holds it. Cost: a new frame, protected. Invariant: none.

The line of `ingest_dedupe` does not change. The mark for *missing* that ADR-019 asks for goes to SCR-006. Whether one id is shared by all
recipients of a message, and how an id is made, belongs to SCR-004 and SCR-007 (O-21).

Not caught by any choice here: SCR-030 (accepted) says that after a crash of the edge before its `250`, the message can come again under a new id. The recipient then gets two copies.

Confidence: high. What would change it: the number that ADR-019 owes before primary mail.

### 9. Inbox and Junk

The edge seals only to a KeyBundle signed by the member's key (INV-16), and without one it answers `451` (B5.2). So no sealed mail can exist before a device of the
account has published its KeyBundle. The gap to close is only the time between that and the two mailboxes.

- **A (recommended).** The first device creates both mailboxes, with the roles `inbox` and `junk`, **before** it publishes its KeyBundle. The vault refuses the
  account's first KeyBundle while either is missing. This is card T16's recommendation plus an order. The two role values are a **proposal**; the reason: they are the
  names JMAP mail uses (*recalled*, RFC 8621). Cost: one more check in the card that accepts a KeyBundle (T47). No client can receive mail before the form of
  `enc_name` is settled (O-10, SCR-007). Invariant: none; it rests on INV-16.
- B. The vault makes both rows with the database and an empty `enc_name`, which means "show the role". Empty satisfies "NOT NULL" (*measured*). Cost: it gives a
  meaning to an empty value in an encrypted column, and the vault could then blank a name unnoticed. That is a question for O-10. Invariant: none.
- C. The same, with NULL. The changed line:

  ```sql
  CREATE TABLE mailbox(id INTEGER PRIMARY KEY, role TEXT, enc_name BLOB, parent_id INTEGER REFERENCES mailbox, sort INTEGER NOT NULL DEFAULT 0); -- "NOT NULL" is gone from enc_name
  ```

  Cost: that of B, and changed SQL. Invariant: none.

The store finds a mailbox by its role. If it is missing all the same, the delivery is not stored and gets no `Ack`, and the edge keeps the mail.
Nothing in the SQL stops a second mailbox with the role `inbox`. The store takes the one with the lowest id (**proposal**; the reason: the answer is then
always the same one). T16c must refuse a second one and refuse to delete these two. Tests of T16b and T17a make the two rows themselves, with bytes of no meaning as the name.

*Measured*: with `foreign_keys=ON`, a mailbox that holds mail cannot be deleted, and an empty one can. So T16c's refusal is needed.

Not settled here: whether a device can call `Mailbox/set` before it has published a KeyBundle. Enrolment (E-9) is open, and the card that builds the check (T47) has to look.

Confidence: medium. What would change it: the answer to O-10 allowing an empty name. Then B is simpler for clients.

### 11. `edge_sig` for mail without an edge signature

- **A (recommended).** Leave the line as it is now. T16b stores mail from the edge only, and that always has the signature. T16c does not store
  mail sealed by a client before SCR-006 and SCR-007 are answered. Cost: sent copies, drafts and imports wait. Invariant: none.
- B. Now add an origin and let the signature be absent. Changed columns in `email`:

  ```sql
  origin INTEGER NOT NULL CHECK(origin IN(1,2)),  -- new: 1 edge, 2 client
  edge_sig BLOB,                                  -- was: BLOB NOT NULL
  seal_epoch INTEGER,                             -- was: INTEGER NOT NULL
  CHECK(origin=2 OR (edge_sig IS NOT NULL AND seal_epoch IS NOT NULL))  -- new
  ```

  Cost: fixed before anyone knows what a client's signature looks like, so the table may change twice. Invariant: none.
- C. Store zeros as the signature. Cost: the column then lies, and `fsck` cannot tell a forgery from a draft. Invariant: none.

The client's signature and its label are cryptographic (O-20). They belong to SCR-007 and are not proposed here.

One date matters: SQLite cannot drop "NOT NULL" without rebuilding the table (*recalled*). So this should be settled before the first real install.

Confidence: high on waiting, medium that B is the later form. What would change it: SCR-007 choosing no client signature.

## Later, with the cryptographer (B6.9): shredding

This was decision 10. **Nothing here is proposed for acceptance now.** B6.9 lists "split-PKESK storage and what shredding achieves" for a human cryptographer, and every option below changes what it achieves. Neither T16b nor T17a needs it.
It moves to T16c. T16b's sweep asks only whether a row names the blob.

**The options, as the material for that review:**

- A. AF-23's order with the row kept: set `pkesk` to NULL and commit, then delete the blob. *Measured*: the envelope stays readable in the file. Whoever has the member's key can then read subject, addresses, attachment names
  and the snippet. The sweep needs a rule for rows whose `pkesk` is NULL.
- B. Delete the row: (1) one transaction deletes the `email` row and its links, logs the destroyed item and gives back `size_bytes`; (2) delete the blob, or leave it to the sweep after a crash; (3) `wal_checkpoint(TRUNCATE)`, last because it may
  have to be tried again. The drafter leans to this one. No `CREATE` line changes. It keeps D3 of B0.8, which deletes the PKESK.
- C. A key for each envelope, deleted with the message. Cryptographic, so not described here (SCR-007).

**What stays readable after B, with the check's findings:**

| Where | What was found |
|---|---|
| The database file, for a message that was checkpointed before its deletion | *Measured*: `pkesk` and envelope stay in the **database file** until step 3 succeeds |
| The log file, for a message that was not | *Measured*: `pkesk` and envelope stay in earlier frames of the log until step 3 succeeds |
| An open reader | *Measured*: step 3 answers "busy", and the reader still reads the `pkesk`. The pool tries again when the idle account closes, and that can be "busy" too (card T32a) |
| Free pages | *Measured*: `secure_delete` is a setting of each connection. One writer without it leaves `pkesk` and envelope in the file after the checkpoint |
| The disk below | *Judgment, not measured*: a shortened log and a deleted blob are not overwritten on any file system. ZFS and Btrfs snapshots also keep old blocks (R-37) |
| The edge | The deleted spool file held the same `pkesk` |
| Backups and copies | Backups at most 35 days. Copies under `/data/snapshots` have no age limit today (T32 OP-8) |
| Ids | The delivery id with its hour, and the log entry with the item's number. Neither has content |

**Two contradictions to settle there.** B5.5 says "shredding is complete after 35 days, and the UI MUST say so". That is false while the copies have no age limit. Either they get one, or the sentence changes. And under B, shredding
and an ordinary deletion differ only by the checkpoint. The spec says neither what the difference is nor what starts a shredding (T19).

## Proposed text

**B5.5, the SQL of `account.db`:** the line of `quota` from decision 2, and the comments and rows marked "SCR-038" in the file below.

**B5.5, "Commit protocol", in front of step 1:**

> Before step 1 the store looks for the delivery id. If it is known, nothing is stored and the edge gets `Ack`. The store also looks for the
> mailbox and at the quota, so that a delivery that must fail writes no blob. The transaction of step 2 takes the write lock at its start and looks for the id and the mailbox
> again. The `CHECK` on `quota` inside the transaction decides; the read in front only saves work. `inkfold-store` does steps 1 to 3, `inkfold-ingest` step 4. While previews are deferred, none is stored.
>
> If step 2 ends before the commit is sent, for any reason, the store rolls the whole transaction back and deletes the new blob. If that rollback fails, the blob stays. If the commit was sent and fails, the blob stays, whatever a rollback after it reports. The sweep takes such a blob later if no row names it.
> After either failure, and when a process first uses an account, the store empties the log with a `TRUNCATE` checkpoint, which must succeed and not answer "busy", before any other use of the account. No space left, also when the commit reports it, is answered with `Nack`.
>
> The sweep of an account asks and deletes inside that account's write transaction. The insert, after it takes the write lock and before it commits, checks that its blob file is there. If it is not, it rolls back and reports a failure.

**B5.5, cross-database rule 3, added:**

> The system database takes a new limit only after the account database has accepted it. A limit below the use is refused, and the intent is marked `failed`. The intents of one account are applied in the order of
> their ids, and a newer one waits while an older one is `pending`. `vault-core` tries pending intents at start and again while it runs, and `fsck` does weekly.

**B5.5, "`/changes`", in place of the second point, and added:**

> - Every changed item takes its own `change_id`. The id of a new item is the `change_id` that created it.
> - Read `changelog WHERE type = t AND change_id > since ORDER BY change_id, item_id LIMIT max + 1`, in one read transaction with `state`. Return at most `max`
>   changes, `hasMoreChanges` and an intermediate state.
> - `since > last_change` → `cannotCalculateChanges`.
> - Retention is at least 90 days. V1 removes no entry.

**B5.3, "Semantics":**

> - the vault deduplicates on `(delivery_id, account)`; V1 removes no id;
> - a repeat is answered with `Ack`.

**B5.10 or the KeyBundle's own file:** the order in decision 9, written when the card that accepts a KeyBundle is.

**B2.3, a new line:** "Delivery id and its hour, change-log entries | vault database | account life | vault, A4".

**B1.2 (INV-11), B10.1, B11.7, B11.9 and `CLAUDE.md`:** the words in decision 6. **B4, for `inkfold-ingest`:** "EVP server side and step 4 of the commit protocol (M-4)".

## The smallest subset

The test: does T16b or T17a write a byte, or give an answer, that depends on the decision?

| Decision | T16b | T17a | Can wait |
|---|---|---|---|
| 1 values and units | types, operations, version, `received_hour`, `at` | — | the unit of the five other time columns |
| 2 quota | yes, with the call that sets the limit | — | the intents, their order and their replay (T32c), the message (T34), uploads (T16c) |
| 3 `/changes` | yes: it writes the numbers | — | nothing |
| 4 retention | its two sentences: remove nothing | — | trimming |
| 5 commit protocol | yes | yes | the `Nack` codes (SCR-004) |
| 6 the door | yes, for the four calls and the pool | yes, for the four calls and the pool | maintenance (SCR-001) |
| 7 routing values | — | the reader of SCR-047 (card T05b) | comparing the record's ids with the delivery's (T17 OP-7) |
| 8 delivery ids | remove nothing | — | the number |
| 9 Inbox and Junk | the two role values and the lookup | the answer without a mailbox | the check at the first KeyBundle; rules for changing mailboxes |
| 11 `edge_sig` | only "the line stays" | — | all of it |

**The subset is decisions 1 to 9, and from 11 the sentence "the line stays".** So everything proposed now is in it. Shredding moves from T16b to T16c and waits for the cryptographer.

Accepting it lets both cards be written out, together with the list below. T17a also needs T16b on `main`. Decisions 3, 4, 5 and 8 touch protected parts, 6 touches INV-11 and B10.1, and 1, 2 and 9 fix the schema. So no pull request
that builds them merges before this request is accepted. Both cards need decision 6. The CEO allowed that exception on 2026-12-29. The CEO allowed the pool the same day; the check is made above it, by `account(auth)` or by one of the four calls.

### Needed before the store card that is not in this request

- **What an `AuthContext` holds, and who may make one** (T16 OP-16, second half; SCR-037, group J, open). T16b builds `MessageStore::account`, and T17a's tests read through it.
- **The account database pool** (card T32a, pull request 29) on `main`. The CEO allowed it on 2026-12-29; the check is made above it, by `account(auth)` or by one of the four calls.
- **`rusqlite` at gate G3** for `inkfold-store`. The CTO allowed it for T32a, in that card. T16b takes the same version and features.
- **Who makes the account's directory** (T16 OP-17). T16a says it "must exist already", and *create* needs it.
- **For T17a:** card T05b on `main`: the reader of the routing record (SCR-047).

### For the card

The request does not fix these. The card of T16b, or of T17a where it says so, does:

- how long a delivery waits for the lease of the writer;
- the trait through which the store gets its connections from the pool;
- size limits for `pkesk` and `envelope`: numbers, or a `Budget` from the caller. For T17a too.

### What the CTO can settle without this request

- the trait that joins the store to the pool of `inkfold-tenancy` (T16 OP-7, T32 OP-5; SCR-037, group J): no line of B4 changes;
- the `blob_id` (T17 OP-6): `vault-core` passes a source of random bytes when it makes the insert call. The store then needs no new crate;
- the time for `ingest_dedupe.at`: the caller passes the time, and the store rounds it;
- a full disk in a test (T17 OP-6): no test feature (card T16b); a record whose two ids differ (T17 OP-7): as T17 recommends.

## `spec/account.sql` for the subset

`spec/account.sql` holds this text, and `contracts.lock` has its line; both came with the pull request that accepted this request. The `CREATE` lines are B5.5, word for word, except the one of `quota`. The card says that the comments marked "SCR-038" are part of the contract. What it holds is a choice too:

- **A (recommended).** The nine statements that a delivery uses. Cost: T16c adds the rest (`meta`, `email_keyword`, `push_outbox` and the others) through an accepted request and a
  new line in `contracts.lock`. Until the first real install, the file is rewritten and stays version 1, and databases made by tests are thrown away. After it, every change is a
  numbered migration and a new version. Invariant: none.
- B. The whole text of B5.5, as card T16 (OP-6) recommends. Cost: the contract then holds tables that are known to change (`submission`, `keyset`, `spam_weights`). They need the same request and the
  same line later. Invariant: none.

Medium confidence. What would change it: SCR-006 being accepted first.

```sql
-- account.db, version 1: the tables that mail from the edge touches.
-- Lines without a mark are B5.5, word for word. "SCR-038 n" marks what decision n adds.
-- SCR-038 1: PRAGMA user_version is 1 for this file. The code that runs the file sets it in the same transaction.
-- SCR-038 1: type: 1 Mailbox, 2 EncryptedEmail. op: 1 created, 2 updated, 3 destroyed.
-- SCR-038 1: email.received_hour and ingest_dedupe.at: whole hours since 1970-01-01 00:00 UTC.
-- SCR-038 2: email.size_bytes: stored length of body + pkesk + envelope + routing. quota.used_bytes: mail and uploads.
-- SCR-038 3: every changed item takes a change_id of its own. A new item's id is the change_id that created it.
-- SCR-038 2: CHANGED LINE. B5.5 has neither CHECK(limit_bytes>=0) nor CHECK(used_bytes>=0).
CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1), limit_bytes INTEGER NOT NULL CHECK(limit_bytes>=0), used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0), CHECK(used_bytes<=limit_bytes));
CREATE TABLE mailbox(id INTEGER PRIMARY KEY, role TEXT, enc_name BLOB NOT NULL, parent_id INTEGER REFERENCES mailbox, sort INTEGER NOT NULL DEFAULT 0);
CREATE TABLE email(id INTEGER PRIMARY KEY, blob_id BLOB UNIQUE NOT NULL, pkesk BLOB, envelope BLOB NOT NULL, routing BLOB NOT NULL, received_hour INTEGER NOT NULL, size_bucket INTEGER NOT NULL, size_bytes INTEGER NOT NULL, thread_hint BLOB, edge_sig BLOB NOT NULL, seal_epoch INTEGER NOT NULL, created_change INTEGER NOT NULL);
CREATE INDEX email_thread ON email(thread_hint);
CREATE TABLE email_mailbox(email_id INTEGER REFERENCES email ON DELETE CASCADE, mailbox_id INTEGER REFERENCES mailbox, PRIMARY KEY(email_id,mailbox_id)) WITHOUT ROWID;
CREATE INDEX em_mb ON email_mailbox(mailbox_id,email_id);
CREATE TABLE changelog(type INTEGER, change_id INTEGER, item_id INTEGER, op INTEGER, PRIMARY KEY(type,change_id,item_id)) WITHOUT ROWID;
CREATE TABLE state(type INTEGER PRIMARY KEY, last_change INTEGER NOT NULL, min_retained INTEGER NOT NULL);
CREATE TABLE ingest_dedupe(delivery_id BLOB PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID;
-- SCR-038 9: mailbox.role is 'inbox' or 'junk' for the two mailboxes that mail from the edge goes to.
-- SCR-038 3: first rows, in the transaction that makes the tables.
INSERT INTO state(type,last_change,min_retained) VALUES(1,0,0),(2,0,0);
-- SCR-038 2: the same transaction inserts quota row 1, with the limit that the caller of create passes.
```

The five settings of B5.5 (WAL and the others) belong to each connection or are set when a file is opened. They stay in the code.

The transaction of step 2, in the order of B5.5, to show that the values fit:

```sql
BEGIN IMMEDIATE;
SELECT 1 FROM ingest_dedupe WHERE delivery_id = :delivery_id;      -- a row: ROLLBACK, "stored already"
SELECT id FROM mailbox WHERE role = :role ORDER BY id LIMIT 1;     -- :mailbox; no row: ROLLBACK, "no mailbox"
SELECT last_change + 1 FROM state WHERE type = 2;                  -- :n
INSERT INTO email(id, blob_id, pkesk, envelope, routing, received_hour, size_bucket, size_bytes, edge_sig, seal_epoch, created_change)
  VALUES(:n, :blob_id, :pkesk, :envelope, :routing, :received_hour, :size_bucket, :size, :edge_sig, :seal_epoch, :n);
INSERT INTO email_mailbox VALUES(:n, :mailbox);
UPDATE state SET last_change = :n WHERE type = 2;
INSERT INTO changelog VALUES(2, :n, :n, 1);
UPDATE quota SET used_bytes = used_bytes + :size WHERE id = 1;     -- must change exactly one row
INSERT INTO ingest_dedupe VALUES(:delivery_id, :hour);
-- here the store checks that the blob file is there; if not: ROLLBACK
COMMIT;                                                            -- any statement that fails: ROLLBACK
```

`thread_hint` stays NULL: it is made with a key that only clients hold (T16 OP-13).

*Measured* with this file and this transaction: a repeat changes no table; a delivery over the limit and one without a mailbox leave no row, no
change and no charge, once the code rolls back; after the newest message is deleted, the next one gets a new id; reading the log one entry at a time returns every entry.

## Where each open point went

| Point | Answer |
|---|---|
| T16 OP-6 | the file above; `rusqlite` is settled in card T32 (OP-1) |
| T16 OP-7 | the CTO's, see "The smallest subset" |
| T16 OP-8, OP-9, OP-10, OP-11 | decisions 1, 2, 3, 4 |
| T16 OP-12 | later, with the cryptographer |
| T16 OP-13, OP-14, OP-16, OP-20 | decisions 9, 8, 6 (the door for ingest; what an `AuthContext` holds is not here), 11 |
| T16 OP-15 | decision 1 in part; the blob's file time stays open |
| T16 OP-17, OP-18, OP-19 | not here: who deletes a directory, who drains `push_outbox`, and `fsck` do not change what T16b writes |
| T17 OP-2, OP-3, OP-4, OP-5 | decisions 5, 5, 7 with SCR-037 and SCR-047, 6 |
| T17 OP-6, OP-7 | the CTO's, see "The smallest subset" |
| T17 OP-13 | not here: checking the edge seal at ingest is cryptographic, SCR-007 |
| T17 OP-14, OP-15 | decisions 8, 5 |
| T17, "What T17a needs from T16b" | decisions 5, 6 and 9 give the calls and results. The two test aids are for the card of T16b |
| T18 OP-9 | decision 3 |
| T32 OP-6 | not here: the table `migration` is in `system.db` |
| T32 OP-7 | decision 1 for the account's file; the rest is T32b's |
| T32 OP-11 | not here, SCR-001 |
| T32 OP-16 | not touched: nothing here adds a field to `system.db` or reads `org_recovery` |
| T32 OP-17 | not here |

## Not checked

- No Rust was built and `rusqlite` was not used. The SQL ran in two other versions of SQLite. The third check ran it in 3.55.0, without `rusqlite`.
- No power was cut and no full disk was produced. One process was killed, inside *create*. The sweep beside an insert was run by the second check with two connections, in chosen orders and not at random. That a failed commit comes back from the log after a crash was measured by the third check; no power was cut. These are the tests of T16b and T17a.
- The sentences marked *recalled*, on SQLite, Rust and RFC 8621 (the role names `inbox` and `junk` are *recalled* too).
- The byte counts are for tables filled in one go with made-up rows. Real tables will be somewhat larger.
- SCR-036 and SCR-037 were read in the parts that touch this request, not whole.
- `scr/README.md` lists SCR-006 for B5.5. This request takes a part of it. The list is not changed here.
