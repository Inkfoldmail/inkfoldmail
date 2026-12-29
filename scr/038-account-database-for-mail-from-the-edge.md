# SCR-038: The account database for mail from the edge

- Status: draft by an agent for the CTO, 2026-12-28; not submitted
- Date: 2026-12-28
- Author: agent (Opus 5.6) for the CTO
- Spec sections changed: B5.5 (values, units, "Commit protocol", "`/changes`", "Crypto-shredding"), B5.3 ("Semantics", two sentences), B1.2 (the words of INV-11), B4 (the rows of `inkfold-ingest`, `inkfold-envelope` and `inkfold-wire`). The new file `spec/account.sql`
- Protected parts touched: the commit ordering and the `/changes` design, retention included (decisions 3, 4, 5), and the EVP semantics (5, 8), all B0.9. Decision 10 rewrites the shredding text and keeps D3 of B0.8, which deletes the PKESK. It also fixes schema values
- Human review needed: CEO only. Points that need the cryptographer are named and left to SCR-007
- Sources: the draft cards T16, T17, T18, T32 and T05, each on its own branch; findings AF-08, AF-09, AF-12, AF-23, AF-30, R-25, R-37, R-41; ADR-019 and ADR-020 (both Proposed)

*Measured* means run for this request in SQLite 3.54.0 or 3.50.4 on the build machine. Neither is the SQLite that
`rusqlite` 0.44.0 brings (3.55.0, card T16). *Recalled* means from memory and not checked. Every recommendation is
*judgment*. A value marked **proposal** is not in the spec.

## Summary

The vault keeps one database file for each account. B5.5 gives its tables and the order in which a message is
committed. It does not give the numbers that go into the columns, and in several places its text contradicts itself or
loses data. So card T16b (the account database) and card T17a (ingest) cannot be written out.

This request puts eleven decisions to the CEO. **No table, column or index of B5.5 changes under the recommendations.** Changed lines are shown only for options that are not recommended. The recommendations
add fixed values, the first rows of a new account (two counters and the quota), and sentences. Eight decisions are
needed for T16b and T17a. Three can wait; two of those need the sentence "nothing changes now".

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
| 6 | The query can cut inside one change and lose the rest. It names no type and no order | T16 OP-10; T18, deliverable 8 | 3 |
| 7 | A client ahead of the vault is told that nothing changed | T18 OP-9 | 3 |
| 8 | An id can be given twice: SQLite gives the highest `email.id` again after that row is deleted | this request, *measured* | 3 |
| 9 | "Retention is 90 days", and no column holds a date | T16 OP-11 | 4 |
| 10 | The blob is written before a repeat or a full quota is found. Each new try leaves a blob for an hour | T17 OP-2 | 5 |
| 11 | Nothing says what a repeat is answered with | T17 OP-2 | 5 |
| 12 | B4 gives the commit protocol to two crates | T17 OP-3 | 5 |
| 13 | Previews are deferred from V1 and have no limit, but step 2 stores them | T17 OP-15; AF-12 | 5 |
| 14 | INV-11 wants a user's `auth`. Ingest has no user | T16 OP-16; T17 OP-5; AF-30 | 6 |
| 15 | `received_hour` and `size_bucket` are "NOT NULL" and exist only inside `routing`, which the vault may not decode | T17 OP-4; T05 OP-4 | 7 |
| 16 | "30 days" for a delivery id, against "no age limit" (ADR-019 point 6) | T16 OP-14; T17 OP-14 | 8 |
| 17 | Mail needs an Inbox, `enc_name` is "NOT NULL" and encrypted, and nobody is named who makes it | T16 OP-13 | 9 |
| 18 | A file deletion cannot be part of a database transaction; the envelope stays readable; copies made before an upgrade have no age limit | T16 OP-12; AF-23; R-37 | 10 |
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
  reported as not migrated, one with a higher number is refused. **Proposal.** Reason: it can be read before any table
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
  `used_bytes` is the sum of `size_bytes`. It is added in the commit transaction and given back in the transaction that deletes the
  row. **Proposal.** Reason: `fsck` can recount it from what is stored, and no part of variable length is free. Card T16
  recommends the same without `routing`, which has no length limit yet (R-24).
  Cost: padding is charged. A body just over 16 MiB is stored, and charged, as 64 MiB. The vault cannot charge the true size,
  because hiding it is the purpose of the padding. The client has to explain that. Invariant: none.
- B. The body only. Cost: envelopes are free, and they have no size limit (AF-32, R-25). Invariant: none.
- C. The size of the files on disk. Cost: cannot be added up inside one transaction. Invariant: none.

**A limit below the present use.** *Measured*: the `CHECK` refuses it. Options:

- **A (recommended).** Keep the `CHECK`, refuse the change, and tell the administrator that the mailbox is fuller than the new limit. Cost: a full
  mailbox cannot be frozen by lowering its limit. Telling the administrator belongs to T32c and T34. Invariant: none.
- B. Drop the `CHECK` and compare in code. The changed line:

  ```sql
  CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1), limit_bytes INTEGER NOT NULL, used_bytes INTEGER NOT NULL DEFAULT 0); -- the last CHECK is gone
  ```

  Cost: removes the protected sentence "The `CHECK` on `quota` makes the quota atomic". Invariant: none.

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

With A, T18a's rule stays as a second guard and never has to act. Three sentences go with it:

- `since > last_change` is answered with `cannotCalculateChanges`. Otherwise a client that is ahead, after a restore, is told that
  nothing changed. This does not catch a vault that has since passed the client's number; that is for SCR-006.
- `min_retained` is the lowest `since` that can still be answered. It starts at 0. **Proposal**; the reason: the first change is 1, and nothing is removed.
- The id of a new item is the `change_id` that created it, so `email.id` equals `created_change`. **Proposal**; the reason: change ids never repeat. *Measured*:
  without such a rule SQLite gives the id of the last message again after it is deleted, and one id would mean two messages.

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

Confidence: high that waiting is safe, medium that V1 never needs trimming. What would change it: a measured log size in the
pilot that matters, or a promise to members that deletion leaves no trace.

### 5. The commit protocol

**Where the duplicate check stands.** Options:

- A. The text as it is: the blob first, and the transaction finds the repeat. Cost: every repeat writes up to 64 MiB that stay for an
  hour. On a full disk a repeat is refused although its message is stored, so the edge keeps it and tries again. Invariant: none.
- **B (recommended).** A read in front of step 1, and the same check again inside the transaction. The four steps and their order stay.
  - *Before step 1*, the store asks in this order: is the delivery id known; is there a mailbox for it; would it pass the limit?
    A known id, a missing mailbox or a full quota ends the call before the body is read.
  - *Inside the transaction*, which takes the write lock at its start, the store asks for the id again. This check and the `CHECK` on `quota`
    decide. The first read only saves work.

  Cost: one short read for each delivery. Two deliveries of one id at the same moment can still both write a blob; one
  is left for the sweep. Invariant: none.
- C. Open the transaction before the blob is written. Cost: a slow link holds the account's only writer while a body arrives.
  It changes the protected order. Invariant: none.

**The answers.** The `Nack` codes and waiting times stay with SCR-004.

| The store reports | Ingest answers |
|---|---|
| committed | `Ack` |
| stored already: the id is in `ingest_dedupe` from a committed transaction | `Ack`. Nothing is stored, the first body stays, and the quota is not asked. **New sentence** |
| no space left, from the blob or from SQLite | `Nack` (B3.3) |
| not migrated | no answer (B5.3) |
| the commit itself failed | no answer. Whether it took effect is not known. The next delivery finds the id or stores the mail |
| anything else, over the quota included | no answer in T17a, as its card says. SCR-004 has to give each a `Nack` before T17b |

For a repeat, the options are: **`Ack` (recommended)**, at no cost, invariant: none; or a `Nack` or silence, at the cost that the edge keeps the record for
ever and four such records fill its window, invariant: none.

For a full disk, B3.3 fixes the `Nack`. The only choice is what counts as full. **Recommended:** both a blob and SQLite that report no space. Cost: the store has
to tell that failure apart from others. The other way, the blob only, leaves the edge without an answer when the database is what fails. Invariant: none for both.

The store never deletes a blob after a failed transaction. The sweep does it after 1 hour, as B5.5 says. So an unclear commit can never
lose a body that a row refers to. On a full disk, opening a closed database may itself fail (*recalled*); then a repeat gets no
`Ack` until there is room, and nothing is lost.

**Who owns which step.** Recommended: `inkfold-store` owns steps 1 to 3 as one call, and `inkfold-ingest` owns step 4 and the check that the
whole body arrived. Then no other crate touches a blob or a row. Cost: B4's words for `inkfold-ingest` change. It supports INV-11. The other way, ingest driving
each step, needs the blob interface to be public. That weakens INV-11.

**Previews.** Recommended: while V1 has no previews (ADR-020), the store writes none and ignores any that arrive. Losing one loses a hint and
never mail. The other way, building the text, needs a limit (AF-12) and a card that empties the table (T26); until then
rows pile up. Invariant: none for both. INV-14 concerns the relay and stays as it is. ADR-020 is Proposed, so a "yes" here covers this sentence only.

Confidence: high on B, on the repeat and on the owner; medium on previews. What would change it: previews coming back into V1.

### 6. How ingest reaches an account without a user

This is INV-11. Every way in that is not `MessageStore::account(auth)` is a second door.

- **A (recommended).** `inkfold-store` has three calls for the vault itself, each a separate capability with no way to read an account:
  - *create*: makes a new `account.db` with its first rows. Refused if one exists;
  - *insert a delivery*: the call of decision 5;
  - *sweep*: removes leftover blobs of one account, and returns counts only.

  `vault-core` makes each once at start and hands the second to ingest. The cross-account matrix covers all three. Cost: Rust cannot
  let one named crate alone make a type (*recalled*), and `inkfold-jmap` may use the store. So a check in CI must fail when any crate
  but `vault-core` makes one, or `inkfold-admin-api` names one. Touches INV-11: its words change, its aim does not.
- B. An `AuthContext` for the system, passed to `account(auth)`. Cost: ingest, which reads bytes from the edge, could then read every
  mailbox. It keeps the words of INV-11 and breaks its aim.
- C. Ingest opens the database file itself. Cost: a second copy of the SQL, and no type to test. Breaks INV-11.

Cards T16 and T17 ask for the insert call only. The sweep has the same problem, because it runs on a timer and has no user. The first rows
need the create call. Which card calls it is open: T32c or T34.

Proposed words for INV-11, "Enforced by": "per-account databases opened only via `MessageStore::account(auth)`, **and by three calls of the store
that take no user and return no account data: create an account's database, insert a delivery, sweep leftover blobs**; admin handlers have no
account-database type in scope". The rule in `CLAUDE.md` ("Account data only via `MessageStore::account(auth)`") needs the same exception. This
request does not edit that file. Migration, copies and `fsck` also open databases without a user; that is T32 OP-11 and SCR-001.

Confidence: high on the shape, medium on the CI check. What would change it: a type arrangement that lets the compiler enforce it.

### 7. `received_hour`, `size_bucket` and the mailbox

The store takes the three values as arguments and stores the routing bytes as they came. So T16b does not depend on this decision. T17a does.

- **A (recommended).** The type of the routing record lives in `inkfold-wire`, and B4 allows `inkfold-ingest` to use that crate. This is T05's proposal. Cost: two
  words in B4 change: "envelope, routing record, padding" loses "routing record", and the row of `inkfold-ingest` gains `inkfold-wire`. Touches INV-3 in
  the right direction: the vault still never links `inkfold-crypto`.
- B. The edge sends the three values beside the record. Cost: changes the protected frame, and the copies can disagree with the authenticated bytes.
  Invariant: none.
- C. The vault takes its own clock and the length of the body. Cost: after an outage every message shows the hour the vault came back, and the
  choice between Inbox and Junk is still missing. Invariant: none.

The bytes of the record are not proposed here. They are signed by the edge and authenticated by the client, so they wait for SCR-004, SCR-007 and T05
(OP-5, OP-6). The columns take the record's numbers as they are. If the record counts hours from another start than decision 1, one of
the two has to give way before T17a merges.

**So that T17a need not wait:** it takes the decoder from its caller, as one function from bytes to three values or an error. A record that cannot be
decoded is not stored and gets no `Ack`. The real decoder joins later. Its tests until then use a stand-in for this one function, and the store is real.

Confidence: medium. What would change it: moving the unwrap code out of `inkfold-crypto` (O-37 in `spec/crypto.md`), which is not proposed here.

### 8. How long a delivery id is kept

- A. 30 days, as B5.3 says. Cost: a record that waits longer on the edge and is sent again is stored twice. ADR-019 (Proposed) lets records wait without
  a limit. Invariant: none.
- **B (recommended).** No id is removed until a number is set, also after its message is deleted. Cost: about 28 bytes for each id (*measured*, 200,000
  random ids). At the tested 50,000 messages a day that is about 0.5 GB a year for the whole install. The ids show how many messages an account
  received, and in which hour. Invariant: none.
- C. Remove an id when the edge says it no longer holds it. Cost: a new frame, protected. Invariant: none.

The line of `ingest_dedupe` does not change. The mark for *missing* that ADR-019 asks for goes to SCR-006. Whether one id is shared by all
recipients of a message, and how an id is made, belongs to SCR-004 and SCR-007 (O-21).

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

Confidence: medium. What would change it: the answer to O-10 allowing an empty name. Then B is simpler for clients.

### 10. Shredding

- A. AF-23's order with the row kept: set `pkesk` to NULL and commit, then delete the blob. Cost: the envelope stays, and whoever has the member's
  key can read subject, addresses, attachment names and the snippet. The sweep needs a rule for rows whose `pkesk` is NULL. Invariant: none.
- **B (recommended).** Delete the row:
  1. one transaction: delete the `email` row and its links, log the destroyed item, give back `size_bytes`; commit;
  2. delete the blob. The sweep removes it if this step is lost;
  3. `wal_checkpoint(TRUNCATE)`. It is last because it may have to be tried again, and the blob should not wait for it.

  Cost: nothing of the message can be shown afterwards. Invariant: none. No line of the SQL changes.
- C. A key for each envelope, deleted with the message. This is cryptographic and is not proposed here. It belongs to SCR-007.

What stays readable after B:

- until step 3 succeeds, the old pages in the log file. A checkpoint does not finish while a reader is open (*recalled*). The pool tries
  again when the idle account closes, and that can report "busy" too (card T32a);
- the delivery id with its hour, and the log entry with the item's number. Neither has content;
- backups for at most 35 days, and copies made before an upgrade, which have no age limit today. "Complete after 35 days" is true only
  when those copies get one (T32 OP-8);
- old blocks on file systems that keep snapshots, such as ZFS and Btrfs (R-37).

What starts a shredding is not said in the spec. T19 needs that answer.

Confidence: high on the order, medium on deleting the row. What would change it: a wish to show members that a message was destroyed.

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

## Proposed text

**B5.5, after the SQL of `account.db`:** the comments and rows marked "SCR-038" in the file below.

**B5.5, "Commit protocol", in front of step 1:**

> Before step 1 the store looks for the delivery id. If it is known, nothing is stored and the edge gets `Ack`. The store also looks for the
> mailbox and at the quota, so that a delivery that must fail writes no blob. The transaction of step 2 takes the write lock at its start and looks for the id
> again. `inkfold-store` does steps 1 to 3, `inkfold-ingest` step 4. While previews are deferred, none is stored.

**B5.5, "`/changes`", in place of the second point, and added:**

> - Every changed item takes its own `change_id`. The id of a new item is the `change_id` that created it.
> - Read `changelog WHERE type = t AND change_id > since ORDER BY change_id, item_id LIMIT max + 1`, in one read transaction with `state`. Return at most `max`
>   changes, `hasMoreChanges` and an intermediate state.
> - `since > last_change` → `cannotCalculateChanges`.
> - Retention is at least 90 days. V1 removes no entry.

**B5.5, "Crypto-shredding", in place of the first sentence:**

> Delete the `email` row and give back its bytes in one transaction, then delete the blob, then run `wal_checkpoint(TRUNCATE)`. The sweep removes a blob left behind.

**B5.3, "Semantics":**

> - the vault deduplicates on `(delivery_id, account)`; no id is removed until ADR-019 sets a number;
> - a repeat is answered with `Ack`.

**B5.10 or the KeyBundle's own file:** the order in decision 9, written when the card that accepts a KeyBundle is.

**B1.2, INV-11:** the words in decision 6. **B4:** the words in decision 7, and for `inkfold-ingest` "EVP server side and step 4 of the commit protocol (M-4)".

## The smallest subset

The test: does T16b or T17a write a byte, or give an answer, that depends on the decision?

| Decision | T16b | T17a | Can wait |
|---|---|---|---|
| 1 values and units | types, operations, version, `received_hour`, `at` | — | the unit of the five other time columns |
| 2 quota | yes | — | how an administrator is told |
| 3 `/changes` | yes: it writes the numbers | — | nothing |
| 4 retention | only "remove nothing" | — | trimming |
| 5 commit protocol | yes | yes | the `Nack` codes (SCR-004) |
| 6 the door | yes | yes | maintenance (SCR-001) |
| 7 routing values | — | the home of the type, or the decoder as an argument | the bytes (SCR-004, SCR-007) |
| 8 delivery ids | only "remove nothing" | — | the number |
| 9 Inbox and Junk | the two role values and the lookup | the answer without a mailbox | the check at the first KeyBundle; rules for changing mailboxes |
| 10 shredding | no, if it moves to T16c | — | all of it |
| 11 `edge_sig` | only "the line stays" | — | all of it |

**The subset is decisions 1, 2, 3, 5, 6, 7, 8 and 9. From 4 and 11 it takes the sentence "nothing changes now". Shredding (10) moves from T16b to T16c.**

A "yes" to the subset lets both cards be written out. T17a also needs T16b on `main`. Decisions 3, 4, 5 and 8 touch protected parts, 6 touches INV-11, 7 changes B4, and 1, 2 and 9 fix schema values. So no pull request
that builds them merges before the CEO's "yes".

What the CTO can settle without this request:

- the trait that joins the store to the pool of `inkfold-tenancy` (T16 OP-7, T32 OP-5): no line of B4 changes;
- the `blob_id` (T17 OP-6): `vault-core` passes a source of random bytes when it makes the insert call. The store then needs no new crate;
- the time for `ingest_dedupe.at`: the caller passes it;
- a full disk in a test (T17 OP-6), and a record whose two ids differ (T17 OP-7): as T17 recommends.

## The proposed `spec/account.sql` for the subset

This is a proposal inside this request. The file is not created and `contracts.lock` is not touched. The `CREATE` lines are B5.5, word for word. What it holds is a choice too:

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
-- SCR-038 2: email.size_bytes: stored length of body + pkesk + envelope + routing. quota.used_bytes: the sum of it.
-- SCR-038 3: every changed item takes a change_id of its own. A new item's id is the change_id that created it.
CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1), limit_bytes INTEGER NOT NULL, used_bytes INTEGER NOT NULL DEFAULT 0, CHECK(used_bytes<=limit_bytes));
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
-- SCR-038 2: the same transaction inserts quota row 1, with the account's limit from system.db.
```

The five settings of B5.5 (WAL and the others) belong to each connection or are set when a file is opened. They stay in the code.

The transaction of step 2, in the order of B5.5, to show that the values fit:

```sql
BEGIN IMMEDIATE;
SELECT 1 FROM ingest_dedupe WHERE delivery_id = :delivery_id;      -- a row: ROLLBACK, "stored already"
SELECT last_change + 1 FROM state WHERE type = 2;                  -- :n
INSERT INTO email(id, blob_id, pkesk, envelope, routing, received_hour, size_bucket, size_bytes, edge_sig, seal_epoch, created_change)
  VALUES(:n, :blob_id, :pkesk, :envelope, :routing, :received_hour, :size_bucket, :size, :edge_sig, :seal_epoch, :n);
INSERT INTO email_mailbox VALUES(:n, (SELECT id FROM mailbox WHERE role = :role ORDER BY id LIMIT 1));
UPDATE state SET last_change = :n WHERE type = 2;
INSERT INTO changelog VALUES(2, :n, :n, 1);
UPDATE quota SET used_bytes = used_bytes + :size WHERE id = 1;     -- must change exactly one row
INSERT INTO ingest_dedupe VALUES(:delivery_id, :hour);
COMMIT;
```

`thread_hint` stays NULL: it is made with a key that only clients hold (T16 OP-13).

*Measured* with this file and this transaction: a repeat changes no table; a delivery over the limit and one without a mailbox leave no row, no
change and no charge; after the newest message is deleted, the next one gets a new id; reading the log one entry at a time returns every entry.

## Where each open point went

| Point | Answer |
|---|---|
| T16 OP-6 | the file above; `rusqlite` is settled in card T32 (OP-1) |
| T16 OP-7 | the CTO's, see "The smallest subset" |
| T16 OP-8, OP-9, OP-10, OP-11, OP-12 | decisions 1, 2, 3, 4, 10 |
| T16 OP-13, OP-14, OP-16, OP-20 | decisions 9, 8, 6, 11 |
| T16 OP-15 | decision 1 in part; the blob's file time stays open |
| T16 OP-17, OP-18, OP-19 | not here: who deletes a directory, who drains `push_outbox`, and `fsck` do not change what T16b writes |
| T17 OP-2, OP-3, OP-4, OP-5 | decisions 5, 5, 7, 6 |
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

- No Rust was built and `rusqlite` was not used. The SQL ran in two other versions of SQLite.
- No crash, no full disk and no second writer was tried. Those are the tests of T16b and T17a.
- The sentences marked *recalled*, on SQLite, Rust and RFC 8621 (the role names `inbox` and `junk` are *recalled* too).
- The byte counts are for tables filled in one go with made-up rows. Real tables will be somewhat larger.
- Requests on the EVP frames and on the B4 table are being drafted at the same time. Decisions 5 and 7 must be compared with them.
- `scr/README.md` lists SCR-006 for B5.5. This request takes a part of it. The list is not changed here.
