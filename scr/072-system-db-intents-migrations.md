# SCR-072: `system.db` version 2, orders between databases, the audit chain, and migrations across databases

- Status: **proposed.** The CTO's rulings of 2026-12-29 are worked in. It is accepted only after a Fable 5.2 check. Change 3 is decided by the CEO (question C, 2026-12-29). Change 7 is the CEO's too; asked on 2026-12-29 and **open**. Not reviewed by a cryptographer
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.5 (values beside the SQL, rules 2 and 3, "Migrations"), B5.9 (the bytes of an entry), B3.2 (who migrates), `spec/system.sql` (version 2) and its line in `contracts.lock`
- Protected parts touched: none in B0.9. **INV-11 is touched by change 7, and `CLAUDE.md` by change 3; both are the CEO's**
- Human review needed: the CEO for change 7; change 3 has the CEO's yes. SHA-256 is used as B5.9 has it. **Not reviewed by a cryptographer**
- Sources: B3.1, B3.2, B5.5, B5.9, B5.10; T32 OP-6 to OP-17; T27b, "What waits: the audit record"; SCR-037 part 1, 038 (decisions 1, 2, 6), 061 (sections 6 and 12), 063 (all accepted). ADR-007, 013 and 019 are **Proposed** and are followed nowhere as authority. Texts read at `783eb9e`

*Observed*: read in the named file. *Run*: tried by a throwaway script in SQLite 3.50.4 (our build has 3.55.0). *Judgment*, *worked out*, *recalled*: what they say.

## Summary

`system.db` has the three tables that login needs. This request places the next five, says what an `intent` and an audit entry hold, and how all databases are copied and migrated at a start. It is the ground of T32b, T32c, T34, T35 and the alias part of T47.

## What is settled already and only used here

| Point | Where |
|---|---|
| An account file carries its version in `user_version`, set in the transaction of the change | SCR-038, decision 1 (answers T32 OP-6 and OP-7) |
| The limit: intent, then the store, then one transaction with `quota_bytes` and the mark; a newer intent waits for an older one; marked, never deleted | SCR-038, decision 2 |
| A negative limit is refused before the intent is written | CTO, 2026-12-29 |
| `inkfold-tenancy` may use `inkfold-audit` and `inkfold-wire` | SCR-037, part 1 |
| A damaged row does not stop the vault | CTO, on T32c1 |

## Changes

### Change 1: `spec/system.sql`, version 2

- **Now:** three tables (SCR-063). B5.5 has the others (`spec/SPEC.md:594-603`).
- **Proposed**, added below the present lines:

```sql
-- system.db, version 2 (SCR-072). The first four are B5.5, word for word; the fifth is SCR-061, section 6.
CREATE TABLE domain(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, state TEXT NOT NULL CHECK(state IN('pending','active','disabled')), dkim_selectors TEXT NOT NULL);
CREATE TABLE address(hmac_addr BLOB PRIMARY KEY, domain_id INTEGER NOT NULL REFERENCES domain, account_uuid BLOB NOT NULL REFERENCES account, kind TEXT NOT NULL CHECK(kind IN('primary','alias','catchall')), state TEXT NOT NULL CHECK(state IN('active','killed')), allowlist_hmac BLOB);
CREATE TABLE intent(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, account_uuid BLOB NOT NULL, payload BLOB NOT NULL, state TEXT NOT NULL CHECK(state IN('pending','applied','failed')));
CREATE TABLE audit(seq INTEGER PRIMARY KEY, prev_hash BLOB NOT NULL, actor BLOB, action TEXT NOT NULL, target BLOB, entry BLOB NOT NULL, hash BLOB NOT NULL);
CREATE TABLE submission_key(seq INTEGER PRIMARY KEY, signed BLOB NOT NULL);
```

- `system/001.sql` equals the file up to the line `-- system.db, version 2`, and `system/002.sql` equals the rest. T32c1's test of equality is split at that line and loses nothing.
- `account.updated` is in whole seconds since 1970, set with each change of the row.
- **Not placed:** `install` and `relay_registration` (how their keys rest is O-31), `invite` (SCR-070, proposed), `outbound_counter` (SCR-005), **`org_recovery`: never in V1**, by the CEO's decision of 2026-12-28.
- **What comes later as a migration:** ADR-007, 013 and 018 (proposed) want more on `address` and `account`. Nothing here stands in their way. Until SCR-003 says how a route is made, no product code inserts a row in `domain` or `address`.
- *Run:* the four lines are taken by SQLite; `intent.state` = 'done' is refused, an address of an unknown account is refused. **Not refused by the tables:** an `intent` for an account that does not exist or an id of 1 byte, an unknown `kind`, an `audit.seq` below 1. The code holds those rules, as in SCR-063.

### Change 2: B5.5, what an `intent` holds

> `intent.kind` is one of the names below, and `payload` is exactly the bytes beside it. Numbers are big-endian. No payload holds an address, a login or a name.
>
> | `kind` | `payload` | The other database | In `system.db`, in the transaction that sets `applied` |
> |---|---|---|---|
> | `quotaLimit` | the limit, 8 bytes, 0 to 2^53 − 1; the account that asked, 16 bytes | *set the limit* of the store | `account.quota_bytes`, `updated`, the audit entry |
> | `aliasKill` | `hmac_addr`, 32 bytes | the caller's own transaction on `alias_meta` | `address.state` = 'killed', if it is still an alias of that account |
>
> An applier answers *done*, *refused* or *later*. *Done* sets `applied`, *refused* sets `failed`, *later* changes nothing. An intent of an account in state `deleted`, or of no account, becomes `failed`. The intents of one account are applied in the order of `id`; a *later* stops that account and no other. An intent with an unknown kind or a payload of another length is damage: it is counted, never applied, and stops its account's later intents until a person acts.

- **Worked example.** Account `00 01 … 0f` orders the limit 5368709120: `payload` is the 24 bytes `0000000140000000000102030405060708090a0b0c0d0e0f`. For a kill `payload` is `address.hmac_addr` as it stands, with nothing added.
- **The alias.** B5.5, rule 2: "A change writes an `intent`, then `alias_meta`, then marks the intent applied." In steps: (1) the store writes the labels in the account's transaction, does not commit, and calls the caller's function (`before_commit`, SCR-081, proposed), which writes the answer; (2) the same function writes the intent, durable; (3) the store commits the account's transaction; (4) `address` and the mark, in one transaction. If (3) fails, its outcome is not known (SCR-038, decision 5): the intent becomes `failed` and nothing is killed, but the label may have changed. The wire says `serverFail`, and the client reads the state again. After a crash following (2) the replay kills the alias: the client had no answer, and a kill that happens twice is one kill. A label whose write was lost with the crash is lost; the client had no answer for that either.
- **A running call and the replay.** The replay skips an intent whose call is still running in this process, and with it that account's later ones. Without this the replay could kill the alias before (3) fails (*worked out*).
- **A new `dir_key`** changes every `hmac_addr`. Whoever builds the change of the key first waits until no `aliasKill` is `pending`.
- **Options.** A kill without an intent, as one transaction in `system.db` after (3): simpler, but a crash leaves a label changed and the alias alive, and SCR-061 ruling 16 has the intent. Not taken.
- **Making an account** needs no kind: SCR-070 (proposed) finishes it by the app's repeated call. **Deleting one** needs a kind of its own, which comes with T35b.

### Change 3 (question C, decided by the CEO on 2026-12-29): B5.5, how a member's own change reaches `system.db` (T32 OP-14)

- **Now:** B5.10 gives a member "own aliases" and "own" devices (`spec/SPEC.md:791-793`). B11.6 (`:1276`) and `CLAUDE.md:177-178`: "no account-scoped code writes `system.db`". Both cannot hold unless somebody else writes.
- **Proposed:**

> A member's own change reaches `system.db` through one type of `inkfold-tenancy`, made by `vault-core` for the account that the checked token names. It can: list the aliases of that account, order the kill of one, list the standing of its devices, and revoke some of them. Every statement of it has that account in its `WHERE`. An alias or a device of another account is answered as one that does not exist.

- It is system-scope code called on behalf of a member. SCR-063 could say that `revoke` "is no exception", because it "runs without a caller and takes no account". **That reason does not hold here**, so the sentence in `CLAUDE.md` needed the CEO's yes. It has it (question C, below).
- **The new sentence for `CLAUDE.md`, a proposal.** This request does not edit that file; a pull request of its own does. "No account-scoped code writes `system.db`" becomes:

  > no account-scoped code writes `system.db`, except in the five cases that the CEO allowed on 2026-12-29 (a member stops an own alias, revokes an own device, enrols a first device, approves a further one, or recovers), and then only for that member's own account and through the types of `inkfold-tenancy` that SCR-072, SCR-070 and SCR-071 name and only `vault-core` makes;
- **Question C, decided by the CEO on 2026-12-29.** The CTO asked: "may a member's own actions (stop an alias, block a device, set up a first device, approve another, recover) write to the server's shared database? I recommend yes." The CEO's answer to this and to another question, whole: "stay signed in like gmail, and yes to the shared database". The first half answers the other question, which is about the web page.
  - *What it covers:* these five actions of a member, and no sixth. "Block a device" is `Device/revoke` of an own device; the "shared database" is `system.db`. This change builds the first two. The other three are SCR-070's and SCR-071's (both proposed), which say what they write.
  - *What is the CTO's and not the CEO's words:* that the writes go through narrow, named functions that only `vault-core` makes, and reach the member's own account only.
  - *What it does not touch:* questions A (change 7) and B (SCR-073, change 5), which stay open.
- **The last device.** SCR-061, section 10, refuses a revocation that leaves no device. The question and the write are one transaction, which also reads again that the calling device is not revoked (INV-4). So two devices that revoke each other at the same moment leave one.

### Change 4: carried by SCR-081

`device.revoked` leaves `account.db`, and only `device_index` in `system.db` says whether a device is revoked. **SCR-081 (proposed), change 2, carries this** and its reason; nothing is changed here. The number stays, so that the later ones keep theirs.

### Change 5: B5.9, the vault's audit entry and the start of its chain

> The vault's chain is the table `audit`. The first entry has `seq` 1, and its `prev_hash` is 32 zero bytes. `entry` is:
>
> | Bytes | Content |
> |---|---|
> | 1 | `01`, the form of the entry |
> | 8 | whole seconds since 1970 |
> | 1 | the action's number |
> | 1 + 16 | `01` and the account that acted, or 17 zero bytes if the vault acted by itself |
> | 16 | the account it was done to |
> | 1 + n | n, and n bytes of detail |
>
> `actor`, `action` and `target` repeat what `entry` says; a row where they differ is damaged. An entry is written in the transaction of the change it tells of, with the head read under that transaction's write lock. No entry holds an address, a login or a label.
>
> | No. | `action` | Detail |
> |---|---|---|
> | 1 | `accountSuspended` | none |
> | 2 | `accountReactivated` | none |
> | 3 | `roleChanged` | the new role: `01` member, `02` admin, `03` owner |
> | 4 | `quotaChanged` | the new limit, 8 bytes |
> | 5 | `deviceRevoked` | the device, 16 bytes |
> | 6 | `reuseRevoked` | the device, 16 bytes; no actor |
> | 7 | `offboardingStarted` | none |
> | 8 | `inviteMade` | reserved for SCR-070 (proposed): the role, 1 byte, as in 3; no actor for the first owner's invite |
> | 9 | `inviteWithdrawn` | reserved for SCR-070 (proposed): none |
>
> A number is never used for a second meaning. The next free one is 10.

- **Worked example** (*run*; `actor` is the account `00 01 … 0f`, `target` is `10 11 … 1f`):

| `seq` | What | `entry`, hex | `hash`, hex |
|---|---|---|---|
| 1 | suspended at 1798000000 | `01000000006b2b4d800101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00` | `2506ee39a47cd251d94589481fde1862e0941530bc85ee4dd8e54e2073ccc8d8` |
| 2 | limit 5368709120 at 1798000060 | `01000000006b2b4dbc0401000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f080000000140000000` | `b0d407579079baa111b3412cbd5e982ae71af4bca9142997dd2f3dbec119a324` |

- **What a member does alone is not in this log.** Administrators read it, and it would show them when a member kills an alias or removes a phone (INV-11). *Judgment*, high confidence.
- **What the chain does not prove.** The vault keeps its own head, so whoever controls the vault host can write the whole chain anew (finding R-30, open). Texts for members call it "the list of what administrators did", and never proof against the person who runs the server.
- The edge's chain is not decided here.

### Change 6: B5.5 "Migrations" and B3.2, the start

> `vault-core` does this before it opens a listener, and it is the only process that does it for `system.db` and the account databases:
>
> 1. If a folder `*.partial` is below `/data/snapshots`, delete it: nothing was migrated from it.
> 2. Ask `system.db` and every account whose database file exists for its version, whatever the state of the account. A version above the program's stops the start. An `invited` account without a file, or with one that *create* has not finished (shorter than 100 bytes, or version 0 and no table), has no database yet and is left out. A `deleted` account without a file is left out too. In every other state a missing or unfinished file is one that cannot be read.
> 3. Nothing to do: a folder `*.open` loses that ending, the start goes on.
> 4. Something to do and no folder `*.open`: copy `system.db` and every one of those account databases into `/data/snapshots/<time>.partial/`, below it with the paths they have below `/data`. Each file and folder is synced. Rename it to `<time>.open`, and sync `/data/snapshots`.
> 5. Migrate `system.db`, then each account database, one after the other. Then rename the folder to `<time>`, and sync.
>
> `<time>` is UTC, `YYYYMMDDTHHMMSSZ`. Any failure in 4 or 5 stops the start; no account is served. While a folder ends in `.open` no second one is made. A folder without an ending is deleted 35 days after its time.

- **Why the file decides and not the state.** In the middle of an enrolment an account is `invited` and has a file already (SCR-070, decision 7, proposed). Left out, it would stay at the old version after an upgrade, and its owner could never finish. An unfinished file is no fault either: a crash inside *create* leaves one, and *create* goes on with it (*observed* in `crates/inkfold-store/src/database/create.rs`). It holds no row, so nothing is lost by not copying it.
- **Why the names carry the state.** A copy made after a crash in step 5 would hold some databases already migrated, and a rollback to it would mix versions (T32 OP-8). A failing migration that starts in a loop would fill the disk. With the ending both are excluded, and no further file or table can disagree with the folder.
- **35 days** is B5.5's own figure for backups (`:663`). Without an end, the sentence "shredding is complete after 35 days" is false (SCR-038, "Later").
- **An account file that cannot be read** (step 2): with nothing pending anywhere the vault starts, the number of such files is reported, and that account gets the store's error. With something pending the start stops, since that file cannot be copied. *Judgment*, following the ruling on damaged rows. The alternative, always stopping, lets one bad file keep a household without mail on every restart.
- **A migration that fails for one account stops all** (T32 OP-9). `rollback` puts every database back, so accounts served in between would lose new mail. Mail waits on the edge.
- **The log.** The table `migration` of `system.db` keeps rows for `system` only. B5.5's line stays; the rows for accounts would be a second, possibly different answer, and nothing reads them.
- **`auth.db`** has one version. Its copy is made by `vault-auth`, which alone may read it (B3.1), and is owed before its second version (SCR-062). It is not in the folder.
- **Blobs are not copied.** What `rollback` does with blobs that came later is T30's.
- **Space:** the copies need about as much room as the databases. Too little: the start stops before step 5, `.partial` is deleted, and nothing was changed.

### Change 7 (question A, open, the CEO's): INV-11, maintenance at the start

- **Now:** the CEO's exception covers "four calls of `inkfold-store` that take no user", and the pool (`docs/company/decisions.md`, 2026-12-29). SCR-038: "A fifth call without a user needs a new answer."
- **Proposed,** in B10.1 after that exception: "Before it serves anybody, `vault-core` may open every account database to read its version, copy it and migrate it. These calls return numbers and never a row."
- **It rests on the CEO's yes.** The library is built and tested on tables of its own before that. No product code may point it at an account before the answer.

## Tests that the build cards must carry

1. `system/001.sql` and `002.sql` against the two parts of `spec/system.sql`; a version 1 file with rows migrates and keeps them.
2. For each kind: a crash after every step, then a replay, ends in the state of a run without a crash. Two limits for one account with a crash after every step: the newer wins. The test fails when the order by `id` is taken out.
3. A *later* for account A does not hold up B. A payload of 23 and of 31 bytes, an unknown kind: counted, not applied. A limit of −1 and of 2^53: refused, and no row in `intent`.
4. The two rows of the worked example; a row whose `target` differs from its `entry`; an entry and its change are there together or not at all, at every crash step.
5. The member's type with another member's alias and device: the same answer as for an unknown one, and no byte of the file changes.
6. A crash at every step of change 6, with `system.db` and three account databases, then a start: the same end as without a crash, exactly one folder without an ending, and its copies are all of the old versions. A second start changes nothing.
7. No room for the third copy; a newer account file; an unreadable one with and without something pending; an `invited` account with a finished file (copied and migrated), with an empty file, with one of version 0 without a table, and without a file (all three left out, and *create* still finishes afterwards); an `active` account with a missing file (one that cannot be read); folders of 34 and 36 days, one with a time in the future (kept), one with another name (kept).

## What this does not decide

How a route is made and reaches the edge (SCR-003, 004); the key and label of `hmac_addr` (O-27); making an account (SCR-070, proposed) and deleting one; `invite`, `install`, `relay_registration`; the edge's chain and any copy of the vault's head outside the vault; `rollback` (T30); what a restored vault does with intents (ADR-007, proposed).

## Not checked

No Rust was run. The migration sequence was worked out on paper, not modelled. How long the version check takes for 250 files is not measured. A rename that survives a loss of power is *recalled* for ext4.

## Draft row for `docs/company/decisions.md`

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| — | **SCR-072 accepted: `system.db` version 2.** Places `domain`, `address`, `intent`, `audit` word for word from B5.5 and `submission_key` from SCR-061. Two kinds of intent, the bytes of an audit entry, and one set of copies for each upgrade, whose folder name carries its state. | CTO, under the CEO's delegation; changes 3 and 7 by the CEO | T32b, T32c, T34, T35 and T47 cannot be built without them | Rows in `migration` for each account | Whoever controls the vault host can rewrite its audit chain. The Fable 5.2 read is owed |
