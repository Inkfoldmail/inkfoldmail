# SCR-072: `system.db` version 2, orders between databases, the audit chain, and migrations across databases

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29, after a Fable 5.2 check and its delta check.** In force: changes 1 to 7. **Change 6 for account databases, and change 7 (question A), are accepted: the CEO's answer of 2026-12-29** (the row "The vault may open every mailbox database before it starts serving" in `docs/company/decisions.md`). The start reads no mail. No card is released by it. Change 3 has the CEO's yes (question C, 2026-12-29). Not reviewed by a cryptographer. **Read with [SCR-105](105-amendments-from-the-store-and-member-cards.md), 2026-12-30,** which adds three points to change 3
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.5 (values beside the SQL, rules 2 and 3, "Migrations"), B5.9 (the bytes of an entry), B3.2 (step 3), B1.3 (the start), B10.1 (change 7), `spec/system.sql` (version 2) and its line in `contracts.lock`
- Protected parts touched: none in B0.9. **INV-11 is touched by change 7, and `CLAUDE.md` by change 3; both have the CEO's yes of 2026-12-29**
- Human review needed: the CEO for question A (change 7, and change 6 for account databases) and for change 3: both answered yes on 2026-12-29. SHA-256 is used as B5.9 has it. **Not reviewed by a cryptographer**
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
- **Not placed:** `install` and `invite` (SCR-070, proposed, places both in version 3), `relay_registration` (how its keys rest is O-31), `outbound_counter` (SCR-005), **`org_recovery`: never in V1**, by the CEO's decision of 2026-12-28.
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

- **"A person acts":** `doctor` shows the number. No tool that repairs such a row exists, and no card has one; it is owed with T30. Until then that account's limit and alias orders wait, and nothing else does.

- **Worked example.** Account `00 01 … 0f` orders the limit 5368709120: `payload` is the 24 bytes `0000000140000000000102030405060708090a0b0c0d0e0f`. For a kill `payload` is `address.hmac_addr` as it stands, with nothing added.
- **The alias.** B5.5, rule 2: "A change writes an `intent`, then `alias_meta`, then marks the intent applied." In steps: (1) the store writes the labels in the account's transaction, does not commit, and calls the caller's function (`before_commit`, SCR-081, proposed), which writes the answer; (2) the same function writes the intent, durable; (3) the store commits the account's transaction; (4) `address` and the mark, in one transaction. If (3) fails, its outcome is not known (SCR-038, decision 5): the intent becomes `failed` and nothing is killed, but the label may have changed. The wire says `serverFail`, and the client reads the state again. After a crash following (2) the replay kills the alias: the client had no answer, and a kill that happens twice is one kill. A label whose write was lost with the crash is lost; the client had no answer for that either.
- **A running call and the replay.** The replay skips an intent whose call is still running in this process, and with it that account's later ones. Without this the replay could kill the alias before (3) fails (*worked out*).
- **A new `dir_key`** changes every `hmac_addr`. Whoever builds the change of the key first waits until no `aliasKill` is `pending`.
- **Options.** A kill without an intent, as one transaction in `system.db` after (3): simpler, but a crash leaves a label changed and the alias alive, and SCR-061 ruling 16 has the intent. Not taken.
- **Making an account** needs no kind: SCR-070 (proposed) finishes it by the app's repeated call. **Deleting one** needs a kind of its own, which comes with T35b.

### Change 3 (question C, decided by the CEO on 2026-12-29): B5.5, how a member's own change reaches `system.db` (T32 OP-14)

- **Now:** B5.10 gives a member "own aliases" and "own" devices (`spec/SPEC.md:791-793`). B11.6 (`:1276`) and `CLAUDE.md:177-178`: "no account-scoped code writes `system.db`". Both cannot hold unless somebody else writes.
- **Proposed:**

> A member's own change reaches `system.db` through one type of `inkfold-tenancy`, made by `vault-core` for the account that the checked token names. It can: list the aliases of that account, order the kill of one, list the standing of its devices, and revoke some of them. Every statement of it is bound to that account. An alias or a device of another account is answered as one that does not exist.
>
> A device that the member's own `account.db` has and `device_index` has not is revoked by writing its row there, with `revoked` 1 (SCR-071, decision 5). If `device_index` has the id for another account, nothing is written and the answer is that of an unknown device.

- It is system-scope code called on behalf of a member. SCR-063 could say that `revoke` "is no exception", because it "runs without a caller and takes no account". **That reason does not hold here**, so the sentence in `CLAUDE.md` needed the CEO's yes. It has it (question C, below).
- **The two cases of this change are those with a checked token.** An enrolment and a recovery come with an invite or a recovery identity and no token; the text above does not cover them. SCR-070 and SCR-071 have their own.
- **The new sentence for `CLAUDE.md`** is in pull request 137, with the CTO's limits on it: no sixth case, the member's own account only, and only through named types that `vault-core` makes. This request edits nothing there and keeps no second wording. That sentence allows only writes that a request names: for the first two cases they are the kill of an alias, and the revocation of a device with the row for a device that is not in `device_index` yet.
- **Question C, decided by the CEO on 2026-12-29.** The CTO asked: "may a member's own actions (stop an alias, block a device, set up a first device, approve another, recover) write to the server's shared database? I recommend yes." The CEO's answer to this and to another question, whole: "stay signed in like gmail, and yes to the shared database". The first half answers the other question, which is about the web page.
  - *What it covers:* these five actions of a member, and no sixth. "Block a device" is `Device/revoke` of an own device; the "shared database" is `system.db`. This change builds the first two. The other three are SCR-070's and SCR-071's (both proposed), which say what they write.
  - *What is the CTO's and not the CEO's words:* that the writes go through narrow, named functions that only `vault-core` makes, and reach the member's own account only.
  - *What it does not touch:* questions A (change 7) and B (SCR-073, change 5). They were asked apart and have an answer of their own, of the same day.
- **A device that is not in `device_index`** is one whose link stopped before its last step. `vault-core` asks the store for the account's device ids, under the lock for that account (SCR-071, decision 5), and gives them to the call. An id that neither place has is not found.
- **The last device.** SCR-061, section 10, refuses a revocation that leaves no device. **The web device does not count** (SCR-071): what has to be left is a device that is not revoked and is not the web device. `vault-core` gives its id, from `web_access.web_device` (SCR-082, proposed); before SCR-082 is built there is none. The question and the write are one transaction, which also reads again that the calling device is not revoked (INV-4). So two devices that revoke each other at the same moment leave one.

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
- **Entry 6 is about a member's own device too,** and no administrator caused it. So `AuditLog/query` gives it only to the account it is about, to owners and administrators as well (SCR-073, change 3). The numbers `seq` then have a gap, which tells an administrator that something happened and not to whom. *Judgment*, medium confidence. What would change it: owners who have to see thefts.
- **What the chain does not prove.** The vault keeps its own head, so whoever controls the vault host can write the whole chain anew (finding R-30, open). Texts for members call it "the list of what administrators did", and never proof against the person who runs the server.
- The edge's chain is not decided here.

### Change 6: B5.5 "Migrations" and B3.2, the start

> `vault-core` does this before it opens a listener for clients, for the edge or for `vault-auth`. Only the socket of `/healthz` is open, and shows the progress. It is the only process that does it for `system.db` and the account databases.
>
> 1. If a folder `*.partial` is below `/data/snapshots`, delete it: nothing was migrated from it.
> 2. Ask `system.db`, and every account whose database file exists, for its version, whatever the state of the account. **The version is read through a connection,** never from the bytes of the file. A version above the program's stops the start. An `invited` account without a file, or with one that *create* has not finished (shorter than 100 bytes, or version 0 and no table), has no database yet and is left out. A `deleted` account without a file is left out too. **These cannot be read:** a file that does not open; version 0 with a table; a negative version; in every other state, a missing or unfinished file.
> 3. Nothing to do: a folder `*.open` loses that ending, `/data/snapshots` is synced, the start goes on. If the rename fails, the start stops and the folder stays `*.open`.
> 4. Something to do and no folder `*.open`: choose the name of the set; copy `system.db` and every one of those account databases into `/data/snapshots/<name>.partial/`, below it with the paths they have below `/data`. **Each copy is opened for reading only; `PRAGMA quick_check` must say `ok`, and its version must be the one of step 2.** Each file and folder is synced. Rename it to `<name>.open`, and sync `/data/snapshots`.
> 5. Migrate `system.db`, then each account database, one after the other. Then rename the folder to `<name>`, and sync.
>
> `<name>` is the time in UTC, `YYYYMMDDTHHMMSSZ`. If a folder `<name>` exists already, the new one gets the first free suffix: `-1`, `-2` and so on. (A `.partial` is gone after step 1, and a `.open` means that no set is made.) Any failure in 1, 3, 4 or 5 stops the start; no account is served. While a folder ends in `.open` no second one is made. A folder without an ending is deleted 35 days after its time.
>
> **Nothing else migrates `system.db`.** Opening it refuses a file below the newest version, as the store refuses an account file with `NotMigrated`. Making it makes the newest.
>
> If an account file cannot be read and something is to be migrated, or if a copy fails its check, the start stops, and the error names the account by its id. No other output of the start names one: an unreadable file that stops nothing is only counted.

*Amendment of 2026-12-30 to steps 3 and 5 (ruled by the CTO, 2026-12-30): at closing, the folder is renamed to the time of its closing, with the same suffix if that name is taken, in one rename followed by a sync of `/data/snapshots`.*

- **That one id is the CTO's reading of question A, not the CEO's words.** The question as he answered it (change 7) speaks neither of "numbers only" nor of an id. The reading: numbers only, and besides them the id of the account in the error that stops the start, because a person has to find that file.
- **B3.2, step 3, becomes:** "Vault: `vault-core` checks, copies and migrates `system.db` and the account databases, and shows it in `/healthz`; `vault-auth` does so for `auth.db` → `vault-auth` → `vault-core` listens. No account is served until it has been migrated."
- **B1.3 becomes:** "Start-up < 5 s if nothing is to be migrated. The start opens every account database once to read its version, and closes it; after that, databases are opened lazily." Whether 250 files fit is not measured (T32b2).
- **Why opening must not migrate.** *Observed:* `SystemDb::open` on `main` runs the migrations itself. With a version 2 it would change `system.db` before any copy exists, in whichever process opens it, and the set would hold a new `system.db` beside old account files. Card T32c2 changes it. The sequence reads the version and the accounts of an old `system.db` by itself; the columns it needs, `uuid` and `state`, are those of version 1.
- **The second place of migration.** While the vault runs, whoever calls *create* for an enrolment brings the new file, which is at version 1, to the newest version before anything is written into it, and again if the call is repeated (SCR-070, decision 7, proposed). It needs no copy: the file has no row of a member yet.
- **Why the file decides and not the state.** In the middle of an enrolment an account is `invited` and has a file already (SCR-070, decision 7, proposed). Left out, it would stay at the old version after an upgrade, and its owner could never finish. An unfinished file is no fault either: a crash inside *create* leaves one, and *create* goes on with it (*observed* in `crates/inkfold-store/src/database/create.rs`). It holds no row, so nothing is lost by not copying it.
- **Why the names carry the state.** A copy made after a crash in step 5 would hold some databases already migrated, and a rollback to it would mix versions (T32 OP-8). A failing migration that starts in a loop would fill the disk. With the ending, a crash leads to neither, and no further file or table can disagree with the folder. **One way to a mixed set is left:** a crash in step 5 with one account still old, and at the next start that file cannot be read. Nothing else is pending, so the vault starts and the set is closed. If the file can be read again later, the next set holds an old account file beside new ones. The first set is then still the whole one, for its 35 days.
- **35 days** is B5.5's own figure for backups (`:663`). Without an end, the sentence "shredding is complete after 35 days" is false (SCR-038, "Later"). `vault-core` deletes the old sets after each start and once a day (T20d; *judgment*). **The time is that of the clock when the set was made.** A clock that was behind makes a set go too early, and one that was ahead makes it stay too long. A set with a time in the future is kept and counted in the report of the start.
  *Amendment of 2026-12-30 to change 6 (ruled by the CTO, 2026-12-30): a kept set's age counts from the time in its name, which is that of its closing, not of its making.*
- **An account file that cannot be read** (step 2): with nothing pending anywhere the vault starts, only the number of such files is reported, never an id, and that account gets the store's error. With something pending the start stops, since that file cannot be copied, **and it stops again on every restart** until the file is repaired or put back: one bad file then does keep the household without mail. Nothing was changed, so the old program still starts. *Judgment*, following the ruling on damaged rows. The alternative, stopping also with nothing pending, would do that on every restart and not only at an upgrade.
- **A migration that fails for one account stops all** (T32 OP-9). `rollback` puts every database back, so accounts served in between would lose new mail. **After a stop in step 5 there is no way back yet:** `system.db` may be new, so the old program refuses it, and `rollback` (T30) is not built. So no upgrade with a migration should reach a real install before T30 (*judgment*, high confidence).
- **While the start stops, mail waits on the edge, for a time:** "up to the spool limit or 14 days", then the edge answers `452 4.3.1` (B3.3).
- **What the check of a copy proves.** That the copy can be read and is whole in itself. A copy is written anew, so a fault in an index of the original need not show in it (*worked out*), and `quick_check` does not compare an index with its table. With nothing pending no check runs. `fsck` (T30) looks at the originals.
- **A copy made by `VACUUM INTO` is not in WAL mode** (*run* by the check). `rollback` has to know that.
- **The log.** The table `migration` of `system.db` keeps rows for `system` only. B5.5's line stays; the rows for accounts would be a second, possibly different answer, and nothing reads them.
- **`auth.db`** has one version. Its copy is made by `vault-auth`, which alone may read it (B3.1), and is owed before its second version (SCR-062). It is not in the folder.
- **Blobs are not copied.** What `rollback` does with blobs that came later is T30's.
- **Space:** the copies need about as much room as the databases. Too little: the start stops before step 5, and nothing was changed. `.partial` stays until the next start deletes it.

### Change 7 (question A, accepted: the CEO's answer of 2026-12-29): INV-11, maintenance at the start

- **Now:** the CEO's exception covers "four calls of `inkfold-store` that take no user", and the pool (`docs/company/decisions.md`, 2026-12-29). SCR-038: "A fifth call without a user needs a new answer."
- **Proposed,** in B10.1 after that exception: "Before it serves anybody, `vault-core` may open every account database to read its version, copy it and migrate it. These calls return numbers and never a row. One exception: the error that stops the start names, by its id, the account whose file cannot be read or whose copy fails its check." The exception is the CTO's reading of question A (change 6).
- **Question A, decided by the CEO on 2026-12-29.** The CTO asked: "May the vault open every mailbox database before it starts serving? I recommend yes." The CEO's answer, whole, to this and two other questions: "yes to all three questions". *The CTO's reading, not the CEO's words:* the start may open, check, copy and migrate every account database with no user behind it. **It reads no mail for anyone.**
- **What rests on A** is T32b2 and its wiring. It waits for pull request 155 (the account-data rule in `CLAUDE.md`). T32b1 and the change of `SystemDb::open` do not rest on it: they open no account.
- *What A covers:* every start, and not only an upgrade, since step 2 opens each file to read its version. *What it does not cover:* another program. So `doctor` opens no account file for this, and the error of the start names the account instead.

## Tests that the build cards must carry

1. `system/001.sql` and `002.sql` against the two parts of `spec/system.sql`; a version 1 file with rows migrates and keeps them.
2. For each kind: a crash after every step, then a replay, ends in the state of a run without a crash. Two limits for one account with a crash after every step: the newer wins. The test fails when the order by `id` is taken out.
3. A *later* for account A does not hold up B. A payload of 23 and of 31 bytes, an unknown kind: counted, not applied. A limit of −1 and of 2^53: refused, and no row in `intent`.
4. The two rows of the worked example; a row whose `target` differs from its `entry`; an entry and its change are there together or not at all, at every crash step.
5. The member's type with another member's alias and device: the same answer as for an unknown one, and no byte of the file changes. An own device that only `account.db` has: a revoked row is written; the same id in `device_index` for another account: not found, nothing written. One app and the web device: the app is the last device.
6. A crash at every step of change 6, with `system.db` and three account databases, then a start: the same end as without a crash, exactly one folder without an ending, and its copies are all of the old versions. A second start changes nothing. `SystemDb::open` on a `system.db` of version 1: refused, and no byte of the file changes.
7. No room for the third copy; a newer account file; an unreadable one with and without something pending; an `invited` account with a finished file (copied and migrated), with an empty file, with one of version 0 without a table, and without a file (all three left out, and *create* still finishes afterwards); an `active` account with a missing file (one that cannot be read); version 0 with a table, and version −1 (cannot be read); a version whose commit still stands in the WAL only (read as the new one); a copy with a damaged page (stops, and the error has the account's id); an unreadable file with nothing pending (the report has the number 1 and no id); **the same second twice: `<name>` exists already (the set gets `-1`, and both are whole)**; `<name>.partial` exists (deleted, and the set is `<name>`); `<name>.open` exists (no new set is made, the migration goes on, and the folder loses its ending); a rename in step 3 that fails (stops, the set stays `.open`, and the next start goes on); folders of 34 and 36 days, with and without a suffix, one with a time in the future (kept), one with another name (kept).

## What this does not decide

How a route is made and reaches the edge (SCR-003, 004); the key and label of `hmac_addr` (O-27); making an account, `invite` and `install` (SCR-070, proposed); deleting an account; `relay_registration`; the edge's chain and any copy of the vault's head outside the vault; `rollback` (T30); what a restored vault does with intents (ADR-007, proposed).

## Not checked

No Rust was run. The Fable 5.2 delta check modelled the sequence on real SQLite files, with the suffix and the check of the copies: 98 crash points, all ending as the unbroken run. Not modelled: the refusal in `SystemDb::open`, a rename that fails in step 3, a torn page, and a full disk inside a migration. How long the version check takes for 250 files is not measured. A rename that survives a loss of power is *recalled* for ext4.

- **Test renamed by card T32f** (the ruling on OP-27 of card T20, and F-1 of T32f, 2026-12-30): in `crates/inkfold-tenancy/src/tests/pool.rs`, `a_connection_with_a_temporary_table_is_used_again` becomes `a_connection_with_a_temporary_table_is_closed` and expects the opposite. No other test is renamed, moved, deleted or skipped.
