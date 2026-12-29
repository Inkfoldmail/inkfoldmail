# SCR-063: The first tables of `system.db`, and who may revoke a device

- Status: **accepted by the CTO under the CEO's delegation**, 2026-12-29; checked by an Opus 5.6 agent under the CEO's interim rule, whose findings are in the text as the CTO ruled on them. The Fable 5.2 read is owed. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.5 (values and one rule beside the SQL; no `CREATE` line changes). The new file `spec/system.sql`. **`CLAUDE.md` does not change**
- Protected parts touched: none in B0.9. INV-4 and INV-11 are applied and not changed
- Human review needed: none beyond the CTO. Change 2 was told to the CEO on 2026-12-29
- Sources: B5.5, B5.7, B5.10, B5.11; T32, OP-6, OP-12 and OP-14; T22, OP-6; SCR-060 (accepted); the check of this request ("the check") and the CTO's rulings on it and on the login cards, 2026-12-29 (OP-29, OP-31, OP-33)

*Quoted* is from the source named. *Run*: tried in SQLite 3.50.4 with the settings of B5.5, by throwaway scripts and not by our code (`rusqlite` 0.44.0 brings 3.55.0). *Worked out*, *judgment* and *recalled* are what they say. "Ruled" is a ruling of the CTO of 2026-12-29 on the login cards, on SCR-060 or on the check.

## Summary

A login needs three tables of `system.db`: whose a device is, whether it is revoked, and the state and role of its account. This request places those three from B5.5 word for word and nothing else. It also says which code may set `revoked` after a refresh token was reused.

## Changes

### Change 1: B5.5, `spec/system.sql`, version 1

- **Now:** B5.5 has the `CREATE` lines of `system.db` (`spec/SPEC.md:595`, `:598`, `:604`), and no file `spec/system.sql` exists.
- **Proposed**, the whole file, with its line in `contracts.lock`:

```sql
-- system.db, version 1: the tables that login needs. The CREATE lines are B5.5, word for word.
CREATE TABLE migration(db TEXT, version INTEGER, applied INTEGER, PRIMARY KEY(db,version)) WITHOUT ROWID;
CREATE TABLE account(uuid BLOB PRIMARY KEY, login TEXT UNIQUE NOT NULL, role TEXT NOT NULL CHECK(role IN('owner','admin','member')), state TEXT NOT NULL CHECK(state IN('invited','active','suspended','offboarding','deleted')), quota_bytes INTEGER NOT NULL, outbound_per_day INTEGER NOT NULL, aik_pub BLOB, updated INTEGER NOT NULL);
CREATE TABLE device_index(device_id BLOB PRIMARY KEY, account_uuid BLOB NOT NULL REFERENCES account, cert_serial BLOB UNIQUE, revoked INTEGER NOT NULL DEFAULT 0);
```

  and beside the SQL in B5.5:

> `migration.db` is `system` for this file. `migration.applied` is the time in seconds since 1970. The other tables of `system.db` come as later migrations, each by the request that places it. A device whose `revoked` is not 0 is revoked. An id is a BLOB of 16 bytes: the vault writes no other, and a row with another is an error and never a device.

- **Why:** T32c1 cannot be built without a file. T32's OP-12 would wait for the whole `system.db` part of SCR-006; these three lines have no change that login needs. ADR-007 (proposed) owes `account` a mark; that is then a migration.
- **Why the last two sentences:** B5.5's lines do not hold them. *Run:* SQLite takes a `device_index` row whose id is `NULL` or 3 bytes long, and one with `revoked` = 7. A text of 16 letters stands beside the BLOB of the same bytes as a second device (*run* by the check). The lines stay as they are, and the code that reads and writes them holds the rule.
- **Invariants and tests:** tests 1 to 5.

### Change 2: B5.5, who writes `device_index.revoked` after a reuse

- **Now:** B5.7: "Reuse revokes the device." B11.6 forbids "account-scoped code writing `system.db`" (`spec/SPEC.md:1276`), and `CLAUDE.md` has "no account-scoped code writes `system.db`". Nothing says who then writes the revocation.
- **Proposed**, in B5.5 beside the SQL:

> `revoke(device_id)` of `inkfold-tenancy` is system-scope code. It can set `device_index.revoked` to 1 and do nothing else: it takes no account, never sets it back and gives no row out. `vault-core` calls it for one reason only, a reused refresh token (B5.7). There is no caller at that moment: a refresh carries no access token, and the check of the request gives *reused* in place of one. The id is that of the device whose registered key has signed the request and to which the vault has found the token to belong; an id that a request only claims is never passed. It comes in a type of its own, which only `vault-core` may name. It is on disk before the request is answered. No code that has a caller, a JMAP method included, may name it.

- **The rule on account-scoped code stays as it is,** in B11.6 and in `CLAUDE.md`, and this is no exception to it: `revoke` runs without a caller and takes no account.
- **Why:** ruled (OP-33): "B5.7 itself orders "Reuse revokes the device"; the write is a system-scope service that takes only an id the vault found itself, and can only revoke."
- **On "found itself":** the request names a device too, and the token must belong to that device, else it is unknown (SCR-060). So the id passed on is the request's, once `vault-auth` has found the token in a row of the same device and the proof of that device has held.
- **What enforces it:** `revoke` does not take a bare id. It takes a value of a type of its own, `ReusedDevice` (proposed name), which only the code that has matched the id makes, and `xtask/layers.txt` lets only `vault-core` name that type. So a JMAP or an admin handler in a crate of its own cannot call it. The line does not reach handlers inside `vault-core` itself; there it is review.
- **Two files, no common transaction.** If the vault stops between finding the reuse and `revoke`, the device is not revoked yet. The token is still *spent*, so the next time it is sent the device is revoked, unless a login or a logout has ended it by then, or the vault has forgotten it: at its own end or that of the token that replaced it, whichever is earlier (*corrected* on 2026-12-29 with SCR-060, decision 5; it was "or its 30 days are over"). If it is never sent again, the reuse stays without a consequence (*worked out*; rare, and accepted here).
- **If `vault-auth` is taken over,** it can answer *reused* to any refresh, and name the key with which one is signed. So it can have any device revoked. `revoke` never undoes that, and until recovery is built nothing else does (OP-27).
- **Invariants and tests:** tests 6 and 7.

## Tests

| # | Test | Expected | State |
|---|---|---|---|
| 1 | The three `CREATE` lines against `spec/SPEC.md` | Equal, each there once | *Run* |
| 2 | 11 wrong rows and statements: a login twice, an id twice, an unknown role, an unknown state, no login, a device of no account, a device twice, no account, no `revoked`, deleting an account that has a device, a `migration` row without `db` | Each refused | *Run* |
| 3 | `system/001.sql` of `inkfold-tenancy` against `spec/system.sql` | Equal | T32c1 |
| 4 | A `device_id` of another length, or as text; `revoked` = 7; a state or role that the code does not know | An error; revoked; an error | T32c1 |
| 5 | The lookup of one device | Account, revoked, state and role from one statement | T32c1 |
| 6 | `revoke` once, twice, for an unknown id | *now*, *already*, *no such device*; no other row changes | *Run*: the `UPDATE` changes 1, 0 and 0 rows. The number of rows tells *now* only; a read in the same transaction tells the other two apart |
| 7 | A crash before and after the commit of `revoke`; a reader right after it | Not revoked; revoked; revoked | *Run* by the check, not in our code; T32c1 |
| 8 | A crate other than `vault-core` that names `ReusedDevice` | `cargo xtask check-layers` refuses it | T32c1 |

## What this does not change

Every column of B5.5; the other nine tables; INV-11; how a member revokes a device of their own (`Device/revoke`, T32, OP-14, still open); certificates (B5.11), for which the same flag counts.

## Effects elsewhere

- **`xtask/layers.txt`:** T32c1 adds `names inkfold-tenancy ReusedDevice vault-core`, and owns that line.
- T32c1 no longer waits for this request. T32's OP-12 is answered for three tables, OP-6 for `system` and for `applied`, and OP-14 for the reuse only.
- The unit of `account.updated` stays open: T32c1 writes no `account` row.
- `device.revoked` in `account.db` is a copy for `Device/get`. `device_index` is written first and is the one that counts.
- An audit entry for a reuse is owed by T34 or T27c.

## Not checked

No Rust was built. The check ran a killed process before and after the commit of `revoke`, not a loss of power. The stop between the reuse and `revoke` was worked out and not run. That `check-layers` refuses the name was read in `xtask/src/layers.rs`, not run.

## Row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | **SCR-063 accepted: the first tables of `system.db`.** `spec/system.sql` places `migration`, `account` and `device_index` word for word from B5.5. After a reused refresh token `vault-core` calls a system-scope `revoke`, which takes only the id of the device that has signed the request and to which the vault has found the token to belong, and can only revoke. It takes a type that only `vault-core` may name. `CLAUDE.md` does not change. | CTO, under the CEO's delegation; told to the CEO | Login needs the device's account and standing, and "Reuse revokes the device" had nobody who may write it | Waiting for all of SCR-006; adding `CHECK`s to the lines of B5.5 | A crash between the reuse and the write leaves the device unrevoked until the token is sent again. A taken-over `vault-auth` can have any device revoked; `revoke` never undoes that, and until recovery is built nothing else does. The Fable 5.2 read is owed |
