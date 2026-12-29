# SCR-081: The tables for keys, devices and alias labels in `account.db`

- Status: **proposed.** The CTO ruled on `revoked` and on `keyset` (2026-12-29: SCR-070's side); both are worked in. Two questions are open below. Acceptance waits for a Fable 5.2 check. Nothing here is in force. **Not reviewed by a cryptographer**
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.5 (two `CREATE` lines, and sentences on what a missing value means); `spec/account.sql` and its line in `contracts.lock`
- Protected parts touched (B0.9): the schema of B5.5. The commit ordering and `/changes` stay. No invariant changes
- Human review needed: none beyond the CTO. No cryptography is chosen: the store keeps bytes that it does not read
- Sources: B5.5; SCR-038 (decisions 1 and 6; "`spec/account.sql` for the subset"), SCR-061 (sections 9, 10 and 12), SCR-063 ("Effects"), all accepted; the CTO's rulings of 2026-12-29 (`plan/tasks/T16.md`, C1 to C9). SCR-070 (decisions 4 and 7) and SCR-071 (decisions 5 and 6), on the branch `163-enrolment-docs`, and SCR-072 and the card of T47, on `161-admin-docs`, are **proposed**

## Summary

An enrolment writes a member's first keys and device; a link or a recovery adds a device; T47 lets the member publish keys, name devices and label aliases. The three tables are in B5.5 and not in `spec/account.sql`. **This request is the one text for these tables and for the calls on them.** SCR-070 and SCR-071 say who may call, with what, and in which order beside the two other databases.

## Changes

### Change 1: B5.5, `keyset`

- **Now** (`spec/SPEC.md:621`): `CREATE TABLE keyset(id INTEGER PRIMARY KEY CHECK(id=1), key_bundle BLOB, signed_device_list BLOB, wrapped_arks BLOB NOT NULL);`
- **Proposed:** the columns of SCR-070, decision 4.

  ```sql
  CREATE TABLE keyset(id INTEGER PRIMARY KEY CHECK(id=1), key_bundle BLOB, signed_device_list BLOB NOT NULL, wrapped_arks BLOB NOT NULL, wrapped_openpgp BLOB NOT NULL, wrapped_mek BLOB NOT NULL, wrapped_thread_hmac BLOB NOT NULL, wrapped_aik BLOB NOT NULL, enrolment_binding BLOB NOT NULL);
  ```

  > The enrolment makes the one row of `keyset`, whole but for `key_bundle`. No row means that the account is not enrolled. *Create* makes none.

| Column | `NULL`? | First written by | Changed by |
|---|---|---|---|
| `key_bundle` | **yes,** from the enrolment until the first `Key/set` | `Key/set` | `Key/set`; never `NULL` again |
| `signed_device_list` | no | the enrolment | `Key/set`, a link, a recovery |
| `wrapped_arks` | no | the enrolment | **nothing in V1** (ruled) |
| `wrapped_openpgp`, `wrapped_mek`, `wrapped_thread_hmac`, `wrapped_aik` | no | the enrolment | `Key/set` |
| `enrolment_binding` | no | the enrolment | nothing |

- **Why.** The enrolment sends all of it but the KeyBundle, which needs the mailboxes first (SCR-070, decision 6). So a `NULL` in any other column could only be a fault, and the table refuses it.
- **One word differs from SCR-070:** its line leaves `signed_device_list` without `NOT NULL`. The body of `/enrol/account` always has a list, so `NOT NULL` costs nothing. High confidence. What would change it: a way to make an account without a first device.
- **Rejected by the ruling:** all columns may be `NULL` and the first `Key/set` makes the row (this request before its amendment).

### Change 2: B5.5, `device`

- **Now** (`spec/SPEC.md:620`): `CREATE TABLE device(id BLOB PRIMARY KEY, pubkey BLOB NOT NULL, push_pub BLOB, cert_der BLOB, name_enc BLOB, push_handle_enc BLOB, revoked INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);`
- **Proposed:**

  ```sql
  CREATE TABLE device(id BLOB PRIMARY KEY, pubkey BLOB NOT NULL, push_pub BLOB, cert_der BLOB, name_enc BLOB, push_handle_enc BLOB, created INTEGER NOT NULL);
  ```

  > Whether a device is revoked stands in `device_index` of `system.db` and nowhere else.
- **Why.** Ruled. A revocation by an administrator or by a reused token has no user of the account, so writing a copy would be a fifth store call without a user, which "needs a new answer" of the CEO (SCR-038, decision 6). This replaces the sentence of SCR-063, "Effects": "`device.revoked` in `account.db` is a copy for `Device/get`." Ruled: this request carries the change, and SCR-072 points to it.
- **Option.** Keep the column and never write it: a reader would believe it. Not taken.

| Column | `NULL`? |
|---|---|
| `id`, `pubkey`, `created` | no; written once, with the row |
| `name_enc` | yes, until the member names the device, and again when the name is taken away |
| `push_pub`, `push_handle_enc` | yes, until the device asks for push. No call here writes them |
| `cert_der` | yes, always on the private network; the card of T38 writes it |

`id` is a `BLOB PRIMARY KEY`, which in SQLite does not refuse `NULL` by itself. The type of the calls, 16 bytes, does.

### Change 3: `spec/account.sql`

**Everything goes into version 1** (ruled, for the columns of SCR-070 too). The two lines above, and `alias_meta` word for word from B5.5 (`:622`). "Until the first real install, the file is rewritten and stays version 1" (SCR-038). The duty to migrate a newly made file during an enrolment starts with the first real version 2.

```sql
CREATE TABLE alias_meta(hmac_addr BLOB PRIMARY KEY, enc_label BLOB) WITHOUT ROWID;
```

> A label of `null` has no row in `alias_meta`.

This comes after the contract commit of T16c1, whose file has the SHA-256 `74a8b95f3ebcf44546c5aa2a5162c34464e8201423eda6351cdffb133edb8a3d`. The change to that file, and the line of `contracts.lock` after it:

```diff
@@ -1,3 +1,3 @@
 -- account.db, version 1: the tables that mail from the edge touches, and those for reading, listing and changing mail.
--- Lines without a mark are B5.5, word for word. "SCR-038 n" marks what decision n adds, "SCR-061 6" what section 6 adds.
+-- Lines without a mark are B5.5, word for word. "SCR-038 n" marks what decision n adds, "SCR-061 6" what section 6 adds, "SCR-081 n" what its change n does.
 -- SCR-038 1: PRAGMA user_version is 1 for this file. The code that runs the file sets it in the same transaction.
@@ -22,2 +22,8 @@
 CREATE TABLE ingest_dedupe(delivery_id BLOB PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID;
+-- SCR-081 1: CHANGED LINE. B5.5 has the first four columns, and signed_device_list without NOT NULL. The enrolment makes the row; key_bundle is NULL until the first Key/set.
+CREATE TABLE keyset(id INTEGER PRIMARY KEY CHECK(id=1), key_bundle BLOB, signed_device_list BLOB NOT NULL, wrapped_arks BLOB NOT NULL, wrapped_openpgp BLOB NOT NULL, wrapped_mek BLOB NOT NULL, wrapped_thread_hmac BLOB NOT NULL, wrapped_aik BLOB NOT NULL, enrolment_binding BLOB NOT NULL);
+-- SCR-081 2: CHANGED LINE. B5.5 also has revoked INTEGER NOT NULL DEFAULT 0. Only system.db says whether a device is revoked.
+-- SCR-038 1: device.created: whole seconds since 1970-01-01 00:00 UTC.
+CREATE TABLE device(id BLOB PRIMARY KEY, pubkey BLOB NOT NULL, push_pub BLOB, cert_der BLOB, name_enc BLOB, push_handle_enc BLOB, created INTEGER NOT NULL);
+CREATE TABLE alias_meta(hmac_addr BLOB PRIMARY KEY, enc_label BLOB) WITHOUT ROWID;
 -- SCR-038 9: mailbox.role is 'inbox' or 'junk' for the two mailboxes that mail from the edge goes to.
```

```
5b1c655efc6d902dcedce6c8b4ddb3aaaf534f8145a94c3b3651e37a2fdc8047  spec/account.sql
```

## Rules for the calls

All are methods of `AccountHandle`. Each of the writes is one write transaction that takes the write lock first. Whatever is refused changes nothing. The lengths are checked before the store is called (SCR-061, 069 and 070).

**The first write of an enrolment** (SCR-070, decision 7, write 2; after *create*). Given: the seven columns that are not `key_bundle`, the device's id and public key, and the time.

1. No row in `keyset` and none in `device`: both are inserted. *Done.*
2. Otherwise all seven columns, and the device's row with this id and this public key, are compared byte for byte. All equal: *done*, and nothing is written; `created` stays what it was.
3. Anything else: *different*. Nothing is overwritten.

Case 2 is for a repeat after a crash before write 3. **After write 3 a repeat must not reach the store:** the member may have changed the list or a wrap since, and an honest repeat would be *different*. `invite.used_sha256` answers it (SCR-070 has the column; its decision 7 does not say this yet).

**A further device, by a link or a recovery** (SCR-071, decisions 5 and 6). Given: the device's id and public key, the new list, the time, and the caller's check.

1. No row in `keyset`: *not enrolled*.
2. The id is there with another public key: *different*.
3. The list is not equal to the stored one: the caller's check gets the stored list and compares `ifUnchanged`. If it says no: *list changed*. **An equal list passes without the check.**
4. The device is inserted if it is missing, and the list is written if it differs. *Done.*

The same comparison has been made before the first write, in `auth.db`, under the lock for each account (SCR-071, decision 5). Here it is made again because the store does not rely on a lock that it does not see. The rows of revoked devices stay.

**`Key/set`:**

1. Read the row, and whether `inbox` and `junk` both exist. No row: *not enrolled*.
2. Hand both to the caller's check. It compares `ifUnchanged` (`stateMismatch`), then refuses with `notFound`, `forbidden` or `invalidProperties`, in the order of SCR-061, section 9.
3. A refusal writes nothing. Otherwise the members of the patch are written together, and then the `COMMIT`.

A patch can hold `key_bundle`, `signed_device_list` and the four wraps. **It has no field for `wrapped_arks` or `enrolment_binding`,** so no code can change them by mistake. On the wire `wrappedArks` is `forbidden`, always (ruled; SCR-070, decision 4, amends SCR-061 so).

*Example.* The enrolment made the row with the list `11`. The patch `{"keyBundle":"qg"}` with `ifUnchanged` `{"keyBundle":null}` sets `key_bundle` to `aa` and leaves the rest. The same call again is `stateMismatch`: the hash of what is there is no longer `null`.

**Labels and the intent** (B5.5, cross-database rule 2). The labels of one call are written in one transaction, not yet committed; then the caller's function runs, which writes its answer and the `intent`; then the `COMMIT`. If the function refuses, everything is rolled back. The function must not call the store: the writer of this account is taken.

**A `COMMIT` that fails** is an outcome that is not known (SCR-038, decision 5). The store says `CommitFailed`, and on the wire it is `serverFail`; the client reads the state again (ruled). For a kill the caller then ends the intent as failed and nothing is killed, but a label of that call may still turn up later.

None of these calls writes to `changelog` or `state`: these types have no state (SCR-061, D1). They charge nothing to the quota.

## Tests that the build card must carry

- The tables are those of the contract; `device` has no `revoked`.
- Enrolment: a new account; the same again is *done* and `created` stays; each of the seven columns, the id and the public key changed by one byte is *different*, and every byte stays. A crash at every step leaves both rows or none. Every column but `key_bundle` refuses `NULL`.
- A further device: new; the same again; an equal list with an old `ifUnchanged` passes; another list with an old one is *list changed*, and no device is there; a known id with another key; an account that is not enrolled.
- `Key/set`: the KeyBundle alone, then a wrap alone, and the rest is unchanged; all six in one patch; a crash at every step leaves all of a patch or none; an account that is not enrolled. `wrapped_arks` and `enrolment_binding` are the same bytes after every call here.
- Two threads with the same `ifUnchanged`, 1,000 times, `Key/set` against itself, and a `Key/set` of the list against a further device: exactly one writes. A check that refuses leaves every byte as it was. The check is told of a missing `inbox` and of a missing `junk`.
- Rename: a known device, an unknown one, back to `null`.
- Labels: set, replaced, taken away; the row is gone. A function that refuses, and a crash before and after it: no label changes without the function having succeeded.
- `inv_11_…` for every call.

## What this does not decide

The place of a replaced MEK (O-09). New recovery words, which V1 does not have. The encryption of names and labels (O-10). The bytes of the device list (SCR-069) and of the binding (SCR-070). What happens to `alias_meta` when `dir_key` changes. `auth.db` and `system.db` (SCR-070 to 072).

**The door for a caller without a token.** An enrolment and a recovery have no user's token. Working reading: `vault-core` makes the `AuthContext` from the verified key of the invite or of the recovery identity, which leads to one account, and goes through `MessageStore::account(auth)`. So this is no fifth call without a user. SCR-071, decision 6, says it for the recovery; SCR-070 does not say it for the enrolment. The CTO rules with the acceptance (question 1 below).

## Effects elsewhere

- **SCR-063** and `plan/tasks/T32.md`: the sentence on the copy of `revoked` is replaced.
- **SCR-061, section 9:** `signedDeviceList` and `wrappedArks` are never `null` for an account that can log in; its line 681 (`wrapped_arks NOT NULL` against ADR-009) is answered. The four members more and the closed `wrappedArks` are SCR-070's amendment. ADR-009 (**Proposed**) asks for a `wrapped_arks` that can be empty; the ruling goes the other way.
- **SCR-070, SCR-071, `plan/tasks/T37.md` and `T47.md`:** where they differ is in `plan/tasks/T16.md`, behind C1 to C9.

## Open questions

1. **May `vault-core` make an `AuthContext` from a verified invite?** Recommendation: yes, as SCR-071 has it for the recovery. High confidence: the invite is bound to one account and the caller cannot name another. T16b5 (pull request 115) says of the constructor "`account` comes from a checked token only"; that comment then needs "or from a verified invite or recovery key". *If no:* the enrolment needs a fifth call without a user, which is the CEO's.
2. **`NOT NULL` for `signed_device_list`,** where SCR-070 has none. Recommendation: yes. High confidence.

## Not checked

The lines and the statements of the calls were run in the `sqlite3` program, 3.54.0, on a new file. No Rust was built.

## Draft row for `docs/company/decisions.md`

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| — | **SCR-081 accepted: `keyset`, `device` and `alias_meta` in `account.db`, and the calls on them.** The enrolment makes the row of `keyset`; only `key_bundle` may be `NULL`, until the first `Key/set`. No call changes `wrapped_arks` in V1. `device` has no `revoked`: only `system.db` says that. The file stays version 1. | CTO, under the CEO's delegation | One text for the tables and calls of T37 and T47; a copy of `revoked` would need a fifth store call without a user | Every key may be `NULL` and `Key/set` makes the row; a copy of `revoked` | The Fable 5.2 read is owed |
