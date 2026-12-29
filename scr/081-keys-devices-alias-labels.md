# SCR-081: The tables for keys, devices and alias labels in `account.db`

- Status: **proposed.** The CTO has ruled on its two questions (2026-12-29); acceptance waits for a Fable 5.2 check. Nothing here is in force. **Not reviewed by a cryptographer**
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.5 (two `CREATE` lines, and sentences on what a missing value means); `spec/account.sql` and its line in `contracts.lock`
- Protected parts touched (B0.9): the schema of B5.5. The commit ordering and `/changes` stay. No invariant changes
- Human review needed: none beyond the CTO. No cryptography is chosen: the store keeps bytes that it does not read
- Sources: B5.5; SCR-038 (decisions 1 and 6; "`spec/account.sql` for the subset"), SCR-061 (sections 9, 10 and 12), SCR-063 ("Effects"), all accepted; the CTO's rulings of 2026-12-29 (`plan/tasks/T16.md`, C1 to C7). SCR-072 and the card of T47 are on the branch `161-admin-docs`, and ADR-009 is **Proposed**: none of the three is authority here

## Summary

T47 lets a member publish keys, name devices and label aliases. Its three tables are in B5.5 and not in `spec/account.sql`. Two of the lines have to change first: `wrapped_arks` must be able to be empty, and `device` loses `revoked`.

## Changes

### Change 1: B5.5, `keyset`

- **Now** (`spec/SPEC.md:621`): `CREATE TABLE keyset(id INTEGER PRIMARY KEY CHECK(id=1), key_bundle BLOB, signed_device_list BLOB, wrapped_arks BLOB NOT NULL);`
- **Proposed:**

  ```sql
  CREATE TABLE keyset(id INTEGER PRIMARY KEY CHECK(id=1), key_bundle BLOB, signed_device_list BLOB, wrapped_arks BLOB);
  ```

  > In `keyset`, `NULL` means that the member has not been set, and so does a missing row. The store writes no value of length 0. *Create* makes no row; the first `Key/set` does. A member once set is replaced and never becomes `NULL` again.
- **Why.** `Key/set` may send any one of the three (SCR-061, section 9: a patch with `keyBundle` alone is its example). With `NOT NULL` that first call cannot be stored. SCR-061 gives `wrappedArks` as `null` "until" it is set and names the conflict.
- **Options.** (a) `NULL`: ruled. (b) Keep `NOT NULL` and store 0 bytes for "none": no line changes, but there are two forms of "none" beside `NULL` in the two other columns, and a hash of 0 bytes could be taken for a value.

### Change 2: B5.5, `device`

- **Now** (`spec/SPEC.md:620`): `CREATE TABLE device(id BLOB PRIMARY KEY, pubkey BLOB NOT NULL, push_pub BLOB, cert_der BLOB, name_enc BLOB, push_handle_enc BLOB, revoked INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);`
- **Proposed:**

  ```sql
  CREATE TABLE device(id BLOB PRIMARY KEY, pubkey BLOB NOT NULL, push_pub BLOB, cert_der BLOB, name_enc BLOB, push_handle_enc BLOB, created INTEGER NOT NULL);
  ```

  > Whether a device is revoked stands in `device_index` of `system.db` and nowhere else.
- **Why.** Ruled. A revocation by an administrator or by a reused token has no user of the account, so writing a copy would be a fifth store call without a user, which "needs a new answer" of the CEO (SCR-038, decision 6). This replaces the sentence of SCR-063, "Effects": "`device.revoked` in `account.db` is a copy for `Device/get`." Ruled: this request carries the change, and SCR-072 points to it.
- **Option.** Keep the column and never write it: a reader would believe it. Not taken.

### Change 3: `spec/account.sql`

The two lines above, and `alias_meta` word for word from B5.5 (`:622`). Still version 1: "Until the first real install, the file is rewritten and stays version 1" (SCR-038).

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
+-- SCR-081 1: CHANGED LINE. B5.5 has wrapped_arks BLOB NOT NULL. NULL, or no row, means "none yet".
+CREATE TABLE keyset(id INTEGER PRIMARY KEY CHECK(id=1), key_bundle BLOB, signed_device_list BLOB, wrapped_arks BLOB);
+-- SCR-081 2: CHANGED LINE. B5.5 also has revoked INTEGER NOT NULL DEFAULT 0. Only system.db says whether a device is revoked.
+-- SCR-038 1: device.created: whole seconds since 1970-01-01 00:00 UTC.
+CREATE TABLE device(id BLOB PRIMARY KEY, pubkey BLOB NOT NULL, push_pub BLOB, cert_der BLOB, name_enc BLOB, push_handle_enc BLOB, created INTEGER NOT NULL);
+CREATE TABLE alias_meta(hmac_addr BLOB PRIMARY KEY, enc_label BLOB) WITHOUT ROWID;
 -- SCR-038 9: mailbox.role is 'inbox' or 'junk' for the two mailboxes that mail from the edge goes to.
```

```
f086effcabca71b8e41363d331a203eeff04512034360dcaf2255695e009f1db  spec/account.sql
```

## Rules for the calls

**`Key/set`**, in one write transaction that takes the write lock first:

1. Read the three members as they stand, and whether `inbox` and `junk` both exist.
2. Hand both to the caller's check. It compares `ifUnchanged` (`stateMismatch`), then refuses with `notFound`, `forbidden` or `invalidProperties`, in the order of SCR-061, section 9.
3. A refusal writes nothing. Otherwise the members of the patch are written together, and then the `COMMIT`.

*Example.* Nothing is set. The patch `{"keyBundle":"AQID"}` with `ifUnchanged` `{"keyBundle":null}` makes the row (1, `010203`, `NULL`, `NULL`). The same call again is `stateMismatch`: the hash of what is there is no longer `null`.

**Labels and the intent** (B5.5, cross-database rule 2). The labels of one call are written in one transaction, not yet committed; then the caller's function runs, which writes its answer and the `intent`; then the `COMMIT`. If the function refuses, everything is rolled back. The function must not call the store: the writer of this account is taken.

**A `COMMIT` that fails** is an outcome that is not known (SCR-038, decision 5). The store says `CommitFailed`, and on the wire it is `serverFail`; the client reads the state again (ruled). For a kill the caller then ends the intent as failed and nothing is killed, but a label of that call may still turn up later.

None of these calls writes to `changelog` or `state`: these types have no state (SCR-061, D1). They charge nothing to the quota.

## Tests that the build card must carry

- The tables are those of the contract; `device` has no `revoked`.
- Each of the three members alone as the first; then another, and the first is still there. All three in one patch; a crash at every step leaves all of a patch or none.
- Two threads with the same `ifUnchanged`, 1,000 times: exactly one writes. A check that refuses leaves every byte as it was. The check is told of a missing `inbox` and of a missing `junk`.
- Rename: a known device, an unknown one, back to `null`.
- Labels: set, replaced, taken away; the row is gone. A function that refuses, and a crash before and after it: no label changes without the function having succeeded.
- `inv_11_…` for every call.

## What this does not decide

The columns for the wrapped OpenPGP, MEK, thread and AIK keys (SCR-006). Who inserts a row of `device`: the enrolment cards. The encryption of names and labels (O-10). The bytes of a signed device list. What happens to `alias_meta` when `dir_key` changes. `intent` and `system.db` (SCR-072).

## Effects elsewhere

- **SCR-063** and `plan/tasks/T32.md`: the sentence on the copy of `revoked` is replaced.
- `plan/tasks/T47.md` on the branch `161-admin-docs` differs; the whole list is in `plan/tasks/T16.md`, behind C1 to C7. **T47c** says that after a failed commit "`serverFail` is true". By SCR-038 the kill has not happened, but whether the label changed is not known.
  **T47b** wants `vault-core` to give the hash function, because `inkfold-jmap` had no line for `sha2`. It has one since T18b1 (`xtask/layers.txt`), so the check can stand in the handler.

## Open questions

None. Both were ruled on 2026-12-29: an unset key is `NULL`, and this request carries the change on `revoked`.

## Not checked

The lines and the statements of the calls were run in the `sqlite3` program, 3.54.0, on a new file. No Rust was built.

## Draft row for `docs/company/decisions.md`

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| — | **SCR-081 accepted: `keyset`, `device` and `alias_meta` in `account.db`.** `wrapped_arks` may be `NULL`, and `device` has no `revoked`: only `system.db` says that. The file stays version 1. | CTO, under the CEO's delegation | `Key/set` cannot store a first KeyBundle otherwise; a copy of `revoked` would need a fifth store call without a user | 0 bytes for "none"; a copy of `revoked` | The Fable 5.2 read is owed |
