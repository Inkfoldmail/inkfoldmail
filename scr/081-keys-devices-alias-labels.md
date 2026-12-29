# SCR-081: The tables for keys, devices and alias labels in `account.db`

- Status: **proposed.** A Fable 5.2 check of 2026-12-29 says "accept after changes"; its changes and the CTO's rulings on them are worked in. To be accepted together with SCR-070 and SCR-071, or after them: what the enrolment writes leans on both. Nothing here is in force. **Not reviewed by a cryptographer**
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.5 (three `CREATE` lines, and sentences on what a missing value means); `spec/account.sql` and its line in `contracts.lock`
- Protected parts touched (B0.9): the schema of B5.5. The commit ordering and `/changes` stay. No invariant changes
- Human review needed: none beyond the CTO. No cryptography is chosen: the store keeps bytes that it does not read
- Sources: B5.5; SCR-038 (decisions 1 and 6; "`spec/account.sql` for the subset"), SCR-061 (sections 9, 10 and 12), SCR-063 ("Effects"), all accepted; the CTO's rulings of 2026-12-29 (`plan/tasks/T16.md`, C1 to C11). SCR-070 (decisions 4 and 7) and SCR-071 (decisions 5 and 6), on the branch `163-enrolment-docs`, and SCR-072 and the card of T47, on `161-admin-docs`, are **proposed**

## Summary

An enrolment writes a member's first keys and device; a link or a recovery adds a device; T47 lets the member publish keys, name devices and label aliases. The three tables are in B5.5 and not in `spec/account.sql`. **This request is the one text for these tables and for the calls on them.** SCR-070 and SCR-071 say who may call, with what, and in which order beside the two other databases.

## Changes

### Change 1: B5.5, `keyset`

- **Now** (`spec/SPEC.md:621`): `CREATE TABLE keyset(id INTEGER PRIMARY KEY CHECK(id=1), key_bundle BLOB, signed_device_list BLOB, wrapped_arks BLOB NOT NULL);`
- **Proposed:**

  ```sql
  CREATE TABLE keyset(id INTEGER PRIMARY KEY CHECK(id=1), key_bundle BLOB, signed_device_list BLOB NOT NULL, wrapped_arks BLOB NOT NULL CHECK(length(wrapped_arks)=213), wrapped_openpgp BLOB NOT NULL, wrapped_mek BLOB NOT NULL CHECK(length(wrapped_mek)=126), wrapped_thread_hmac BLOB NOT NULL CHECK(length(wrapped_thread_hmac)=132), wrapped_aik BLOB NOT NULL CHECK(length(wrapped_aik)=124), enrolment_binding BLOB NOT NULL CHECK(length(enrolment_binding)=244));
  ```

  > The enrolment makes the one row of `keyset`, whole but for `key_bundle`. No row means that the account is not enrolled. *Create* makes none, and no call deletes the row. `key_bundle`, once written, never becomes `NULL` again.

**This request owns the columns.** SCR-070, decision 4, has the members of `Key` on the wire. The lengths of the wraps are SCR-007's (Changes 4 and 10), that of the binding is SCR-070's (decision 6).

| Column | `NULL`? | Length | Written by | What writes it after the enrolment in V1 |
|---|---|---|---|---|
| `key_bundle` | **yes,** until the first `Key/set` | 1 to 16,384 | `Key/set` | every new KeyBundle: a changed device list, a new certificate, its expiry |
| `signed_device_list` | no | 1 to 16,384 (SCR-061; SCR-069 says at most 7,846) | the enrolment | a link, a recovery, a revocation (`Key/set`) |
| `wrapped_arks` | no | 213 | the enrolment | nothing: V1 has no new recovery words (H34). **Closed** |
| `wrapped_openpgp` | no | 97 to 65,632 | the enrolment | the yearly rotation: "Subkeys rotate yearly, and old subkeys are retained under the ARK" (B6.4), so the wrapped key changes, in one patch with the KeyBundle that has the new subkey. **`Key/set`, only with a token from a login** |
| `wrapped_mek` | no | 126 | the enrolment | nothing: no text designs a new MEK (O-12), and a replaced one has no place (O-09). **Closed** |
| `wrapped_thread_hmac` | no | 132 | the enrolment | nothing: no text replaces the key (O-12, O-27). **Closed** |
| `wrapped_aik` | no | 124 | the enrolment | nothing: the rotation of an AIK has no bytes (SCR-049), and the reset after a theft is not designed (O-12). **Closed** |
| `enrolment_binding` | no | 244 | the enrolment | nothing: the invite key that signs it is gone. **Closed** |

- **Who may change a wrap** (ruled). A wrap that the ARK does not open shuts the member out as surely as a wrong `wrapped_arks`, and `/recovery/wrap` hands these bytes to a member who has only the words. So a column without an honest writer is closed, and `wrapped_openpgp` needs a token from a login, "and not from a refresh", the rule that SCR-061, section 9, had for `wrappedArks`. An open phone alone cannot replace it. *What stays:* a thief with an open phone **and** the password can, and the vault cannot tell (O-37). A later design (reset, new MEK) opens its columns by its own request.
- **Why `NOT NULL`.** The enrolment sends everything but the KeyBundle, which needs the mailboxes first (SCR-070, decision 6). A `NULL` in any other column could only be a fault. `signed_device_list` is ruled `NOT NULL` (SCR-070, ruling 4).
- **Why the `CHECK`s** (ruled). What is written once and never again must not be written wrong. They stand on the columns that nothing changes. `length` counts the characters of a text, so a text of the right length would pass; the store binds byte arrays of fixed size and no text.
- **Rejected by the rulings:** all columns may be `NULL` and the first `Key/set` makes the row; four wraps that any access token may replace behind `ifUnchanged` alone.

### Change 2: B5.5, `device`

- **Now** (`spec/SPEC.md:620`): `CREATE TABLE device(id BLOB PRIMARY KEY, pubkey BLOB NOT NULL, push_pub BLOB, cert_der BLOB, name_enc BLOB, push_handle_enc BLOB, revoked INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);`
- **Proposed:**

  ```sql
  CREATE TABLE device(id BLOB PRIMARY KEY CHECK(length(id)=16), pubkey BLOB NOT NULL CHECK(length(pubkey)=32), push_pub BLOB, cert_der BLOB, name_enc BLOB, push_handle_enc BLOB, created INTEGER NOT NULL);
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

`id` and `pubkey` are written once, so they have their lengths too: 16 and 32. A `BLOB PRIMARY KEY` does not refuse `NULL` in SQLite, and neither does a `CHECK`; the type of the calls, 16 bytes, does. **A reader that meets an `id` that is not a blob of 16 bytes answers with an error** and not with a shorter list, as SCR-063 has it for `device_index`.

**`push_handle_enc`:** SCR-077 (**proposed**, on `159-push-docs`) has a table `push_handle` that "replaces `device.push_handle_enc`". Taking the column out is that request's change, with its own hash. Here the column stands as B5.5 has it, and no call uses it.

### Change 3: `spec/account.sql`

**Everything goes into version 1** (ruled, for the enrolment's columns too). The two lines above, and `alias_meta` with one word more than B5.5 (`:622`), `NOT NULL`:

```sql
CREATE TABLE alias_meta(hmac_addr BLOB PRIMARY KEY, enc_label BLOB NOT NULL) WITHOUT ROWID;
```

> A label of `null` has no row in `alias_meta`.

"Until the first real install, the file is rewritten and stays version 1" (SCR-038). The duty to migrate a newly made file during an enrolment starts with the first real version 2.

**The order of the contract commits** (ruled): T16c1's change first; then this one; then, on top, that of T16c5 (`158-outbound-docs`, pull request 122) and that of SCR-077, each with its own hash, worked out when it is placed. The hash below holds only directly on T16c1's file, `74a8b95f3ebcf44546c5aa2a5162c34464e8201423eda6351cdffb133edb8a3d`. If another commit comes between, the CTO works it out again.

The change to that file, and the line of `contracts.lock` after it:

```diff
@@ -1,3 +1,3 @@
--- account.db, version 1: the tables that mail from the edge touches, and those for reading, listing and changing mail.
--- Lines without a mark are B5.5, word for word. "SCR-038 n" marks what decision n adds, "SCR-061 6" what section 6 adds.
+-- account.db, version 1: the tables for mail from the edge, for reading, listing and changing mail, and for the keys, devices and alias labels of the member.
+-- Lines without a mark are B5.5, word for word. "SCR-038 n" marks what decision n adds, "SCR-061 6" what section 6 adds, "SCR-081 n" what its change n does.
 -- SCR-038 1: PRAGMA user_version is 1 for this file. The code that runs the file sets it in the same transaction.
@@ -22,2 +22,9 @@
 CREATE TABLE ingest_dedupe(delivery_id BLOB PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID;
+-- SCR-081 1: CHANGED LINE. B5.5 has the first four columns, signed_device_list without NOT NULL, and no CHECK of a length. The enrolment makes the row; key_bundle is NULL until the first Key/set.
+CREATE TABLE keyset(id INTEGER PRIMARY KEY CHECK(id=1), key_bundle BLOB, signed_device_list BLOB NOT NULL, wrapped_arks BLOB NOT NULL CHECK(length(wrapped_arks)=213), wrapped_openpgp BLOB NOT NULL, wrapped_mek BLOB NOT NULL CHECK(length(wrapped_mek)=126), wrapped_thread_hmac BLOB NOT NULL CHECK(length(wrapped_thread_hmac)=132), wrapped_aik BLOB NOT NULL CHECK(length(wrapped_aik)=124), enrolment_binding BLOB NOT NULL CHECK(length(enrolment_binding)=244));
+-- SCR-081 2: CHANGED LINE. B5.5 also has revoked INTEGER NOT NULL DEFAULT 0, and no CHECK. Only system.db says whether a device is revoked.
+-- SCR-038 1: device.created: whole seconds since 1970-01-01 00:00 UTC.
+CREATE TABLE device(id BLOB PRIMARY KEY CHECK(length(id)=16), pubkey BLOB NOT NULL CHECK(length(pubkey)=32), push_pub BLOB, cert_der BLOB, name_enc BLOB, push_handle_enc BLOB, created INTEGER NOT NULL);
+-- SCR-081 3: CHANGED LINE. B5.5 has enc_label without NOT NULL. A label of null has no row.
+CREATE TABLE alias_meta(hmac_addr BLOB PRIMARY KEY, enc_label BLOB NOT NULL) WITHOUT ROWID;
 -- SCR-038 9: mailbox.role is 'inbox' or 'junk' for the two mailboxes that mail from the edge goes to.
```

```
5bb51f5c24c4b2bbb1e207fa5280cfcd7ea6d62f5ff670ea3a455bd3f739ae8b  spec/account.sql
```

This replaces `5b1c655efc6d902dcedce6c8b4ddb3aaaf534f8145a94c3b3651e37a2fdc8047`, which earlier versions of this request had. That one is void.

## Rules for the calls

All are methods of `AccountHandle`. Each of the writes is one write transaction that takes the write lock first. Whatever is refused changes nothing. The other lengths are checked before the store is called (SCR-061, 069 and 070). Nothing deletes the row of `keyset`.

**The first write of an enrolment** (SCR-070, decision 7, write 2; after *create*). Given: the seven columns that are not `key_bundle`, the device's id and public key, and the time. What has a fixed length is given as an array of that length.

1. No row in `keyset` and none in `device`: both are inserted. *Done.*
2. Otherwise all seven columns, and the device's row with this id and this public key, are compared byte for byte. They are ciphertexts, public keys and signatures and no secrets, so a plain comparison will do. All equal: *done*, and nothing is written; `created` stays what it was.
3. Anything else: *different*. Nothing is overwritten.

Case 2 is for a repeat after a crash before write 3. After write 3 a repeat does not reach the store: `invite.used_sha256` answers it (SCR-070, decision 7, "First of all, a used invite").

*Create* and this write are two transactions. A stop between them leaves a file without a row in `keyset`, which is *not enrolled*, and the repeat goes on from there.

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

**A patch has three members: `key_bundle`, `signed_device_list` and `wrapped_openpgp`. Each is "leave" or "set";** there is no way to clear one, and no field for the five closed columns, so no code can change them by mistake.

On the wire: `wrappedArks`, `wrappedMek`, `wrappedThreadHmac` and `wrappedAik` in a patch are `forbidden`, always. `wrappedOpenpgp` with a token that did not come from a login is `forbidden`. The handler of `Key/set` (T47b) asks for the token; the store knows none.

*Example.* The enrolment made the row with the list `11`. The patch `{"keyBundle":"qg"}` with `ifUnchanged` `{"keyBundle":null}` sets `key_bundle` to `aa` and leaves the rest. The same call again is `stateMismatch`: the hash of what is there is no longer `null`.

**Labels and the intent** (B5.5, cross-database rule 2). The labels of one call are written in one transaction, not yet committed; then the caller's function runs, which writes its answer and the `intent`; then the `COMMIT`. If the function refuses, everything is rolled back. The function must not call the store: the writer of this account is taken.
That the function writes `system.db` for a member is allowed by the CEO's answer of 2026-12-29 to question C of SCR-072, for "stop an alias" and four other cases (the row "A member's own actions may write `system.db`, in five cases" of `docs/company/decisions.md`, on `161-admin-docs`, pull request 124). It is `vault-core`'s function that writes there, not the store.

**A `COMMIT` that fails** is an outcome that is not known (SCR-038, decision 5). The store says `CommitFailed`, and on the wire it is `serverFail`; the client reads the state again (ruled). For a kill the caller then ends the intent as failed and nothing is killed, but a label of that call may still turn up later.

None of these calls writes to `changelog` or `state`: these types have no state (SCR-061, D1). They charge nothing to the quota.

## Tests that the build card must carry

- The tables are those of the contract; `device` has no `revoked`.
- Enrolment: a new account; the same again is *done* and `created` stays; each of the seven columns, the id and the public key changed by one byte is *different*, and every byte stays. A crash at every step leaves both rows or none. Every column but `key_bundle` refuses `NULL`, and each column with a `CHECK` one byte less and one more.
- A further device: new; the same again; an equal list with an old `ifUnchanged` passes; another list with an old one is *list changed*, and no device is there; a known id with another key; an account that is not enrolled.
- `Key/set`: the KeyBundle alone, then `wrapped_openpgp` alone, and the rest is unchanged; all three in one patch; a crash at every step leaves all of a patch or none; an account that is not enrolled. The five closed columns are the same bytes after every call here.
- **`key_bundle` is never `NULL` after its first write,** whatever calls follow, in any order (proptest over all calls).
- **No call deletes the row of `keyset`:** after an enrolment there is one row after every call (the same proptest).
- In T47b: each of the four closed wraps, with a token from a login: `forbidden`. `wrappedOpenpgp` with a token from a refresh: `forbidden`; from a login: written.
- Two threads with the same `ifUnchanged`, 1,000 times, `Key/set` against itself, and a `Key/set` of the list against a further device: exactly one writes. A check that refuses leaves every byte as it was. The check is told of a missing `inbox` and of a missing `junk`.
- Rename: a known device, an unknown one, back to `null`. A row whose `id` a test makes 15 bytes long (with `PRAGMA ignore_check_constraints`): `devices()` is an error.
- Labels: set, replaced, taken away; the row is gone, and the table refuses a label that is `NULL`. A function that refuses, and a crash before and after it: no label changes without the function having succeeded.
- `inv_11_…` for every call.

## What this does not decide

The place of a replaced MEK (O-09). New recovery words, which V1 does not have. The encryption of names and labels (O-10). The bytes of the device list (SCR-069) and of the binding (SCR-070). What happens to `alias_meta` when `dir_key` changes. `auth.db` and `system.db` (SCR-070 to 072).

**The door for a caller without a token** is ruled: `vault-core` may make an `AuthContext` from a verified invite (SCR-070, decision 5) or recovery identity (SCR-071, decision 6), and goes through `MessageStore::account(auth)`. So there is no fifth call without a user. T16c4 widens the comment on the constructor.

## Effects elsewhere

- **SCR-063** and `plan/tasks/T32.md`: the sentence on the copy of `revoked` is replaced.
- **SCR-061, section 9:** `signedDeviceList` and `wrappedArks` are never `null` for an account that can log in; its line 681 (`wrapped_arks NOT NULL` against ADR-009) is answered. ADR-009 (**Proposed**) asks for a `wrapped_arks` that can be empty; the ruling goes the other way.
- **SCR-070, decision 4: the rule on the wraps is that decision's rule too** (ruled). The sentence that must follow is "**`Key/get` and `Key/set` gain `wrappedOpenpgp` (97 to 65,632 bytes), `wrappedMek` (126), `wrappedThreadHmac` (132) and `wrappedAik` (124)**, under the same `ifUnchanged`." `Key/get` gains all four; `Key/set` gains `wrappedOpenpgp` only, with a token from a login, and refuses the other three as it refuses `wrappedArks`. Its test 10 and the "four members more" in its header follow.
- **SCR-070, decision 7, write 2:** "`account.db`, one transaction: made if missing (SCR-038's *create*), then `keyset` and `device`" are two transactions, *create* and `enrol`.
- **SCR-071, decision 5:** "Each step takes the same content again as done and never overwrites" is too wide. The new list overwrites the stored one in `account.db`, on purpose and behind `ifUnchanged`. An approval overwrites nothing else.
- **`plan/tasks/T47.md`** (`161-admin-docs`), T47b: "the patch has six members, all of those but `wrappedArks`" becomes three, its point 3 names four closed members and the token for the fifth, and its test "Each of the six members alone" follows. **`plan/tasks/T37.md`** (`163-enrolment-docs`), T02h: "The four new members of `Key`" are read by a client in all four cases and written in one.

## Not checked

The lines, their `CHECK`s and the statements of the calls were run in the `sqlite3` program, 3.54.0, on a new file. No Rust was built. The lengths were taken from SCR-007 and SCR-070; that of the binding was added up again.

## Draft row for `docs/company/decisions.md`

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| — | **SCR-081 accepted: `keyset`, `device` and `alias_meta` in `account.db`, and the calls on them.** The enrolment makes the row of `keyset`; only `key_bundle` may be `NULL`, until the first `Key/set`. After it V1 changes only the KeyBundle, the device list and, with a token from a login, the wrapped OpenPGP key; the four other wraps and the binding are closed, with their lengths in the table. `device` has no `revoked`: only `system.db` says that. The file stays version 1. | CTO, under the CEO's delegation | One text for the tables and calls of T37 and T47; a copy of `revoked` would need a fifth store call without a user | Every key may be `NULL` and `Key/set` makes the row; a copy of `revoked`; wraps that any access token may replace | Not reviewed by a cryptographer. A thief with an open phone and the password can still replace the wrapped OpenPGP key |
