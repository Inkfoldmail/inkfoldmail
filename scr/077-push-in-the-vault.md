# SCR-077: What wakes a device, and where the vault keeps a push handle

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29, after a Fable 5.2 check and its delta check. For building with disposable test keys only. Not reviewed by a cryptographer.** **Decision 3(a) is accepted: the CEO's answer of 2026-12-29** (the row "The server may read a member's push handle and hand it to the relay" in `docs/company/decisions.md`). **Its cost stands:** the handle is stored unencrypted in the account's file and its backups. The acceptance releases no card; T26c1 still waits for T16b5, T16c, its full card text and pull request 155 (the account-data rule in `CLAUDE.md`). `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO
- Spec sections changed: B5.5 (`device`, `push_outbox`, commit step 2), B5.8 ("Vault behaviour", "Fallbacks"), B11.6 (T26). **B2.3 stays as it is**, and decision 4 departs from it for a time. Also SCR-038, decision 6 (accepted), by the CEO's yes; and `spec/crypto.md`, K-25, K-47 and O-10
- Protected parts touched (B0.9): "the commit ordering and `/changes` design (B5.5)": step 2 loses its insert into `push_outbox` and gains one read, the second by the CEO's yes of 2026-12-29
- Invariants: **INV-11 is touched by decision 3(a), accepted by the CEO's answer of 2026-12-29.** His earlier answer of that day covers storing the handle and no more; both are quoted there
- Human review needed: **the CEO, on decision 3(a): answered yes on 2026-12-29.** The rest needs none beyond the CTO
- Sources: B5.5, B5.8; SCR-038, decisions 5 ("the store writes none") and 6; SCR-061, section 11; SCR-076; T16 OP-18; T20 OP-17; O-10; O-31; the decisions rows of 2026-12-29 on INV-11; ADR-020 (**proposed**)

## Summary

B5.8 lets previews "wait in `push_outbox`". V1 has no previews, so a waiting push is one fact: "this device has news". This request keeps that fact in memory, says which mail makes it, and finds a way for the handle to reach the push task **without a new way into an account's database**.

## The problem

A push task has no caller. INV-11 opens an account only through `MessageStore::account(auth)`. The CEO allowed four calls without a user, and the pool: create, insert a delivery, sweep, set the limit. The CTO reads that narrowly. A task that reads `push_outbox` and `device` in 250 accounts after each start would be a fifth.
`spec/account.sql` has neither table yet, and `system.db` may not hold account fields (`CLAUDE.md`).

## Decisions

### 1. What wakes a device

**A new message in the Inbox that is committed for the first time**, for each device of the account with a handle. Not Junk, not a repeat, no flags, no moves, no sent copies. Every device, whether or not it holds a socket: a dead socket can look open for ten minutes (T20c4's ping). *Judgment*, high confidence. What would change it: members who get the same notice twice.

**Nothing else shows a notice.** When a device gives its handle, the vault sends the relay one push with `ttl` 0. It binds the handle (SCR-076, decision 3), goes to no provider, and the member sees nothing. **This push uses the handle that came with the caller's own `set` call, and never one read from the store.** So it opens no account and does not rest on decision 3(a), also when the relay was away and it goes out later. The first draft sent a visible "New message" there without a message; that is dropped (the CTO's ruling: none in V1 unless something needs it). *Cost:* a member does not see at once that notices work.

### 2. The waiting pushes live in memory

| Option | For | Against |
|---|---|---|
| **(a) In memory, one entry for each device (recommended)** | No table, no scan at start, no fifth way into an account. A push has no content, so ten waiting ones are one | A restart of the vault loses what waits. The mail is safe, and the next one wakes the device |
| (b) `push_outbox`, as B5.8 | Survives a restart | After a start somebody must open every account without a user: a new exception to INV-11 |
| (c) A table in `system.db` | Survives, one read | An account's event in `system.db`: forbidden |

*Judgment*, high confidence. T26's acceptance "outbox drained or expired at 24 h" holds for the memory queue. `push_outbox` returns with previews.

### 3. How the handle gets there

| Option | For | Against |
|---|---|---|
| **(a) *Insert a delivery* also reads the handles of that account, in its own transaction, and gives them back with "committed" (recommended; accepted: the CEO's answer of 2026-12-29)** | One allowed call stays the only way; no new opening; no window between | The call gives something out. Today it gives only a result |
| (b) A fifth call, "the handles of an account" | Clean to read | A new exception, usable at any time for any account |
| (c) Only memory: the vault learns a handle when the device calls | No exception at all | After a restart a closed app gets no push until it is opened |

**First, the CEO was asked on 2026-12-29, in these words:** "Phone notifications: may the server store the handle it needs to wake a phone when mail arrives? This only matters once push is built, so it can wait." **His answer:** "yes" (to the third of three questions: "3. yes").

**What that answers:** the vault may store the handle. By decision 5 each write is made in the caller's own right, so storing needs no exception to INV-11.

**What it did not answer:** may *insert a delivery*, which has no user, read the push handles of that account and hand them to the push task? He was not told of that part then. **So he was asked again on 2026-12-29:** "When new mail arrives while a member is logged out, may the server itself read that member's stored phone-wake handle and hand it to the push relay, so the phone gets a "new mail" notification? I recommend yes. The handle is stored unencrypted in the account's file and its backups." **His answer, whole, to this and two other questions:** "yes to all three questions". *The CTO's reading, not the CEO's words:* this accepts (a): one more thing that a call without a user does, on the push handles only. The handles come back with the ids of their devices, and whether or not the member is logged in; the question had neither. A later question of that day named the device ids, and the CEO said yes to it too (`docs/company/decisions.md`). (c) is not needed and gets no text.

**Told to the CEO in the question:** the handle is stored unencrypted in the account's file and its backups. That lasts until O-31 is answered (decision 4).

**What (a) changes in SCR-038, decision 6 (accepted).** These sentences of it are amended there:

| SCR-038 now | Becomes |
|---|---|
| "four calls for the vault itself, each a separate type with no method that reads an account" | added: "except that *insert a delivery* reads the push handles of the account it writes to" |
| "Outcome codes, and for the sweep counts: never a row, an id or bytes of an account." | added: "One exception: with *committed*, for a new message in the Inbox, *insert a delivery* gives back the account's push handles, each with its device's id." |
| the results of *insert a delivery*: "the 13 of decision 5" | the same 13; the one for *committed* carries that list, of 16 at most |
| "What a holder can learn": "No call gives a row, a body, an envelope or a count of messages." | added: "*Insert a delivery* also tells how many devices of the account have a handle, and the handles, but only after it has stored a new message there." |
| "The test": "no result type can carry bytes, ids or rows of an account" | added: "but the push handles of the account that was written to" |

**The check in `check-layers`** that decision 6 adds stays as it is: the same four types, the same makers and holders. It does not see this change, because it reads names of types and the insert type keeps its holder, `inkfold-ingest`. That crate would now receive the handles with the result. So one rule is added: the list is a type of its own, `PushHandles`, without `Debug`, which can be opened only through a function that names it, and `xtask/layers.txt` gets `names inkfold-store PushHandles vault-core`. Ingest then passes the result on and cannot open it by name. A closure that `vault-core` hands over stays unseen, as SCR-038 says of its own check. The merged result type is `Copy` today and loses that.

*Judgment*, medium confidence, for (a) among the options. The caller, `vault-core`, passes the handles to the push task and nothing else. Before it does, and again before each send, it looks up that the device stands and the account is `active`, as T20c4 does before a `StateChange`.

### 4. The table

```sql
CREATE TABLE push_handle(device_id BLOB PRIMARY KEY CHECK(length(device_id)=16), form INTEGER NOT NULL CHECK(form BETWEEN 0 AND 255), handle BLOB NOT NULL, created INTEGER NOT NULL) WITHOUT ROWID;
```

`form` says how `handle` is written: 0 is the plain 32 bytes, and no other value has a meaning yet. The store checks the length for form 0, and a row of another form or length counts as no handle. So an encrypted form later needs no second change of `spec/account.sql`, which has its line in `contracts.lock`.
`created` in whole seconds, as SCR-038 has it for `push_outbox`. It replaces `device.push_handle_enc`, so T26 does not wait for the table `device`, whose other columns wait for O-10. At most 16 rows (ADR-005's limit, **proposed**; the handler keeps it). It comes with the next version of the account's file, as T16c orders it.

**At rest: not encrypted, for now. This departs from B2.3** ("vault (encrypted column)"), **from 2026-12-29 until O-31 is answered.** B2.3 keeps its words. When O-31 gives the vault a key for its own data at rest, the column gets a new `form` under that key, and the departure ends.

- *Why not now:* an encrypted column needs a label that no text gives, an AEAD in a crate of the vault (O-37 is open), and a key with a home (O-31 is open). O-10 (`spec/crypto.md:869`) already says that no client key can serve, because "the vault must use a push handle in the clear".
- *What it costs:* the handle lies in the clear in the account's file and in every copy and backup of it. **The CEO was not told this when he allowed storing;** the question on decision 3(a) told him, and he said yes.
- *What a thief can do with it* (*judgment*): a handle that is bound can be used only with the install key. That key lies on the same disk, in `system.db`, wrapped under something O-31 has not named, so it is no separate protection today. A handle that no push has bound yet can be bound by any install for up to 24 hours (SCR-076, decision 3); the vault binds it at once, so that is a matter of seconds unless the relay is away. In each case the harm is a false "New message", or notices that do not come. No mail and no name can be read with it.

In memory it is a wiped type without `Debug`, compared with `subtle` (ruled).

### 5. Who writes and deletes a row

| Event | What happens | Whose right |
|---|---|---|
| `PushSubscription/set`, `create` (refused for a browser, SCR-082, accepted by the CTO on 2026-12-29 in pull request 117, not on `main` when this was written: a closed page has nothing to wake) | the row is written or replaced, and rows of devices of this account that no longer stand are deleted; the queue sends one push with `ttl` 0, which binds the handle and shows nothing | the caller's |
| `set`, `destroy`; `Device/revoke` | the row goes, the queue forgets the device | the caller's |
| the relay says `gone` | the queue drops the handle and remembers it as gone. That device's `PushSubscription/get` answers an empty list, and its next `set` replaces the row | – |
| revoked by a token used twice, or by an admin | nobody has the right to open the account then, so the row stays until the next `set` in that account; the look before each send stops every push | – |
| the account is deleted | the file goes | T35 |

**`PushSubscription/get` writes nothing.** The first draft deleted the row there; SCR-061, section 11, says only that the list is empty.
**A departure from B2.3's "until revoked":** after a revocation by an admin or by a token used twice the row can outlive the device. It is never used again.
If the vault restarts between `gone` and the next `set`, the next push hears `gone` again. An answer about a handle that has been replaced meanwhile is dropped: the queue compares the handle it asked about with the one it has.

### 6. Times

All *judgment*, settings, measured before real mail: 10 s at least between two pushes to one device; after a failure 5 s, doubling to 15 minutes, never sooner than `Retry-After`, moved by up to a quarter so that installs do not all return together; an entry ends 24 hours after its first event (B5.8). **A push for mail never goes out with `ttl` 0**, which would bind and wake nobody: an entry with no whole second left is dropped. A failure of the relay itself holds all entries, not one. **What is left for one device is one push, however much mail came.**

### 7. The registration of the install

Row 1 of `relay_registration` (B5.5). It is made when a relay is configured and the row is empty, or when the relay says `unknownInstall`, then at most once a day. The puzzle runs in a blocking thread and stops with the process. **The signed configuration rules which relay is used: without a `relay_url` there, no push task and no call.** The column `relay_registration.relay_url` only says at which address the row was registered. If the two differ, the row is replaced by a new registration, because the id is that relay's own and each signature names its address. All handles of the old relay then hear `gone`, and the apps register again. What wraps `install_key_wrapped` is O-31: until it is answered the key is a value from the caller, and only tests make one.

## Tests that the build cards must carry

1. Over the store: committed to the Inbox gives the handles of that account and no other; Junk, a repeat, and every failure give none. `inv_11_…` with two real account files.
2. The queue: ten messages in a second are one waiting push; the gap; each step of the backoff; `Retry-After`; 24 hours on both sides, and an entry with less than a second left is dropped and not sent with `ttl` 0; a changed clock.
3. `gone` for the present handle and for a replaced one; then `get`: the list is empty and nothing was written; the next `set` replaces the row. The same with a restart between. `set` gives the provider nothing (captured at the fake relay: `ttl` 0). A row of another `form`, or of 31 bytes, is no handle.
4. A device revoked, and an account suspended, while a push waits: nothing goes out.
5. `inv_7_…`: a handle as a marker is in no log line and no `Debug` text. The type is wiped (as the tests of `inkfold-crypto` show it).
6. `inv_14_…`: capture at the fake relay: the four members, nothing else (REQ-SCOPE-1).

## What this does not decide

**"The app shows 'notifications delayed' if the relay fails" (B5.8) leaves V1** (ruled by the CTO on 2026-12-29): no member of the API tells the app. How the socket hears of a change (T20 OP-17): another signal, since it needs every change and no handle. O-10 for the other columns; O-31.

## The text the spec gains

- B5.5: the table above; `push_handle_enc` leaves `device`; `push_outbox` is marked "with previews".
- B5.5, commit step 2, whole: "One transaction in the account database: insert the email and its links, bump `state`, append to `changelog`, add to `used_bytes`, record `ingest_dedupe`. While previews are deferred, none is stored. The `CHECK` on `quota` makes the quota atomic." By the CEO's yes to decision 3(a), added at its end: "For a new message in the Inbox it also reads the account's push handles."
- B5.8, "Vault behaviour": "A new message in the Inbox wakes each device that has a handle, and nothing else shows a notice. When a device gives its handle, the vault sends the relay one push with `ttl` 0, which binds the handle and reaches no push service. At most one push waits for each device, in memory, for at most 24 hours. A restart loses it. While previews are deferred nothing waits on disk." The sentence on "notifications delayed" leaves.
- **B2.3: no change.** The vault's half keeps "vault (encrypted column)" and "until revoked". The departures are decisions 4 and 5.
- `spec/crypto.md`: K-25 loses `push_handle_enc`, "now `push_handle`, **not encrypted at rest** until O-31 is answered (SCR-077)". K-47, where it is kept: "`push_handle`, **not encrypted at rest** until O-31 is answered". O-10 loses the push handle, which waits for O-31 and for no client key.
- B11.6, T26: "push tasks: queue, relay client". Web Push leaves (SCR-066, accepted by the CTO on 2026-12-29 in pull request 117, not on `main` when this was written).

## Questions

1. **The CEO: answered yes on 2026-12-29 (decision 3).** May *insert a delivery*, which has no user, read the push handles of that account and hand them to the push task? It reads nothing else, and only when it has just stored a new message in that account's Inbox. **Told to the CEO in the question:** the handle is stored unencrypted in the account's file and its backups.

## The row in `docs/company/decisions.md`

As it was entered, before the CEO's answer on decision 3(a). That answer has a later row of its own.

| 2026-12-29 | SCR-077 accepted, for building with test keys only: a new message in the Inbox wakes each device with a handle; one waiting push for each device, in memory, 24 hours at most; the handle lies in a table of its own in the account's file, **not encrypted**, until O-31 is answered. **Decision 3(a), that *insert a delivery* gives the handles back, is NOT accepted: asked of the CEO, not answered; card T26c1 waits.** No card is released. | CTO, under the CEO's delegation. The CEO's answer on storing the handle has a row of its own | `push_outbox` was for previews, and draining it would need a new way into every account. | The table of B5.5; a fifth call; an encrypted column whose key lies beside it; handles in memory only. | **The handle is not encrypted at rest:** it lies in the clear in the account's file and in every copy of it, against B2.3 as it stands. Not reviewed by a cryptographer. A restart of the vault loses the pushes that wait. |

## Not checked

The time that one more read costs in the commit; how the merged result type of the insert takes the list; nothing was built.
