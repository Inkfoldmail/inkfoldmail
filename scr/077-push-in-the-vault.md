# SCR-077: What wakes a device, and where the vault keeps a push handle

- Status: **proposed.** Not in force. The CTO accepts it only after a Fable 5.2 check, because it changes a step of the commit ordering. The CEO has answered its one question (decision 3). `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. No independent check yet
- Spec sections changed: B5.5 (`device`, `push_outbox`, commit step 2), B5.8 ("Vault behaviour"), B2.3 (the row "Push handles"), B11.6 (T26)
- Protected parts touched (B0.9): "the commit ordering (B5.5)": step 2 loses its insert into `push_outbox` and gains one read
- Invariants: **INV-11 is touched by decision 3.** The CEO's answer of 2026-12-29 is quoted there
- Human review needed: none beyond the CTO. The CEO was asked and has answered
- Sources: B5.5, B5.8; SCR-038, decision 5 ("the store writes none"); SCR-061, section 11; SCR-076; T16 OP-18; T20 OP-17; O-10; O-31; the decisions rows of 2026-12-29 on INV-11; ADR-020 (**proposed**)

## Summary

B5.8 lets previews "wait in `push_outbox`". V1 has no previews, so a waiting push is one fact: "this device has news". This request keeps that fact in memory, says which mail makes it, and finds a way for the handle to reach the push task **without a new way into an account's database**.

## The problem

A push task has no caller. INV-11 opens an account only through `MessageStore::account(auth)`. The CEO allowed four calls without a user, and the pool: create, insert a delivery, sweep, set the limit. The CTO reads that narrowly. A task that reads `push_outbox` and `device` in 250 accounts after each start would be a fifth.
`spec/account.sql` has neither table yet, and `system.db` may not hold account fields (`CLAUDE.md`).

## Decisions

### 1. What wakes a device

**A new message in the Inbox that is committed for the first time**, for each device of the account with a handle. Not Junk, not a repeat, no flags, no moves, no sent copies. Every device, whether or not it holds a socket: a dead socket can look open for ten minutes (T20c4's ping). *Judgment*, high confidence. What would change it: members who get the same notice twice.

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
| **(a) *Insert a delivery* also reads the handles of that account, in its own transaction, and gives them back with "committed" (chosen)** | One allowed call stays the only way; no new opening; no window between | The call gives something out. Today it gives only a result |
| (b) A fifth call, "the handles of an account" | Clean to read | A new exception, usable at any time for any account |
| (c) Only memory: the vault learns a handle when the device calls | No exception at all | After a restart a closed app gets no push until it is opened |

**The CEO was asked on 2026-12-29, in these words:** "Phone notifications: may the server store the handle it needs to wake a phone when mail arrives? This only matters once push is built, so it can wait." **His answer:** "yes" (to the third of three questions: "3. yes").

*The CTO's reading, not the CEO's words:* the exception to INV-11 lets the vault keep the handle in the member's account, and lets *insert a delivery* give the handles of that account back. The answer names neither the call nor the table. Nothing else is read from it: no other data of the account, no other caller, and no fifth call.

*Judgment*, medium confidence, for (a) among the options. The caller, `vault-core`, passes the handles to the push task and nothing else. Before it does, and again before each send, it looks up that the device stands and the account is `active`, as T20c4 does before a `StateChange`.

### 4. The table

```sql
CREATE TABLE push_handle(device_id BLOB PRIMARY KEY CHECK(length(device_id)=16), handle BLOB NOT NULL CHECK(length(handle)=32), created INTEGER NOT NULL) WITHOUT ROWID;
```

`created` in whole seconds, as SCR-038 has it for `push_outbox`. It replaces `device.push_handle_enc`, so T26 does not wait for the table `device`, whose other columns wait for O-10. At most 16 rows (ADR-005's limit, **proposed**; the handler keeps it). It comes with the next version of the account's file, as T16c orders it.

**At rest: as it is, not encrypted.** B2.3 says "encrypted column". O-10 (`spec/crypto.md:867`) already sees that the vault must read it, so a key for it would lie on the same disk and in the same backup. A stolen handle is useless without the install key (SCR-076, decision 3), and with both a thief can only show "New message". *Judgment*, medium confidence. What would change it: O-31 answered with a key that a stolen disk does not have. Then this column gets it too.

In memory it is a wiped type without `Debug`, compared with `subtle` (ruled).

### 5. Who writes and deletes a row

| Event | What happens | Whose right |
|---|---|---|
| `PushSubscription/set`, `create` (refused for a web session, SCR-082, **proposed**, pull request 117: a closed page has nothing to wake) | the row is written or replaced; the queue takes the new handle and **sends one push at once**, which binds it (SCR-076) | the caller's |
| `set`, `destroy`; `Device/revoke` | the row goes, the queue forgets the device | the caller's |
| the relay says `gone` | the queue drops the handle and remembers "this device's handle is gone". The row is deleted at that device's next `PushSubscription/get`, which then answers an empty list | the caller's, at that moment |
| revoked by a token used twice, or by an admin | the row may stay; the look before each send stops it | – |
| the account is deleted | the file goes | T35 |

If the vault restarts between `gone` and `get`, the next push hears `gone` again. An answer about a handle that has been replaced meanwhile is dropped: the queue compares the handle it asked about with the one it has.

### 6. Times

All *judgment*, settings, measured before real mail: 10 s at least between two pushes to one device; after a failure 5 s, doubling to 15 minutes, never sooner than `Retry-After`, moved by up to a quarter so that installs do not all return together; an entry ends 24 hours after its first event (B5.8). A failure of the relay itself holds all entries, not one. **What is left for one device is one push, however much mail came.**

### 7. The registration of the install

Row 1 of `relay_registration` (B5.5). It is made when a relay is configured and the row is empty, or when the relay says `unknownInstall`, then at most once a day. The puzzle runs in a blocking thread and stops with the process. **No `relay_url` in the signed configuration: no push task, no call.** What wraps `install_key_wrapped` is O-31: until it is answered the key is a value from the caller, and only tests make one.

## Tests that the build cards must carry

1. Over the store: committed to the Inbox gives the handles of that account and no other; Junk, a repeat, and every failure give none. `inv_11_…` with two real account files.
2. The queue: ten messages in a second are one waiting push; the gap; each step of the backoff; `Retry-After`; 24 hours on both sides; a changed clock.
3. `gone` for the present handle and for a replaced one; then `get`: the row is away, the list is empty. The same with a restart between.
4. A device revoked, and an account suspended, while a push waits: nothing goes out.
5. `inv_7_…`: a handle as a marker is in no log line and no `Debug` text. The type is wiped (as the tests of `inkfold-crypto` show it).
6. `inv_14_…`: capture at the fake relay: the four members, nothing else (REQ-SCOPE-1).

## What this does not decide

**"The app shows 'notifications delayed' if the relay fails" (B5.8) leaves V1** (ruled by the CTO on 2026-12-29): no member of the API tells the app. How the socket hears of a change (T20 OP-17): another signal, since it needs every change and no handle. O-10 for the other columns; O-31.

## The text the spec gains

- B5.5: the table above; `push_handle_enc` leaves `device`; `push_outbox` is marked "with previews". Commit step 2: "… record `ingest_dedupe`. For a new message in the Inbox, read the account's push handles." (SCR-038 already says that no preview is stored.)
- B5.8, "Vault behaviour": "A new message in the Inbox wakes each device that has a handle. At most one push waits for each device, in memory, for at most 24 hours. A restart loses it. While previews are deferred nothing waits on disk." The sentence on "notifications delayed" leaves.
- B2.3, "Push handles", the vault's half: "vault (a column readable by the vault)".
- B11.6, T26: "push tasks: queue, relay client". Web Push leaves (SCR-066 as amended, **proposed**, pull request 117).

## Questions

None is open. The one for the CEO is answered in decision 3.

## Draft row for `docs/company/decisions.md`

| 2026-12-29 | SCR-077 accepted: a new message in the Inbox wakes each device with a handle; one waiting push for each device, in memory, 24 hours at most; the handle lies in a table of its own in the account's file, readable by the vault; *insert a delivery* gives the handles back with "committed". | CTO, under the CEO's delegation. The CEO's answer on storing the handle has a row of its own | `push_outbox` was for previews, and draining it would need a new way into every account. | The table of B5.5; a fifth call; an encrypted column whose key lies beside it; handles in memory only. | None. |

## Not checked

The time that one more read costs in the commit; nothing was built.
