# SCR-064: The frames and the socket between `vault-core` and `vault-auth`

- Status: **accepted by the CTO under the CEO's delegation**, 2026-12-29, after an independent check (Opus 5.6), whose findings are in the text as the CTO ruled on them. The Fable 5.2 read is owed. `spec/SPEC.md` is not edited here. **Corrected on 2026-12-29, accepted by the CTO under the CEO's delegation,** after the review of card T22b3: the tokens of `Pair` travel as their text of 43 bytes, not as 32 raw bytes (decision 3 with its table, tests and example, and change 4). **Corrected on 2026-12-30, accepted by the CTO under the CEO's delegation, 2026-12-30; not reviewed by a human cryptographer,** with card T22d4a: which look-ups count among the two questions of an account (decision 4 and change 4, marked *corrected*). **Changed by [SCR-104](104-the-login-records-leave-data.md), 2026-12-30:** the folder of `vault-auth` is `/auth`, and no longer in `/data`. **Read with [SCR-105](105-amendments-from-the-store-and-member-cards.md), 2026-12-30,** which gives code 9 one more use (decision 3)
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B3.1 (two rows and the sentence under the table), B3.4 (of SCR-051: its title, and one more pair); S1's table in SCR-059, one row
- Protected parts touched: none; no protected sentence changes. INV-4, INV-5 and INV-7 are applied
- Human review needed: none beyond the CTO. No new cryptography; what the frames carry is SCR-060's and SCR-062's
- Sources: B3, B3.1, B3.2; SCR-036 (decisions 1, 2, 5, 6, 7 and 13), SCR-051 (Part 1, and section 6), SCR-059 (S1 to S6), all accepted; the check of this request ("the check") with the CTO's rulings on it, 2026-12-29; SCR-060, SCR-062 and SCR-063, all accepted, and the ruling of 2026-12-29 that the backoff counts for each device; T22, OP-6; the CTO's rulings on the login cards, 2026-12-29 (OP-19, OP-25)

*Quoted* is from the source named. *Run*: by throwaway scripts and not by our code. *Worked out*, *judgment* and *recalled* are what they say. "Ruled" is a ruling of the CTO of 2026-12-29 on the login cards or on SCR-060.

## Summary

B3.1 has `vault-auth` speak to `vault-core` over a "Unix socket", and no text says which process checks a proof, or gives a byte of that socket. Ruled: `vault-core` checks proofs, and `vault-auth` keeps tokens, records and the devices' keys. This request gives the ten questions between them, in the frame of SCR-051 and on a socket of SCR-059.

## Decision 1. Who does what

> `vault-core` reads the request, holds the nonces and the `jti` caches, checks every proof (INV-4), and reads the device's standing and the account's state from `system.db`. `vault-auth` holds `auth.db` and the open logins: it finds tokens and keys, makes and ends tokens, and answers OPAQUE. It does not check a proof, know an account's state or revoke. `vault-core` keeps no answer of `vault-auth` for a later request.

- **Why no answer is kept:** a login, a logout and a new password change what holds at once (SCR-060). So a request with a token asks twice, at rows 6 and 14, and a third time at a first use.
- **What each can do if it is taken over.** `vault-core` serves the ciphertext anyway. It can also give a wrong time and so keep tokens alive, but it cannot make one without a login or a refresh token, and it can set a new password for a member who has a live token from a login. It cannot end a wait of the backoff, because `vault-auth` measures that by itself (decision 3); but it checks the proofs, so it can use the guesses of every registered device of a member. It writes `system.db` anyway, so it can also set `revoked` back. `vault-auth` can make tokens and name device keys (SCR-062, change 6).
- *Not taken:* the check in `vault-auth`. Its yes would cross the socket as a byte, and `vault-core` could no longer ask for a type that only the check can make (T22, OP-6).

## Decision 2. The socket

> The rules S1 to S6 of SCR-059 hold for the pair `/run/inkfoldmail/auth-core`: owner `vault-auth`, group `vault-core`, mode 0710, the socket named `socket`. `vault-auth` binds and `vault-core` connects. The UIDs and GIDs of both are constants of the vault image, and neither is 0 or 65534. No other program of the vault runs under either UID or is in the group `vault-core`. What `inkfoldmail-admin` asks of `vault-auth` gets a pair of its own. `/data/auth` belongs to `vault-auth`, mode 0700.

The mode of `/data/auth` is *judgment*: until T28 nothing else keeps `vault-core` out of `auth.db`. The UID of `inkfoldmail-admin` is open and belongs to its card.

`vault-auth` migrates `auth.db` before it binds, and starts before `vault-core` (B3.2). If it is away, `vault-core` answers `503` (decision 4) and connects again at the next request. Mail from the edge does not need it.

## Decision 3. The frames

**The common form is SCR-051, Part 1, sections 1 to 5, with `vault-core` for the session and `vault-auth` for the daemon,** with a table of its own: `u32 len | u8 type | body`, `len` counts the type, one value has one form, and a broken or unknown frame closes the connection without an answer. The highest bit says who speaks: 0 is `vault-core`. The numbers `0x31` to `0x3f` and `0xb1` to `0xbf` are used by no other pair. Those of the two ranges that the table does not give are reserved: a reader treats them as unknown. So the socket is a stream socket, the UID is asked for before the first byte, `vault-auth` never speaks first, and there is no greeting and no version.

| `type` | Frame | Fields, in order | `len` | Decoded | Answers |
|---|---|---|---|---|---|
| `0x31` | `FindAccess` | `now: u64`, `token: [u8; 32]` | 34 to 43 | 40 | `Access`; `Refused` 1 |
| `0x32` | `FindDevice` | `device: [u8; 16]` | 17 | 16 | `Device`; `Refused` 1 |
| `0x33` | `FindRefresh` | `now`, `device`, `token` | 50 to 59 | 56 | `Done`; `Refused` 1, 2, 3 |
| `0x34` | `Use` | `now`, `token` | 34 to 43 | 40 | `Done`; `Refused` 1 |
| `0x35` | `Refresh` | `now`, `device`, `token` | 50 to 59 | 56 | `Pair`; `Wait`; `Refused` 1, 2, 3 |
| `0x36` | `LogOut` | `now`, `token` | 34 to 43 | 40 | `Done`; `Refused` 1 |
| `0x37` | `LoginStart` | `device`, `ke1`: 96 bytes | 113 | 112 | `LoginAnswer`; `Wait`; `Refused` 1, 4 |
| `0x38` | `LoginFinish` | `now`, `device`, `ke3`: 64 bytes | 82 to 91 | 88 | `Pair`; `Refused` 5 |
| `0x39` | `PasswordStart` | `now`, `token`, `request`: 32 bytes | 66 to 75 | 72 | `PasswordAnswer`; `Wait`; `Refused` 1, 4, 6 |
| `0x3a` | `PasswordFinish` | `now`, `token`, `upload`: 192 bytes | 226 to 235 | 232 | `Done`; `Refused` 1, 4, 6 |
| `0xb1` | `Access` | `account: [u8; 16]`, `device: [u8; 16]`, `jkt` (byte string, exactly 43), `expires: u64`, `from_login: bool`, `first_use: bool` | 80 to 89 | 85 | |
| `0xb2` | `Device` | `account: [u8; 16]`, `pubkey: [u8; 32]` | 49 | 48 | |
| `0xb3` | `Done` | none | 1 | 0 | |
| `0xb4` | `Pair` | `access` and `refresh` (byte strings, each exactly 43), `expires_in: u16`, 1 to 900 | 90 to 91 | 88 | |
| `0xb5` | `LoginAnswer` | `ke2`: 320 bytes | 321 | 320 | |
| `0xb6` | `PasswordAnswer` | `response`: 64 bytes | 65 | 64 | |
| `0xbe` | `Wait` | `seconds: u16`, 1 to 900 | 2 to 3 | 2 | |
| `0xbf` | `Refused` | `code: u8` | 2 | 1 | |

- **Every request has one more answer: `Refused` 9.**
- **A `bool` is one byte: `00` is no, `01` is yes, and any other byte is a broken frame.** This is the rule that SCR-036, decision 5, asks for.
- **Budgets, header included:** 239 bytes for a request, 325 for an answer. The largest `len` is 235 and 321. The lengths are *worked out* from SCR-036's forms by a script, and the check ran them again.
- **The ranges of `expires_in` and `seconds` are checked by themselves:** `len` alone lets 16,383 pass. `jkt` and the two tokens of `Pair` are byte strings of exactly 43, each checked by itself, and nobody looks into them here.
- **A `token` in a request is the SHA-256 of the token's text.** Only `Pair` carries tokens, as the 43 characters of their text, which `vault-core` hands on as they are. (*Corrected:* it was "as their 32 raw bytes; `vault-core` writes them as base64url". `vault-auth` makes the text anyway, to hash it, so `vault-core` need not make a secret's text a second time.) In `Pair`, `len` is 1 for the type, 2 × (1 + 43) for the two strings with their lengths, and 1 or 2 for `expires_in`: 90 to 91. A text of 43 characters that is not the one form of 32 bytes needs no rule: its hash is unknown.
- **`vault-core` checks every length before it asks,** and answers a wrong one with `400` `notRequest`. `vault-auth` hears nothing of it, and an open login stays until its finish or its 60 s.
- **`LoginStart` and `PasswordStart` count in the backoff of one device** (SCR-062, change 5): a `LoginStart` for the device it names, a `PasswordStart` for the device whose access token it carries. Both evaluate the same password function, so each is a guess. Inside the wait either is answered with `Wait` and does not count. The first one after a successful login of that device is free, and a finished change does not set the count back. The member's other devices do not wait.
- **Arrays above 32 bytes** (`ke1`, `ke2`, `ke3`, `upload`, `response`) are arrays of 32-byte arrays in the code, as in SCR-051, with no length in front.
- **No request carries a `jkt`.** `vault-auth` makes it from the device's key in `auth.db` when it makes the token.
- **`now`** is seconds since 1970, from `vault-core`, and it never runs back for one account. `AccountProofs` (T22b2) gives it out: the later of the clock and the latest time that the account's proof state has seen.
  - *`Refresh` and `LoginFinish`*, whose proof is checked in one go, carry **the time with which that proof was judged**.
  - *A request with a token, from row 14 on* (the second `FindAccess`, `Use`, `LogOut`, `PasswordStart`, `PasswordFinish`), carries the time **at row 14**, taken in the same way. The proof was judged at row 8, and a body of many minutes may lie between.
  - *`FindAccess` and `FindRefresh` in the first step* come before a proof and carry the clock itself. `vault-core` compares `expires` with its own later time once it knows the account.
- *Why not the bare clock* (*worked out* by the check): the clock is set back by 130 s for a few seconds, and in them pair 2 is used for the first time. R1 would be *spent* since a time 130 s too early, and a slow honest copy of `refresh(R1)` would revoke the device.
- *Why row 14 has its own time* (*worked out*): SCR-060 has row 14 refuse a token that has expired while the body arrived. With the time of row 8 a token that ends at 1,200 would still pass at 1,300.
- **`vault-auth` uses no clock of its own for tokens. For open logins and waits it uses its own monotonic clock,** because they begin and end in its memory: a jump of the wall clock then neither lengthens a wait nor ends one, and `vault-core` cannot shorten one. Time that the host sleeps can make a wait longer, never shorter.
- **The codec takes any `now`.** `vault-auth` adds with a check, and a sum that does not fit is code 9.

**The codes.**

| Code | Meaning | What `vault-core` makes of it |
|---|---|---|
| 1 | not known: never made, ended, expired, or another device's | *invalid token*; for `FindDevice` and `LoginStart`: the device is unknown, which a login answers as *`invalid_dpop_proof`* |
| 2 | *spent* at most 120 s ago | *invalid token* |
| 3 | *reused* | `revoke` (SCR-063), then *revoked* |
| 4 | the OPAQUE message is malformed | `400` `notRequest` |
| 5 | the login failed: no open login, too old, a wrong `ke3`, or another record since the start | *login failed* |
| 6 | the access token is not from a login | *password login needed* |
| 9 | `vault-auth` failed: its database, its random numbers, a damaged setup, a time that does not fit | our fault, `500` |

Codes 2 and 3 are two so that the reuse has a code of its own. `Refused` 5 does not say why; `vault-auth` counts a damaged record for itself.

## Decision 4. The conversation

> SCR-051, section 6, holds word for word but for its list of answers: one request open on a connection, no answer that nobody waits for, a deadline for each answer and for each write. When a deadline passes, `vault-core` closes the connection, never reads from it again, and answers *our fault*. The same holds whenever `vault-core` stops waiting for any reason, also when the member's connection ends or the work is dropped half-way through a write or a read. A connection serves another question only after the whole answer to the last one was read and no byte is left behind it. In code, a question takes the connection out of the pool, and only the complete answer puts it back. An answer of a type, or a `Refused` with a code, that the table does not list for the open request is a broken frame.
>
> At most two questions of one account are open at a time; more wait, then `503`. Questions before a proof have connections of their own, so that they cannot hold up the others. In `vault-auth` a reading question does not wait for a writing one: it has a database connection of its own (WAL).

- **Which questions the two are** (*corrected*, new; card T22d4a): the seven that come after a proof, `Use`, `Refresh`, `LogOut`, `LoginStart`, `LoginFinish`, `PasswordStart` and `PasswordFinish`. `FindAccess`, `FindRefresh` and `FindDevice` always use the connections for questions before a proof and do not count, also when they are asked again after it (SCR-060, rows 14 and 15a). They only read. `/jmap` and upload are bounded for one account by row 12 of SCR-060; downloads, logout and the password calls are bounded per account by `Limits::others` in code.
- *Why the pool is spelled out:* `Pair` and `Access` carry nothing that shows whose they are. A connection that goes back with an unread answer would give one member the tokens of another (INV-11).
- **Who checks that an answer fits its question:** a pure function in `crates/inkfold-evp/src/auth.rs`, codes included (T22d2).
- **`503` or `500`.** No question was sent, because `vault-auth` is away or no connection is free within a deadline: `503`. A question was sent and no good answer came, or code 9: `500`.
- **What bounds a flood.** Password hashing runs on the client only. A question before a proof can be charged to no account, so only the server's limit on connections bounds it. The two for each account is *judgment*; T22d3 measures the figures.
- **The five changes are judged again when they happen.** `Refresh`, `Use`, `LogOut`, `PasswordFinish` and `LoginFinish` are one transaction each (SCR-062). What a `Find…` said before gives the order of refusals and no right.
- **An answer that is lost** after the commit leaves the client as if its own answer had been lost. For a refresh SCR-060 has the way on; after a login the member types the password again. After a new password the client logs in with the new one, and with the old one if that fails.
- **Several connections.** `vault-core` may open more than one. The limit and the deadlines are settings; no number is given here.
- **Secrets.** The codec wipes the copies that it makes itself: the body in `encode` and the second encoding in `decode` are `Zeroizing`, each with room for the whole body from the start, because a buffer that grows leaves its old memory behind. `out` has room for the largest frame before a frame is written. The rest is wiped by the owner of the buffer. The types that hold a secret are neither `Copy` nor `Clone`. No type of a frame has a `Debug` (INV-7).

## Changes

### Change 1: B3.1, two rows (after SCR-055)

| Process | Column | Now | Proposed |
|---|---|---|---|
| `vault-core` | Filesystem view | "`/data/system.db`, `/data/accounts`, `/data/snapshots`" | the same, and "; connect in `/run/inkfoldmail/auth-core`" |
| `vault-core` | Network | "tailnet 443 or `wg0:8443`; `wg0:7443` in; 443 out" | the same, and "; Unix sockets" |
| `vault-auth` | Filesystem view | "`/data/auth/auth.db`" | "read-write `/data/auth`; make and remove its socket in `/run/inkfoldmail/auth-core`" |

`/data/auth` and not the file alone, because WAL makes two more files beside it.

### Change 2: B3.1, the sentence under the table (after SCR-059)

- **Now:** "The UIDs and GIDs of the edge are fixed in the edge image; none is 0 or 65534."
- **Proposed:** "The UIDs and GIDs of the edge are fixed in the edge image, those of the vault in the vault image; none is 0 or 65534. No other program of the vault runs under the UID of `vault-core` or `vault-auth`, or is in the group `vault-core`. `/data/auth` belongs to `vault-auth`, mode 0700."

### Change 3: SCR-059, S1, a row in the table

| Directory | Daemon, owner | Caller, group |
|---|---|---|
| `/run/inkfoldmail/auth-core` | `vault-auth` | `vault-core` |

### Change 4: B3.4, the title, and a pair of frames

- **Now:** SCR-051 gives the pairs of the edge only, and leaves `vault-auth` to `vault-core` to its card (R1). The title of B3.4 is "Frames between the edge's processes".
- **Proposed:** the title "Frames between processes", and at its end:

> **`vault-core` and `vault-auth`.** `vault-core` asks and `vault-auth` answers, over the Unix stream socket in `/run/inkfoldmail/auth-core`. Each side takes the other's UID from the kernel before its first byte and closes without a word if it is not the right one. `vault-auth` only answers. There is no greeting and no version.
>
> The header, the encoding, the one form for each body and the order of checks are those of the frames above, with the types and limits of the two tables below. A type below `0x80` goes to `vault-auth`. A reader refuses, before it reads the type, a `len` above 235 (`vault-auth`) or 321 (`vault-core`). A `bool` is one byte, `00` or `01`. Numbers from `0x31` to `0x3f` and from `0xb1` to `0xbf` that have no row are reserved and count as unknown. An unknown or broken frame, a value outside its range and a code outside its table close the connection without an answer.
>
> *(Here: the table of the frames and the table of the codes of SCR-064, decision 3.)*
>
> A `token` in a request is the SHA-256 of the token's text; `Pair` carries the tokens as their text, 43 bytes each. `now` is seconds since 1970, given by `vault-core`: the later of its clock and the latest time that the account's proofs have seen, at the moment when the proof was judged, and for a request with a token at row 14 of SCR-060. Before a proof it is the clock. `vault-auth` measures open logins and waits by its own monotonic clock.
>
> `vault-core` checks every proof and keeps no answer for a later request. `Refresh`, `Use`, `LogOut`, `LoginFinish` and `PasswordFinish` judge the state again, each in one transaction that is on disk before the answer. A `LoginStart` counts in the backoff of the device it names, and a `PasswordStart` in that of the device whose token it carries.
>
> One request is open at a time on a connection. An answer that the table does not list for the open request, by its type or by its code, is a broken frame. When a deadline passes, or `vault-core` stops waiting for any other reason, it closes the connection and does not use it again. A connection serves another question only after the whole answer was read and nothing is left behind it. At most two questions of one account are open at a time. Questions before a proof have connections of their own. The three that only look something up always use these and do not count among the two (*corrected*, new). A reading question does not wait for a writing one.

## Tests

| # | Test | Expected |
|---|---|---|
| 1 | The examples below, both ways | Byte for byte |
| 2 | Each frame: each end of its `len`, one below and one above; `jkt` and each token of `Pair` of 42 and 44 bytes, also 42 and 44 in one `Pair`; `Wait` and `expires_in` with 0, 901 and 16,383; codes 0, 7, 8 and 10; a `bool` of 2; a longer form of `now` | Refused outside the table |
| 3 | A frame of each other pair (SCR-036, SCR-051), of the other direction, and each reserved number | Unknown |
| 3a | The largest frame of each direction with a budget of 239 and 325, and of one byte less | Read; `OverBudget` |
| 4 | The full matrix: each request with each type and each code | Only what the table lists passes; else the caller closes |
| 5 | A second UID; `vault-auth` away, or no free connection; it is slow, silent, or closes half-way | No byte is served; `503`; `500`. Nobody is let in |
| 5a | A question is dropped after its write, and in a second run after half of its answer; then one for another member | The second goes over a new connection and gets its own answer |
| 5b | Two answers to one question | The connection is not used again |
| 5c | One member refreshes without pause | `FindAccess` of another member is answered within the deadline |
| 6 | The answer to a refresh is lost after the commit | The same token gives another pair |
| 7 | `now` at 120 s and 121 s after the first use, whatever the clock of `vault-auth` says | Code 2; code 3 |
| 7a | Clock 1,000: a request. 1,005: `refresh(R1)` twice, one copy is slow. Then 880 at true time 1,010: first use of pair 2. 1,020: the slow copy | Code 2, not 3 |
| 7b | An access token ends at 1,200. An upload with it passes row 8 at 1,000 and its last byte comes at 1,300 | The second `FindAccess` carries 1,300: code 1 |
| 7c | `now` = 2^64 − 1 and 2^63 − 1 in each request that has one | Code 9 where a sum or the database cannot hold it; no panic |
| 7d | The wall clock jumps by an hour both ways during a wait and an open login | Neither changes |
| 8 | A login start, a new password, then the finish | Code 5 |
| 8a | `PasswordStart` twice after a successful login; after the change a `LoginStart` of the same device; then one of another device of the account | The first is answered, the second gets `Wait`; the change does not set the count back; the other device does not wait |
| 9 | The fuzz target `evp_frame` gets both tables, as two readers more | |
| 10 | The memory of `encode` and `decode` after a `Pair` | By reading: both copies are `Zeroizing` and never grow |

**Examples** (*worked out* by a script, not by our code). `now` is 1,798,502,400; the device is `00 01 … 0f`; the token is the SHA-256 of `example-refresh-token-1`.

| Frame | Bytes, hexadecimal |
|---|---|
| `Refresh` | `00000036 35 80f0cbd906 000102030405060708090a0b0c0d0e0f` `eddd48257be896f7ac2ef5ccee8e30c6597724fa784cbd69490a34835cdedca0` |
| `Access`: account `a0 … af`, the device, `jkt` 43 times `x`, `expires` = `now` + 900, from a login, not a first use | `00000054 b1`, `a0a1a2a3a4a5a6a7a8a9aaabacadaeaf`, `000102030405060708090a0b0c0d0e0f`, `2b`, 43 times `78`, `84f7cbd906 01 00` |
| `Pair`: the texts of `00 … 1f` and `20 … 3f`, 900 | `0000005b b4`, `2b`, the 43 characters `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8`, `2b`, the 43 characters `ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8`, `8407` |
| `Wait` 900 | `00000003 be 8407` |
| `Refused` 2 | `00000002 bf 02` |
| `Done` | `00000001 b3` |

## What this does not change

The frames of the edge and of the link; the endpoints and what a client is told (SCR-060); B3.2's order; the device CA, enrolment, links, recovery and `admin unlock`, whose questions come with their own requests and new numbers.

## Effects elsewhere

- **Three released cards change:** T22b2 gives out the time, and T22b4 sends it. T22d1 counts `PasswordStart`, and counts for each device. T22b3 does not change.
- `inkfold-evp` gets `zeroize` in `xtask/layers.txt` (1.9.2 is in `Cargo.lock`; no new package), and T22d2 owns the two functions in `frame.rs` and `Cargo.toml`. This answers SCR-051, R5, for this pair.
- SCR-060 gets the `429` for `/auth/password/start`, and SCR-062, change 5, counts it.
- A clock that ran ahead and is set right (*worked out* by the check): tokens made meanwhile live longer by the error, and expired rows that the jump deleted do not come back. OP-26 (T20d) owns the skew.
- T22d2 builds decision 3 and T22d3 and T22d4 the rest. T22's OP-6 is answered.
- T28 gets a row for each process: `vault-auth` needs `chmod`, `unlink`, `bind` and `listen` at its start (SCR-059).
- For `deploy/`: the directory as in SCR-059's "Request to the human", for the vault's image. SCR-059's "Owed", a real start under Compose and under systemd, holds here too.

## Open questions

1. **Fixed UIDs on a NAS.** Some systems choose the UID of a container themselves (*recalled*). S2 and S6 then stop the start. **Ruled:** the fixed UIDs stay, and the card that writes `deploy/` for the vault tries them on one such system.

## Not checked

No Rust was built and no socket was opened. The cost of the questions was not measured. That postcard refuses a `bool` of 2 is *recalled*; T22d2 measures it. The clock case 7a ran in a model of the tables of SCR-062 (*run*), not in our code.

## Row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | **SCR-064 accepted: `vault-core` and `vault-auth`.** `vault-core` checks every proof and keeps no answer; `vault-auth` keeps tokens, records and the devices' keys. Ten questions in the frame of SCR-051, numbers `0x31` to `0x3a`, on a socket of SCR-059 in `/run/inkfoldmail/auth-core`. The time of tokens comes from `vault-core`, that of waits and open logins from `vault-auth`'s own monotonic clock. A login start and a password start count in the backoff of their device. A connection is used again only after a whole answer. | CTO, under the CEO's delegation | No text said which process checks a proof, or gave a byte of the socket | The check of proofs in `vault-auth`; keeping an answer until the token expires | Two or three questions for each request, not measured. Nothing ran on Linux. The Fable 5.2 read is owed |
