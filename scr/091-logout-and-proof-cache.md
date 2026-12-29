# SCR-091: A logout keeps the evidence of a reuse, and each device has its own `jti` cache

- Status: **proposed.** The CTO's rulings of 2026-12-29 ("Ruled", below) are a working reading; it is accepted only once the Fable 5.2 check is back. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.7, "Devices and tokens": the texts that SCR-045, SCR-060 and SCR-062 add to it, and its sentence on the `jti` cache
- Protected parts touched: the cryptographic design (B0.9), in B5.7. INV-4 and INV-5 are applied and not changed. No new primitive, no byte on the wire, no table and no frame changes
- Human review needed: the CTO accepts it under the CEO's delegation, after a Fable 5.2 check. The review of B6.9 stays owed before real mail
- Sources: the Fable 5.2 re-read of the login code at `783eb9e`, finding 1 and its first note; SCR-045, 060, 062, 063, 064 and 065 at `e471fdb`; `crates/inkfold-authsvc` there. *Run* marks what a throwaway model in Python did (not in the repository); its rules were compared with `spec/auth.sql` in SQLite over 393,051 events, all equal

## Summary

1. **Logout.** A thief with a device's key and refresh token can refresh, use the pair and log out. The logout forgets the *spent* tokens too, so the device's old token is "unknown" and not "reused", and the stolen key stays registered. **Proposed: a logout ends the live tokens and leaves the spent ones until their own end.** This needs **one new rule for the client**; without it an honest device that lost the answer to its logout is revoked.
2. **Cache.** One registered device can fill the `jti` cache of its whole account, with neither password nor token. **Proposed: a cache of 1,024 for each device.** Nonces and time stay the account's.

## Part 1: the logout

### What the model shows

The thief has the device's key, its access token and its refresh token. At the end the device sends its requests again. *Run.* "Password" means: the member is asked for the password and nothing is reported. **After every order with a logout the thief has no live token, under each rule;** what differs is whether his key still counts.

| Order of the thief | Today | **Spent ones stay (proposed)** | Live ones become spent too | Spent ones stay, at a login too |
|---|---|---|---|---|
| no logout: refresh, use | revoked | revoked | revoked | revoked |
| logout at once, with the stolen access token | password | password | password | password |
| refresh, logout with the stolen access token | password | password | password | password |
| refresh, logout with the new access token; device within 120 s | password | password | password | password |
| the same; device after 121 s | password | **revoked** | revoked | revoked |
| refresh, use, logout; device within 120 s | password | password | password | password |
| the same; device after 121 s | password | **revoked** | revoked | revoked |
| refresh, use, 121 s, logout | password | **revoked** | revoked | revoked |
| refresh, use, refresh, logout; device within 120 s | password | password | password | password |
| refresh, use, 121 s, refresh, use, logout | password | **revoked** | revoked | revoked |
| refresh, use, 121 s, refresh, logout with the access token before it | password | **revoked** | revoked | revoked |
| refresh, use, 121 s, logout, refresh again | password | **revoked** | revoked | revoked |
| refresh twice with one token, use, 121 s, logout | password | **revoked** | revoked | revoked |

Every order of up to five events that holds a logout by the thief (his events: refresh, refresh with the token before, use, use of the stolen token, logout with either; the device's requests; 30 s; 121 s). *Run.* Revoked, of all:

| Start | The thief used | Today | **Spent ones stay** | Live ones too | At a login too |
|---|---|---|---|---|---|
| the device's pair is in use | a pair of his own | 0 of 4,898 | **693** | 693 | 694 |
| | only what he stole | 0 of 41,922 | 65 | 9,309 | 65 |
| the device has a pair it has not used | a pair of his own | 0 of 3,822 | **608** | 608 | 609 |
| | only what he stole | 0 of 42,411 | 198 | 9,405 | 204 |

The shares say little: most orders this short last under 120 s. What counts: **in all 7,419 orders where the thief used a pair of his own and the device was still not revoked, one of the tokens that the device itself sent had been spent for 120 s or less** (*run*). That is the window SCR-060 already accepts ("Inside the 120 s the theft is not reported"). The logout itself no longer hides anything there.

### The honest device

The vault cannot tell these two apart; both send it the same requests:

- *The thief:* refresh with R1, use, logout. Later the device sends R1.
- *An honest device:* refresh with R1, get pair 2, log out with A2. **The answer is lost.** It tries again: A2 is refused, R2 is refused, and so by today's rule it sends its kept R1.

So the client's rule has to change. 200,000 random histories of 22 events of an honest device: lost requests, lost answers, late copies up to 120 s, late tries, an app that goes on after a logout without an answer, time spent logged out. *Run*:

| The vault's logout | The client | Honest devices revoked, right clock | The vault's clock jumps | Logouts "done" that left a live refresh token, right clock |
|---|---|---|---|---|
| today | today | 0 | 44 | 481 of 208,372 |
| spent ones stay | today | **3,163** | 2,268 | 484 of 206,334 |
| spent ones stay | deletes the kept token when a logout got no answer | 4 | 110 | 566 of 208,263 |
| spent ones stay | deletes the kept token before every logout | 4 | 105 | 917 of 208,520 |
| **spent ones stay** | **as the third row, and keeps none until the next login (proposed)** | **0** | 108 | 619 of 208,391 |
| live ones become spent too | proposed | 12,958 | 10,331 | 608 of 200,317 |
| spent ones stay, at a login too | proposed | 0 | 129 | 619 of 208,391 |

- **The proposed row again,** with 60 events each and eight other seeds: **0 of 800,000 revoked** (*run*).
- In the two rows with 4, the shortest case of each (I read no other): the app goes on after the lost logout and refreshes, and then a late copy of the logout arrives.
- **With a jumping clock the proposal is worse than today.** In a second run of 200,000 pairs of histories with equal seeds, 85 against 49 were revoked. In all 36 that only the proposal revokes, a late copy of an old refresh arrives after a logout (*run*). In the five shortest, the only ones I read, the clock had stepped ahead by 200 s meanwhile. Without the logout that is the known limit of SCR-060, decision 5 ("a vault whose clock was behind and is set right, with a late copy under way"). Today a logout happens to cure it.

### Options

| Option | For | Against |
|---|---|---|
| (a) as today | nothing to do | a thief switches "Reuse revokes the device" off himself |
| **(b) the spent ones stay (recommended)** | the logout hides nothing after the 120 s. One value in `tokens.rs`; the SQL for it is there | one more client rule, and the costs below |
| (c) the live ones become spent as well | also catches a thief who logs out at once | revokes honest devices that lost the answer to a logout |
| (d) (b), and a login keeps them too | 1 to 6 more orders | a login needs the password, so the gain is small; more honest devices revoked when the clock jumps |
| (e) (b), and a client whose newest token is refused sends it once more after 121 s, before it asks for the password | with (b) it closed the 120 s window: 4,898 of 4,898 revoked (*run*, from the start "the pair is in use"), 0 honest devices with a right clock | up to two minutes of waiting whenever a login has ended. Not needed for this gap |

**Recommendation: (b)**, high confidence. (e) can be added later without a change of the vault. *What would change it:* a client that cannot keep the new rule, or a way back for a revoked device, which would make a false revocation cheap; then (c) deserves a second look.

### The texts

**SCR-060, decision 5, the table of events** (`scr/060…:418`)
- *Now:* `| a logout | none | none was sent | ended |`
- *Proposed:* `| a logout | none | none was sent | the *replaced* one ended; the *spent* ones stay *spent* |`

**The same request, decision 3** (`:222`)
- *Now:* "A logout does make them unknown."
- *Proposed:* "A logout does make the live ones unknown."

**Decision 5 again, after "The vault remembers a spent token until its own end or that of the token that replaced it, whichever is earlier"** (`:421`), added:

> A logout does not shorten this: the end of the token that replaced it is then still the 30 days from that token's making. Only a login forgets the spent tokens before their end.

**Decision 5, "Logout"** (`:440`)
- *Now:* "All tokens of this device end, and its WebSocket closes."
- *Proposed:* "All live tokens of this device end, and its WebSocket closes. The vault goes on remembering the spent ones."

**The same paragraph** (`:442`), after "In all these cases the client keeps the tokens, says so and tries again; a logout that did happen then ends in *`invalid_token`* and counts as done.", added:

> **With one exception: once a logout has had no answer or `500`, the client deletes the kept older token, and it neither keeps nor sends an older one until its next login.** It stores that a logout is under way before it sends it, so an app that was stopped meanwhile counts as one without an answer. If the first try of a logout gets *`invalid_token`*, the kept token is sent as before.

**The same request, test 16** (`:699`)
- *Now:* "After a logout and after a login: *`invalid_token`* and no revocation; after a login the older access token too."
- *Proposed:* "After a login: *`invalid_token`* and no revocation, the older access token too. After a logout: the same for the tokens that were live; one that was spent for more than 120 s is a reuse."

**The same request, test 21** (`:712`)
- *Now:* "A logout that gets no answer, `429`, `403`, `500` or `503`: the tokens are still stored; after `204` none is, the kept one included."
- *Proposed:* "A logout that gets `429`, `403` or `503`: the tokens are still stored. One that gets no answer or `500`: the newest pair is still stored, the kept one is not, and none is kept until the next login. After `204` none is, the kept one included."

**B5.7, the text of SCR-060** (`:663`), after "it deletes its tokens only after the logout is done.", added:

> A logout ends the live tokens and forgets no spent one; a login forgets all. From a logout whose outcome a client does not know until its next login, it keeps and sends no older refresh token.

**SCR-062, change 1** (`scr/062…:38`), after "A token that has *ended* has no row.", added:

> A logout deletes the rows that are `newest` and `replaced` and the access tokens; the `spent` rows stay until they expire or the device logs in.

**SCR-063, change 2** (`scr/063…:50`)
- *Now:* "unless a login or a logout has ended it by then"
- *Proposed:* "unless a login has ended it by then"

**Card T22b3** (`plan/tasks/T22.md`)
- `:471`, *now* `| logout | none | none | ended | ended |`; *proposed* `| logout | none | none | *replaced*: ended; *spent*: stays | ended |`
- `:488`, *now* "The same after a logout."; *proposed* "After a logout every live token is *invalid token*; one spent for more than 120 s is *reused*."

**`plan/status/T22b3.md:26`**, by the card
- *Now:* "After a login and a logout the *spent* tokens of the device must be gone. One that stays would be *reused* later and revoke an honest device."
- *Proposed:* "After a login the *spent* tokens of the device must be gone. After a logout they must stay (SCR-091)."

**`docs/api/ui-endpoints.md`, 6.3**
- `:265`, *now* "In all these cases keep the tokens, say so and try again."; *proposed* "In all these cases keep the tokens (after no answer or `500` only the newest pair), say so and try again."
- A new point after `:266`:

> - **After no answer or `500`, delete the kept older token at once, and keep none until the next login** (this goes before step 4 of 6.2). Otherwise the next try can get this device revoked. Store that a logout is under way before you send it; if the app was stopped meanwhile, treat it as no answer.

### What it costs

- **Rows.** The spent rows stay up to 30 days after a logout, or until the next login. No more than without a logout: 2,880 for a device that refreshes every 15 minutes (SCR-060); 92,160 for one that refreshes as fast as the limit of 32 lets it (*worked out*: 32 × 2,880).
- **The honest member.** With the new client rule: nothing new. After a theft: "this device was revoked" in place of one more password prompt, and the device has to be linked again. The card for that is not built.
- **A client restored from an old copy** after a logout sends a spent token and is revoked; today it is asked for the password. Without a logout this is so already (SCR-066, "copied profiles").
- **After a lost logout** the kept token is no longer sent. So a theft just before it is not reported, and a little more often a logout counts as done while a refresh token that nobody holds stays good, for up to 30 days: 619 against 484 of about 207,000 (table above). A thief cannot use it without having it.
- **A clock that steps ahead** just after a logout, as above.

### What it still does not catch

- A device that sends its old token within 120 s of its being spent. A thief can bring that about: his logout closes the device's WebSocket and ends its access token, so a device that is online comes back at once. If he does it within 120 s of his first use, the member types the password, and the login forgets the evidence. Option (e) is the cure.
- A thief who uses no pair of his own: he logs out at once, or uses only the stolen access token until it ends.
- A device that never sends its old token again, or only after 30 days.
- A thief who also knows the password: his login forgets the evidence.
- In all of these the stolen key stays registered until the member's own revocation exists (T32).

## Part 2: the `jti` cache

### The gap

A `jti` is stored at the end of step 1 (`dpop.rs:304`), before the account's state and the backoff are looked at. A signed `/auth/login/start` needs a registered key and nothing else. 1,024 entries that live 120 s are full at 8.5 a second. A small simulation, *run*: one device floods, another of the same account asks once a second for 600 s:

| The flood | One cache for the account: honest requests refused | **One for each device** |
|---|---|---|
| 5 a second | 0 of 600 | 0 |
| 9 a second | 85 | 0 |
| 20 a second | 355 | 0 |
| 50 a second | 495 | 0 |

Nobody gets in by it. The member's other devices are shut out for as long as it lasts, and SCR-062, change 5, wanted that they "never wait for it".

### Options

| Option | For | Against |
|---|---|---|
| (a) store the `jti` later, after the account's state and the backoff | a start that must wait leaves no entry | The backoff is known only to `vault-auth`, so either the account's lock is held over a question to another process, or two copies of one proof pass together (INV-4). SCR-045's "looked up and stored in one step" would go. A `login/finish` without a start, a refresh and every request with a token still fill the cache |
| **(b) a cache of 1,024 for each device (recommended)** | One device can fill only its own. The order of checks and `dpop.rs` stay | More memory in the worst case, below |
| (c) one total of 1,024, of which a device may use a share, for example 256 | The memory stays as today | Four devices fill it, and an account may have 16 (SCR-061, which rests on two proposed ADRs). An honest device has only 2.1 requests a second |
| (d) count the proofs in the device's backoff | no new state | Starts inside a wait are left out of the count on purpose. The count is in the other process, and requests with a token have none. An honest burst would lock the member out of the login |

**Recommendation: (b)**, high confidence for the cache of each device, medium for the number 1,024.

- **Why no replay gets through** (*worked out*): a proof always leads to the same device, so to the same cache. With a token, `ath` names the token and the token its device, and that is checked before the `jti`. Without a token the device is in the body, and `bh` covers the body. If two devices had one key, a proof sent again under the other device's id would pass that device's cache and fail as `Body` in step 2, before any effect. After a restart all caches and all nonces are gone together, as today.
- **A device's cache is made at its first request, later than the account's nonces.** That is safe because nothing was forgotten: a device without a cache has used no proof since those nonces were made. It holds only as long as no cache is ever dropped alone.
- **Memory** (*worked out*): T22b2 gives 74 KB for 1,024 entries, and about 125 KB with its containers at their emptiest. If all 750 devices of B0.3 are full at once: 55 MB, at worst 94 MB, against 18 and 31 MB today. B1.3 allows the vault "120 MB + 1.5 MB × open accounts (≤ 500 MB at 250 accounts)". So a full install has room, but one account with 16 full caches takes 1.2 to 2 MB, all of its own 1.5 MB. With 512 for each device it is half. An empty cache costs next to nothing. *What would change the number:* a measurement in T22d3 or the soak test. *What would change the choice of (b):* a request that lets a proof name no registered device, or lets anyone register devices without a limit; then (c).

### The texts

**B5.7** (`spec/SPEC.md:728`), quoted in SCR-045 (`:43`) and SCR-062 (`:73`)
- *Now:* "The server keeps a `jti` cache for 120 s, sharded per account. On overflow it demands a fresh nonce."
- *Proposed:* "The server keeps a `jti` cache for 120 s, one for each registered device. On overflow it demands a fresh nonce."

**SCR-062, change 4** (`:76`)
- *Now:* "Each account has its own, for every endpoint. They are made together with the account's `jti` cache, live only in memory, and end with it."
- *Proposed:* "Each account has its own, for every endpoint and all its devices. They live only in memory, together with the `jti` caches of the account's devices. A device's cache is made at its first request. No cache is dropped while a nonce of the account lives: they end together."
- *Now:* "The cache holds 1,024 entries for an account. When it is full nothing is freed early: the request is refused and the client waits (SCR-060)."
- *Proposed:* "The cache holds 1,024 entries for a device. When it is full nothing is freed early: the request of that device is refused and its client waits (SCR-060). The account's other devices do not."
- `:79`, *now* "8.5 requests a second for one account"; *proposed* "8.5 requests a second for one device".

**SCR-062, change 5, known cost** (`:96`)
- *Now:* "One account can cause up to 1,024 commits in 120 s, where the proof cache stops it."
- *Proposed:* "One device can cause up to 1,024 commits in 120 s, where its proof cache stops it."

**SCR-045, "What the caller must do"**
- `:713`, *now* "Never give as valid a nonce that was made before this account's cache was made. A cache that is lost or dropped, by a restart or to save memory, ends every nonce of its account."
  *Proposed:* "Never give as valid a nonce that was made before a cache of this account was lost. A cache that is lost or dropped, by a restart or to save memory, ends every nonce of its account. The first cache of a device may be younger than the nonce: no proof of that device was forgotten."
- `:717`, *now* "Hold one cache for each account and lock it over the one call."
  *Proposed:* "Hold one cache for each registered device, and one latest time and one lock for its account, over the one call."
- Test 13 (`:665`): "two accounts with the same `jti` both pass" gets "and so do two devices of one account". Test 22 (`:688`): "no `jti` of one account" becomes "of one device".
- The text for B5.7 (`:538-552`) stays word for word: the time is still the account's.

**SCR-060**
- Decision 4 (`:343`), *now* "means a full cache"; *proposed* "means a full cache of this device".
- Decision 5 (`:366`), *now* "*Nonces and cache* are those of the device's account, the same as for its other requests."; *proposed* "The *nonces* are those of the device's account and the *cache* is the device's own, the same as for its other requests."
- Decision 5 (`:367`), *now* "The cache of the named device's account is locked for the check, also for a sender without the key."; *proposed* "The proof state of the named device's account is locked for the check, also for a sender without the key."

**Card T22b2** (`plan/tasks/T22.md:590-609`), card T22b1 (`:519`) and the handoffs `T22a.md:20, 39`, `T22b1.md:32`, `T22b2.md:19`: "for each account" becomes "for each device" where it is said of the cache.

### What it still does not cure

- Who holds a copy of the phone's own key fills the phone's own cache.
- All devices of an account share its lock and the two open questions that SCR-064 allows it. A flood still slows them; nothing here measures by how much.
- A thief with a registered key can still send signed requests until the device is revoked.

## Tests that the build card carries

**Logout**
1. The table of the thief, each row with 120 s and 121 s, against the in-memory store and against `auth.db`. The thief's order "refresh, use, logout" with the device after 121 s is `inv_4_…`: *reused*, and the gate revokes. It is first seen to fail with today's code.
2. After a logout: *newest* and *replaced* refresh tokens and every access token are *invalid token*, at once and after 121 s. A spent one is *invalid token* up to 120 s, *reused* after, and *invalid token* from its stored `expires`.
3. A logout that is the first use of its pair: the *replaced* token becomes *spent* and stays so after the logout.
4. A login after the logout: every older token is *invalid token*. A late copy of the logout does not end the new login.
5. `auth.db`: after a logout only `spent` rows are left. The process killed before and after the commit.
6. The random histories get a logout and a thief. With the client rule of this request no honest device is revoked; with the rule taken out the run finds one.

**Cache**

7. The cache of one device full, by login starts that the backoff refuses: that device gets *`use_dpop_nonce`*, another device of the account passes with a token and at a login.
8. The same `jti` for two devices of one account: both pass. The same proof twice for one device: `Replay`, by the entry with a token, the one without, and in both orders.
9. Two devices with one public key: a proof without a token sent again under the other device's id is refused as `Body` and has no effect; one with a token as `TokenHash`.
10. The time of one device's request counts for the next one of another device. A nonce of the account serves both. A device whose first request comes after the nonce was made passes.
11. After a restart no old proof passes, for a device that had a cache and for one that had none.
12. No cache for a device that the store does not know.

**The client** (T51c and T51d, not on `main`): a logout with no answer and with `500`, that did happen and that did not, tried again after 121 s: never revoked. The app stopped between the note and the answer. An app that goes on and refreshes after such a logout, with a late copy of it. A first logout that gets *`invalid_token`* still sends the kept token.

## Build card
T22b6, an outline in [`plan/tasks/T22.md`](../plan/tasks/T22.md), **not released**. The texts above are a pull request of documents, before or with it. The client's rule belongs in T51c and T51d **before any client meets this vault**. No client crate is on `main`, so the vault can go first.

## What this does not change
The 120 s, the 30 days, the limit of 32, the login, the password change, the life and scope of a nonce, the order of refusals and their names, the backoff, `spec/auth.sql`, the frames of SCR-064.

## Effects elsewhere
- **SCR-064, SCR-065:** hold. `LogOut` has the same answers.
- **T51c and T51d.** The card T51 is not on `main` (pull request 119), so the note for them stands here. Once both are on `main`, it takes this over: rule R8 gets the exception for a logout without an answer or with `500`; the stored record gets one more mark, "a logout is under way or its outcome is not known, until the next login"; rule R4 keeps no older token while the mark stands; and the logout test, which expects "tokens still there" after no answer and `500`, expects the newest pair only.
- **SCR-082 (pull request 117, proposed):** a web session that sends proofs uses the cache of its own registered device: a remembered browser that of its own entry, and a session that forgets, on a shared computer, one of its own. How they are registered, and what holds before that, is SCR-082's.
  - *For its cards* (*worked out*): it deletes the rows of a session that has ended and never uses the id again. Such a cache may then be dropped alone, because no proof leads to it any more. If none ever is, each web login leaves one in memory until the next start.
  - Its page keeps the token after a logout without a good answer and tries again later. So the client's rule above holds for a remembered browser too.

## Ruled by the CTO, 2026-12-29 (working reading, until the check is back)
1. The spent tokens stay after a logout, together with the client's rule. (*Recommended: yes, high confidence.*)
2. No second try after 121 s now: option (e) of part 1 is **a later option that needs no change of the vault**. (*Recommended: not now, medium confidence.*)
3. A cache for each device, with 1,024 entries. (*Recommended: the cache high, the number medium confidence.*)

## Not checked
- No Rust was built or run. The two code changes are read from `tokens.rs`, `database.rs` and `proofs.rs`; that `write_refresh` leaves the spent rows is *run* only on its SQL, from Python.
- The search with a thief stops at five events, and has one thief and right clocks. The honest histories are random, not complete, and their lost and late messages are far more frequent than in life, so the counts compare rules and predict nothing. Option (e) was searched only from the start "the device's pair is in use".
- The simulation of the cache counts entries; it has no signatures, no lock and no network. The memory is worked out, not measured.
- The effect of the flood on the lock and on `vault-auth`.
- SCR-082 was read in part, on its branch (1.6, 1.7 and 1.10), and may still change.

## Row for the decisions log (draft, for when it is accepted)
| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | **SCR-091 accepted: a logout ends the live tokens and leaves the spent ones until their own end; a client keeps no older refresh token from a logout of unknown outcome until its next login; the `jti` cache is one of 1,024 for each device.** | CTO, under the CEO's delegation | A thief could log out and so hide a reuse; one registered device could shut out the account's others | As before; the live tokens become spent too; a `jti` stored later; a share of one cache | Inside the 120 s a theft is still not reported. 1,024 is a judgment. Not reviewed by a cryptographer |
