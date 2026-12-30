# SCR-103: The guess limits of the login service, when `vault-core` is taken over

- Status: **proposed**, 2026-12-30. Nothing here is in force. Not reviewed by a cryptographer. `spec/SPEC.md` and the accepted requests are not edited here
- Date: 2026-12-30
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.7 ("Rate limiting", as SCR-062 words it), B2.4 (`vault-auth`, one sentence more), B3.4 (one sentence, as SCR-064 words it)
- Accepted requests changed: SCR-070 (decision 11, test 10), SCR-064 (decisions 1 and 3), SCR-062 (change 5), SCR-060 (decision 5, one sentence), SCR-071 (decision 1, one sentence)
- Protected parts touched: none in B0.9 by the recommendation: a count of starts is no part of the cryptographic design in B6.1 to B6.8, and no parameter of OPAQUE changes. Options E and F would touch it. **It touches a ruling of 2026-12-29:** the wait is counted for each device and not for each account (SCR-062, change 5; SCR-060, decision 5). The ruling stays; a second limit comes on top, and section 3 says when it brings back a part of what the ruling avoided. No invariant changes
- Human review needed: the CTO's. The CEO's: none, because no money, no account and no approval to carry real mail is touched. The cryptographer's review of B6.9 stays owed before real mail
- Sources: the Fable 5.2 review on pull request 218 (head `d4015f81`); card T22d6 at `b05b48b2`; `crates/inkfold-authsvc/src/login.rs`, `opaque.rs` and `database/enrolment.rs`, and `spec/auth.sql`, on `main` at `b0ea2104`; B2.1, B2.4, B5.7; SCR-007, 045, 060, 061, 062, 064, 070, 071, 082; RFC 9807 in `vectors/third-party/opaque/rfc9807.txt`
- Line numbers: `main` at `b0ea2104`. `070:182` is line 182 of `scr/070-invites-and-enrolment.md`, and so on

*Measured by the reviewer*: in the review named above. *Run*: by the author, in throwaway tests or a throwaway script that are in no branch. *Read*, *worked out* and *judgment* are what they say. Numbers marked **proposed** are for the CTO.

## Summary

`vault-auth` is a process of its own so that a taken-over `vault-core` cannot try passwords faster than `vault-auth` allows. That does not hold today. There are three ways around the wait: two found by the review, and a third, found while writing this, that needs only the frames of SCR-064. This request proposes one more limit inside `vault-auth`: a **budget of password tries for each account, which only time gives back**. It closes all three, and changes no frame, no table and no contract file.

## 1. The problem

### What a guess is

`LoginStart`, `PasswordStart` and `RegisterStart` all evaluate the same secret function on a password that the asker chooses. The key of that function comes from the login secret and the account id (*read*: `opaque.rs` gives `account.0` as the user id; RFC 9807, lines 862 to 868 and 1331 to 1337). It does not depend on the device or on the stored record. So:

- one answer to any of the three tests one password, offline, against any `LoginAnswer` of that account that the asker has kept;
- **this stays true after the record was replaced:** the old `LoginAnswer` still tests the old password (*run*);
- it is true before the record exists: a start with `first` can be kept and tested once the member has enrolled (*run*).

`vault-core` sees every `LoginAnswer`, so what holds it back is only how many starts `vault-auth` answers. With the wait, one device gets 13 starts in the first hour, 105 on the first day and 96 on each later one (`082:111`; *run* again).

### Path (a): a new `Recover` after each `RegisterStart`

1. `RegisterStart` for the account, with a guess. It is answered, and the account's wait begins.
2. `Recover` for the account, with a new device id, any well-formed upload and a new `body`. `vault-auth` stores it and sets the wait back.
3. Again from 1.

*Measured by the reviewer:* 200 pairs in 1.85 s, debug build, no `Wait`. The record is replaced and all tokens end, so the member notices.

### Path (b): a new device for each guess

1. `AddDevice` for the account, with a new device id and any key. `vault-auth` checks no proof.
2. `LoginStart` on that device, with a guess. The wait belongs to the device, so the first start is free.
3. Again from 1.

*Measured by the reviewer:* 200 in 1.48 s, debug build, no `Wait`. Nothing is replaced and no token ends: this is the quiet one.

### Path (c): a known password ends every wait (the author's finding, not in the review)

A successful login sets the wait of its device back. Whoever can store a record can store one for a password that he knows, and then succeed whenever he likes.

1. Make the account's password a known one. Either **`Recover`**, or **`PasswordStart` and `PasswordFinish` with an access token from a login of the member.** `vault-core` passes the text of every token on (`064:62`), so it holds one after each login.
2. One start with a guess, tested against an old `LoginAnswer`.
3. A second later, a login with the known password. It succeeds, and the wait is set back.
4. Again from 2.

*Run* on `b05b48b2`, once each, over the socket, with the slow password function left out and a clock moved by the test: 200 guesses in 200 s of that clock, no `Wait`, for both ways of step 1. In the run with `Recover`, the test used only what `vault-core` has, and picked the one right guess out of the 200. So about one guess a second for each device, and `AddDevice` gives more devices.

**The second way needs no frame of SCR-070.** It is open as soon as T22d4 connects a caller, and closing (a) and (b) alone leaves it open. The member keeps his tokens, and notices only when his password is refused.

### Which sentences are wrong or incomplete

| Text | What is wrong |
|---|---|
| `070:182`: "*Cost:* whoever has taken over `vault-core` has the guesses of one device more for each account." | **Wrong** by (a), (b) and (c). It holds only while `vault-core` keeps the rules that it would break |
| `070:182`: "It counts in a wait of its own for each account, with the same steps, which `Recover` and `Enrol` set back." | The set-back is path (a) |
| `064:22`: "It cannot end a wait of the backoff, because `vault-auth` measures that by itself (decision 3); but it checks the proofs, so it can use the guesses of every registered device of a member." | **The first half is wrong** by (c), the second incomplete by (b): it can also register devices |
| `062:86`: "A successful login sets n of its own device to 0 and of no other" | True, and the cause of (c). The known costs under it (`062:91` to `062:97`) do not name a `vault-core` that was taken over |
| `071:27`: "A link, however many are made, gives no try." | True for a caller of the link. Not for `vault-core`, by (b) |
| `spec/SPEC.md:273`, B2.4: "**`vault-auth`:** guessing → OPAQUE, backoff, Argon2id. It holds the device CA key: a vault compromise can mint certificates, but INV-4 still demands device proof keys." | Incomplete: it does not say against whom the backoff holds. (SCR-062, change 6, replaces the second sentence) |
| `spec/SPEC.md:731`, B5.7: "1 s × 2ⁿ per account, capped at 15 minutes and never permanent." | Changed to "per device" by SCR-062. Neither form says what a taken-over `vault-core` gets |

**B2.1 has no row for a taken-over `vault-core`** (*read*). The nearest are A4, "Thief of the vault host or its disks": "everything stored is ciphertext or wrapped", and A9, "Curious or malicious admin", with the residual "with host root: availability, and routing new mail to a successor (audited); never past mail (E-13)". For the process alone there is only B2.4: "elevation through authorisation bugs → a central table". The promise that this request repairs stands in SCR-064, decision 1.

### What is at stake, and what is not

- **The text of the member's password,** which he may use elsewhere. It opens no mail: "No key is wrapped under the password" (SCR-007, `007:212`).
- **Not the login itself.** With `Recover` a taken-over `vault-core` can set a password of its own without guessing any. No limit on guesses changes that, and this request does not claim to.

## 2. The options

"Closed" means that no more guesses come this way than the option's limit allows.

| | (a) | (b) | (c) | Stored | `auth.sql`, `contracts.lock` |
|---|---|---|---|---|---|
| **A.** A budget for each account that only time gives back, on top of the wait for each device | closed | closed | closed | memory | no |
| **B.** The present wait, counted for the account, with its set-back at a success | closed only if `Recover` no longer sets it back | closed | **open** | memory | no |
| **C.** A limit on devices for each account, and on how often one is added | open | slowed, not closed | open; fewer devices | count: `auth.db`; how often: a new column, or memory | only with a column |
| **D.** `Recover` and `Enrol` do not set the wait back | closed | open | open | nothing | no |
| **E.** `vault-auth` checks a proof for `Recover` and `AddDevice` | closed | closed | open through `PasswordFinish` | new fields; perhaps the AIK | with the AIK, yes |
| **F.** A new key of the password function for each record | closed | open | closed | an id in `credential` | **yes** |
| **G.** Accept, and correct the sentences | open | open | open | nothing | no |

### A. A budget for each account

Every answered start of the account takes one from the budget: `LoginStart` of any of its devices, `PasswordStart`, `RegisterStart`. Time alone gives back. An empty budget answers `Wait`.

- *Honest members:* nothing until the budget is empty. The numbers are in section 3.
- *A taken-over `vault-core`:* the budget and no more, however it asks.
- *Somebody else:* he can only take from the budget what his own wait lets him start. A stranger can do nothing: a counted start needs the key of a registered device, of an invite or of a recovery, and an honest `vault-core` checks that. Whoever knows an invite's secret can empty the budget before the account has a record; he could use up the invite itself as well. A thief with several of the member's devices can empty it (section 3).
- *Stored:* a number and a time for each account in use, in memory. A restart fills every budget. Keeping it in `auth.db` would survive a restart; it costs a column, a write to disk for each start, and a clock that does not end with the process. Not proposed.

### B. One wait for the whole account

This is the text of B5.7 before SCR-062. As it stands a success sets it back, so (c) stays open: *a taken-over `vault-core`* gets about one guess a second for each account.

- *Honest members:* one device with a wrong password makes all the others wait, up to 15 minutes.

- *Somebody else:* the ruling against it holds: "Counted for the account, that thief could take every free start and keep the member from logging in" (`062:89`). One stolen device is enough.
- Without any set-back it closes all three, but then a member who logs in often waits 15 minutes for every login, for ever.

### C. A limit on devices

`vault-auth` can count the rows of `device_key`. That number does not mean what it seems to:

- "The rows of a revoked device stay" (`062:42`), and `vault-auth` does not learn of a revocation. Each recovery and each link adds a row, and so does each remembered browser (`082:146`). So the 16 of SCR-071 cannot be used: a limit on rows is a limit for the life of the account, and a member who reaches it can never add a device again, not even by a recovery.
- The table has no time, so "how often" needs a column or a count in memory.
- *A taken-over `vault-core`:* one free guess for each device that the limit allows, and through (c) one a second on each.
- *Somebody else* gains nothing: adding needs an approval by the member's device.

### D. No set-back by `Recover` and `Enrol`

The smallest change of all. *Honest members:* a second recovery soon after the first may wait up to 15 minutes. *A taken-over `vault-core`* keeps (b) and (c). *Somebody else* gains nothing: only the holder of the invite or of the words can start, and no login shares that wait. It closes (a) alone. **"Only a proof that `vault-auth` can check sets it back"** is option E for this one frame.

### E. A proof that `vault-auth` checks itself

**`Recover`.** Is the body signed by the recovery key that `auth.db` holds? Exactly this is true (*read*):

- `/recovery/device` carries a proof signed by the key `recovery/sig` (`071:96`), whose public half is `recovery_key.pubkey` in `auth.db`. The proof covers the method, the address, a nonce, a `jti`, a time and `bh`, the SHA-256 of the body (SCR-045). So the signature covers the hash of the body, and the hash covers `deviceId`, `devicePublicKey` and `registrationUpload`.
- **The frame `Recover` carries that hash and not the proof** (`070:178`). Today `vault-auth` can check nothing.
- **With the proof in the frame it still could not see that `device`, `pubkey` and `upload` are those of the body.** One real recovery would give `vault-core` a signature under which it sends an upload of its own. `vault-auth` needs the whole body (up to 32,768 bytes, `071:113`; a request has at most 293 today), or a second signature by the same key over these three fields alone. The second is a new signed object: a label in B6.2, a change in the client, and the cryptographer.
- The nonce and the `jti` cache live in `vault-core`, so `vault-auth` could not see that a proof is fresh. That does little harm: the latest recovery again changes nothing, and an older one is refused because its device row is still there.

**`Enrol`.** Signed by the invite's key, which `system.db` holds and `vault-core` writes. `vault-auth` has nothing to check it against.

**`AddDevice`.** `auth.db` has the public key of the approving device, and could see that an access token comes from a login. The token proves nothing here, because `vault-core` passes its text on. The device's signature would do, over the new id and key; the proof of `/link/approve` covers them only through the hash of a body of up to 16,384 bytes. The approval is signed by the AIK (`071:65`), which `auth.db` does not hold.

- *Honest members:* nothing, once the apps send it.
- *A taken-over `vault-core`:* (c) stays through `PasswordFinish`, unless that gets a signature too.
- *Somebody else* gains nothing.
- **It gives what no limit gives: `vault-core` could no longer replace a record or add a device by itself.** It also ends the sentence that `vault-auth` "does not check a proof" (`064:19`). That is worth a request of its own (O3).

### F. A new key for each record

`vault-auth` would give the password function a fresh id at each `RegisterStart` and `PasswordStart`, instead of the account id, and store it with the record. A start for a *new* record would then say nothing about the old password, nor could one be made ahead of a record (*worked out, not run*).

- It closes (a) and (c) at the root, and not (b): there the old record is still in place.
- It changes `spec/auth.sql`, the user id of SCR-062 and three frames, because the finish has to name the start that it belongs to. It is a choice of OPAQUE parameters, so it is the cryptographer's (B6.9).
- *Honest members:* a start that is lost at a restart is made again. *Somebody else* gains nothing.

### G. Accept the cost

*Honest members* wait no longer than today, and lose the protection of their password against the process that serves them. *Somebody else* gains nothing. For *a taken-over `vault-core`* "no more guesses than the wait allows" becomes "as many as the disk allows": the reviewer gives about 9 million a day for (a). The separate process would then protect the stored records and the tokens, and no longer the password against guessing. A common password falls quickly at that rate (*judgment*).

## 3. Recommendation

**Option A, in place of the present wait of `RegisterStart`.** *Judgment*, high confidence that it closes the three paths, medium for the numbers.

> `vault-auth` keeps for each account a budget of 22 starts. Each `LoginStart`, `PasswordStart` and `RegisterStart` that is answered takes one. One comes back every 450 s until there are 22 again. Nothing else gives any back: no login, no new password, no enrolment and no recovery.

The wait for each device stays word for word, with its set-back. `RegisterStart` loses its own wait, which path (a) empties of meaning and which the budget replaces.

**Why this one**

1. Of the options as listed it is the only one that closes all three alone, because it gives nothing back for an event that `vault-core` can cause.
2. No frame, no code of an answer, no table and no contract file changes: `Wait` is an answer of all three questions already, and 450 fits its range.
3. It takes code away: the second `Logins` of T22d6, its two fields and the set-back in `Enrol` and `Recover`. With them goes the map that grows by one entry for each invented account id (the review, should-fix 2). A budget that is full again needs no entry.

**The numbers (proposed, for the CTO).** They are what two devices get from the present wait: 2 × 11 starts, the 11 being those before the wait reaches 900 s for good (at 0, 1, 3 … 1,023 s), and 2 for each 900 s. That is the level that SCR-070 accepted for a member with one device: his device, and "one device more".

| *Run*; the two middle rows *worked out* from the first | First day | Each later day |
|---|---|---|
| One device under the present wait | 105 | 96 |
| Accepted in `070:182`, member with one device | 210 | 192 |
| Accepted in `064:22` and `070:182`, member with 16 devices | 1,785 | 1,632 |
| **Budget 22, one back each 450 s** | **213** | **192** |

**What it costs honest members.** A login takes one start, a new password two (`060`, decision 5: a login first), a recovery one and its first login another. Nobody waits before the 23rd start in a short time, and then at most 450 s.

**What a thief can do with it.** This is where the ruling for "per device" matters:

| Devices of the member in a thief's hands, each trying as fast as its own wait allows, for seven days (*run*; the member himself does not log in) | Lowest budget | Thief's starts refused |
|---|---|---|
| 1 | 13 | none |
| 2 | 2 | none |
| 3 | 0 | yes: he can keep it empty |

- **One stolen device cannot keep the member out, if the thief does not know the password.** That is the case for which the ruling was made.
- *With the password too* he succeeds at each login, his device never waits, and he can empty the budget with one device (*worked out*). He can then also set a new password and revoke the member's devices, so the budget gives him little that he does not have.
- **From two on it gets tight, and with three the thief can keep the budget empty.** New logins and new passwords of the member then wait, for as long as the thief goes on. His tokens live on, and with one of them he revokes the stolen devices: `Device/revoke` asks for no fresh login (*read*: `061:493` names no such condition, as it does for `wrappedArks` at `061:468`). An honest `vault-core` then refuses their starts, before it asks `vault-auth` (`060:374`: the proof, which refuses a revoked device, comes before the rate limit), and the budget fills. If he has no live token, an administrator can revoke them. A recovery has to win a start against the thief.
- *The other end of the scale:* 187 starts and one back each 53 s, which is 17 waits. Then even 16 stolen devices do not empty it (*run*: the lowest is 30), and a taken-over `vault-core` gets 1,817 on the first day and 1,630 on each later one.

**What is not restored, honestly**

- **A restart of `vault-auth` fills every budget,** as it ends every wait today (`062:95`). Whoever could make `vault-auth` end again and again would have 22 guesses each time. No way for `vault-core` to do that was looked for, and none is known to the author.
- The limit is 192 a day and not 96. For a member with one device that is double the wait of his device; it is what SCR-070 accepted.
- `vault-core` can use up the budget and so keep every member from logging in. It can refuse service anyway.
- Nothing here holds against whoever can read `auth.db` and the login secret, root on the vault's host first of all.

**What would change it.** The cryptographer, who may want F. A decision for form B of SCR-082, where a password opens mail: then 192 a day is too many, and E and F come before it. A pilot in which honest members meet the `Wait`. A CTO who holds the lock-out by three stolen devices for worse than 1,630 guesses a day: then the numbers of the other end.

## 4. The changes

### Change 1: SCR-070, decision 11 (`070:182`)

- **Now:** "**`RegisterStart` evaluates the password function, so it is a guess** (SCR-062, change 5: "Each such start is one guess at the password"). It counts in a wait of its own for each account, with the same steps, which `Recover` and `Enrol` set back. It never delays a login. *Cost:* whoever has taken over `vault-core` has the guesses of one device more for each account."
- **Proposed:** "**`RegisterStart` evaluates the password function, so it is a guess** (SCR-062, change 5: "Each such start is one guess at the password"). It counts in the budget of the account (SCR-103), also for an account without a record, and has no wait beside it. `Recover` and `Enrol` give nothing back. It can delay a login only when the budget is empty. *Cost:* whoever has taken over `vault-core` has the budget of every account, and no more until `vault-auth` restarts."

### Change 2: SCR-070, test 10 (`070:225`)

- **Now:** "`RegisterStart` twice in a row waits; a login of the account's device does not."
- **Proposed:** "`RegisterStart` 22 times in a row is answered and the 23rd waits; a login of the account's device then waits too, and one of another account does not."

Test 6 (`070:221`) stays: "no wait has moved" now means the budget.

- **Why:** path (a), and one rule for all three questions.
- **Invariants and tests:** none changes; T22d7, tests 1, 2, 4, 5 and 7.

### Change 3: SCR-064, decision 1 (`064:22`)

- **Now:** "It cannot end a wait of the backoff, because `vault-auth` measures that by itself (decision 3); but it checks the proofs, so it can use the guesses of every registered device of a member."
- **Proposed:** "It can get around the wait of a device: it can name new devices, and it can store a password that it knows and log in with it. What it cannot get around is the budget of the account, which `vault-auth` keeps by itself and only time gives back (SCR-103)."
- **Why:** paths (b) and (c). The sentence promises what does not hold.
- **Invariants and tests:** none changes; T22d7, test 1.

### Change 4: SCR-064, decision 3 (`064:64`), and B3.4 as SCR-064, change 4, words it (`064:141`)

- **`064:64`, added at the end:** "Both also take one from the budget of the account (SCR-103). If both limits refuse, `Wait` carries the longer time. A start that is refused or malformed counts in neither."
- **`064:64`, now:** "The member's other devices do not wait." **Proposed:** "The member's other devices do not wait for this one, unless the budget of the account is empty."
- **`064:141`, now:** "A `LoginStart` counts in the backoff of the device it names, and a `PasswordStart` in that of the device whose token it carries." **Proposed, added after it:** "These two and `RegisterStart` also take one from the budget of the account, which only time gives back."
- **Why:** the text of the contract has to name both limits, and which time `Wait` carries.
- **Invariants and tests:** none changes; T22d7, tests 2, 3 and 5.

### Change 5: B5.7, "Rate limiting", as SCR-062, change 5, words it (`062:86`)

- **Now:** "… A successful login sets n of its own device to 0 and of no other; a finished change sets no n back. A device has at most 32 live access tokens; …"
- **Proposed:** between these two sentences: "Beside it `vault-auth` keeps for each account a budget of 22 starts, in memory. Each login, password change, enrolment and recovery that is started takes one; one comes back every 450 s, up to 22; nothing else gives any back. When it is empty, a start waits for the next one."
- **`062:91`, "Known cost", added:** "Whoever has taken over `vault-core` has the budget of every account: 22 guesses and one more each 450 s. A thief with three or more devices of the member, or with one and the password, can keep the budget empty until they are revoked."
- **Why:** section 3.
- **Invariants and tests:** none changes; T22d7, tests 1 to 4 and 6.

### Change 6: B2.4, `vault-auth` (`spec/SPEC.md:273`)

- **Now:** "guessing → OPAQUE, backoff, Argon2id."
- **Proposed:** "guessing → OPAQUE, backoff for each device, a budget for each account, Argon2id. A `vault-core` that was taken over can get around the backoff and not around the budget; it can also set a new password for a member without guessing any." The rest stays as SCR-062, change 6, has it.
- **Why:** the threat model says against whom the limit holds, and what it does not stop.
- **Invariants and tests:** none; T22d7, test 1.

### Change 7: two sentences that become incomplete

- **SCR-060, decision 5 (`060:388`), now:** "a thief with one device has no more guesses, and cannot make the member's other devices wait." **Added:** "With three or more, or with one and the password, he can, until they are revoked (SCR-103)."
- **SCR-071, decision 1 (`071:27`), now:** "A link, however many are made, gives no try." **Added:** "Against a `vault-core` that was taken over, the budget of the account holds, and not this rule (SCR-103)."
- **Why:** both are true against an honest `vault-core` only, or up to a number of devices.
- **Invariants and tests:** none changes; T22d7, test 6.

**INV-4 does not change.** Its new words, "change nothing but the wait before the next try" (`070:229`), cover the budget. **`spec/auth.sql`, `contracts.lock` and the frames do not change.**

### Cards

| Card | What changes |
|---|---|
| **T22d7**, new, S, 🔴 (number **proposed**) | The follow-up of T22d6, in `crates/inkfold-authsvc/src/login.rs` and `crates/vault-auth/src/guesses.rs` and `answers.rs`: the budget; the wait of `RegisterStart` and its set-back go. **Condition: merged before T37e, and before T22d4 connects a caller,** because (c) needs only the frames of SCR-064 |
| T22d6 | It merges as it is. **T22d7 supersedes one deliverable and its test in the card** (`plan/tasks/T22.md:822`): "A wait of its own for `RegisterStart`, for each account: the steps of B5.7, set back by `Enrol` and `Recover`, and no login ever waits for it". In "What stays open" of `plan/status/T22d6.md` (on its branch) the first point, the two ways to a guess, and the third, the entries for any 16 bytes, close with T22d7. The second, an `Enrol` between the look at the record and the password function, stays |
| T22d3 | Merged. Its code for a start during a finish stays; the budget needs none, because nothing sets it back |
| T37d | Nothing: it asks none of these questions |
| T37e | Nothing in its code: `Wait` is an answer that it handles already. It waits for T22d7, and its test 10 of SCR-070 is the new one. T37f and T37g follow it |
| The card for the frames of SCR-082 | O2 |

### Tests that T22d7 must carry

1. The three paths of section 1, each as an attack over the socket: 22 starts are answered, the 23rd gets `Wait`. For (c), both ways of its step 1, with a login that succeeds between the guesses.
2. Starts of all three kinds and of several devices share one budget. Another account has its own.
3. After 449 s nothing has come back, after 450 s one, after 9,900 s 22 and not more. The clock is `vault-auth`'s own; a wall clock that jumps changes nothing.
4. No login, new password, `Enrol`, `Recover` or repeat of them gives any back.
5. A refused start, a malformed one, `Refused` 7 and `Refused` 9 take nothing. If both limits refuse, the longer time is answered.
6. One device that tries as fast as its wait allows for seven days: another device of the account that logs in once an hour is always answered.
7. A start with `first` for an account without a record counts, and the account has that much less after its enrolment.
8. Invented account ids: an entry whose budget is full again is gone.
9. The tests of the wait for each device stay as they are. The tests of T22d6 about the account's own wait (its steps, its set-back, a start while the record is stored) describe what goes; they have to say what holds then. **If one is renamed, the gate `test-deletion` wants its name in an SCR:** the builder names it there first.

## 5. What is not solved

- **A taken-over `vault-core` can replace a member's record and add devices by itself.** Only E changes that.
- A restart fills the budgets. `inkfoldmail-admin unlock` (B5.7) is not built; its request has to say whether it fills one, and it must then be checked in `vault-auth` and not in `vault-core`.
- The numbers are worked out from accepted ones and were tried on no real member.
- **For the CEO there is nothing to decide here:** no money, no account and no approval to carry real mail is touched. That approval stays his.

## Open questions, for the CTO

| | Question | Recommendation |
|---|---|---|
| O1 | The numbers: 22 and 450 s, or nearer to 187 and 53 s? | 22 and 450 s. *Medium* |
| O2 | The web logins of SCR-082: whoever knows a login name can start one, so in the same budget a stranger would take up to 96 starts a day from it, and "A stranger can never make an installed app wait" (`082:110`) would no longer hold by itself | A second budget with the same rule, for web logins only, laid down by the card that makes those frames. A taken-over `vault-core` then has both. *Medium* |
| O3 | A signature that `vault-auth` checks for `Recover`, `AddDevice` and `PasswordFinish` (option E) | A request of its own, before real mail, put before the cryptographer together with F. Not a condition for T37e. *Medium* |
| O4 | Is T22d7 a condition for T22d4 too? | Yes. It is small, and (c) is open from there on. *High* |

## Not checked

- In the run of (c) with `PasswordFinish` the test compared with a record that `vault-core` does not have; only the run with `Recover` used what `vault-core` has and no more. The comparison is the same (*worked out*).
- Path (c) and the guess ahead of a record were run once each in a debug build, on macOS, and the tests were removed. The rates of (a) and (b) are the reviewer's and were not run again. No rate in a release build is known.
- The budget itself was not built. Its figures come from a script that models it.
- Options E and F were worked out from the texts and not tried.
- Whether something that `vault-core` sends can end the process `vault-auth` was not examined.
- **Not reviewed by a cryptographer.**
