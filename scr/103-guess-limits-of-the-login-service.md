# SCR-103: The guess limits of the login service, when `vault-core` is taken over

- Status: **accepted by the CTO under the CEO's delegation**, 2026-12-30, after reading the text whole and after an independent Fable 5.2 check and its delta check (pull request 224). Not reviewed by a cryptographer. `spec/SPEC.md` and the other accepted requests are not edited here
- Date: 2026-12-30
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.7 ("Rate limiting", as SCR-062 words it), B2.4 (`vault-auth`, one sentence more), B3.4 (of SCR-051; one sentence, as SCR-064 words it)
- Accepted requests changed: SCR-070 (decision 11, test 10), SCR-064 (decisions 1 and 3), SCR-062 (change 5), SCR-060 (decision 5, one sentence), SCR-071 (decision 1, one sentence). **Changed later, by its own card: SCR-082, 1.5** (`082:110` and `082:111`), when its frames are made; the rule of section 3 is in force for them from now on
- Protected parts touched: none in B0.9 by the recommendation: a count of starts is no part of the cryptographic design in B6.1 to B6.8, and no parameter of OPAQUE changes. Options E and F would touch it. **It touches a ruling of 2026-12-29:** the wait is counted for each device and not for each account (SCR-062, change 5; SCR-060, decision 5). The ruling stays; a second limit comes on top, and section 3 says when it brings back a part of what the ruling avoided. No invariant changes
- Human review needed: the CTO's. The CEO's: none, because no money, no account and no approval to carry real mail is touched. The review of B6.9 is done by Fable 5.2 (CEO, 2026-12-30); no human cryptographer has reviewed this. His words, as the CTO gave them for this text: "I dont want paid cryptographer's review. Fable should do it thoroughly." The check on pull request 224 is a check of this request and not that review
- Sources: the Fable 5.2 review on pull request 218 (head `d4015f81`); card T22d6 at `b05b48b2`; `crates/inkfold-authsvc/src/login.rs`, `opaque.rs` and `database/enrolment.rs`, and `spec/auth.sql`, on `main` at `b0ea2104`; B2.1, B2.4, B5.7; SCR-007, 045, 060, 061, 062, 064, 070, 071, 082; RFC 9807 in `vectors/third-party/opaque/rfc9807.txt`
- Line numbers: `main` at `b0ea2104`. `070:182` is line 182 of `scr/070-invites-and-enrolment.md`, and so on

*Measured by the reviewer*: in the review named above. *Run*: by the author, in throwaway tests or a throwaway script that are in no branch. *Read*, *worked out* and *judgment* are what they say. *Decided by the CTO*: on 2026-12-30, not reviewed by a cryptographer.

## Summary

`vault-auth` is a process of its own so that a taken-over `vault-core` cannot try passwords faster than `vault-auth` allows. That does not hold today. There are three ways around the wait: two found by the review, and a third, found while writing this, that needs only the frames of SCR-064. This request proposes one more limit inside `vault-auth`: a **budget of password tries for each account**. While the process runs, only time gives a try back; each start of the process begins with a full budget. It closes all three ways, and changes no frame, no table and no contract file.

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

*Run* on `b05b48b2`, once each, over the socket, with the slow password function left out and a clock moved by the test: 200 guesses in 200 s of that clock, no `Wait`, for both ways of step 1. In the run with `Recover`, the test used only what `vault-core` has, and picked the one right guess out of the 200. So **at least** one guess a second for each device, and `AddDevice` gives more devices. The path can be faster than that (*worked out, not run*); each try still evaluates the function once, so the budget holds it all the same.

**The second way needs no frame of SCR-070.** So closing (a) and (b) alone leaves it open. What an attacker needs for it is a running `vault-auth` that holds a real member's record; an honest caller gives him nothing. The member keeps his tokens, and notices only when his password is refused.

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
| **A.** A budget for each account that fills with time and at a start of the process, on top of the wait for each device | closed | closed | closed | memory | no |
| **B.** The present wait, counted for the account, with its set-back at a success | closed only if `Recover` no longer sets it back | closed | **open** | memory | no |
| **C.** A limit on devices for each account, and on how often one is added | open | slowed, not closed | open; fewer devices | count: `auth.db`; how often: a new column, or memory | only with a column |
| **D.** `Recover` and `Enrol` do not set the wait back | closed | open | open | nothing | no |
| **E.** `vault-auth` checks a proof for `Recover` and `AddDevice` | closed | closed | open through `PasswordFinish` | new fields; perhaps the AIK | with the AIK, yes |
| **F.** A new key of the password function for each record | closed | open | closed | an id in `credential` | **yes** |
| **G.** Accept, and correct the sentences | open | open | open | nothing | no |

### A. A budget for each account

Every evaluation of the password function for the account takes one from the budget: today `LoginStart` of any of its devices, `PasswordStart` and `RegisterStart`. While the process runs, time alone gives back. An empty budget answers `Wait`.

- *Honest members:* nothing until the budget is empty. The numbers are in section 3.
- *A taken-over `vault-core`:* the budget at each start of the process, and what time gives back.
- *Somebody else:* he can only take from the budget what his own wait lets him start. A stranger can do nothing: a counted start needs the key of a registered device, of an invite or of a recovery, and an honest `vault-core` checks that. Whoever knows an invite's secret can empty the budget before the account has a record; he could use up the invite itself as well. A thief with several of the member's devices can empty it (section 3).
- *Stored:* a number and a time for each account in use, in memory. A restart fills every budget. Keeping it in `auth.db` would survive a restart; it costs a column or a table, and so `contracts.lock`; a write to disk for each start; and a clock that outlives the process, which can only be the host's, with rules for its jumps. *Decided by the CTO:* in memory, and full at each start of the process. (The check named a middle way, a budget that begins below 22 after a start. Not taken.)

### B. One wait for the whole account

This is the text of B5.7 before SCR-062. As it stands a success sets it back, so (c) stays open: *a taken-over `vault-core`* gets at least one guess a second for each account.

- *Honest members:* one device with a wrong password makes all the others wait, up to 15 minutes.

- *Somebody else:* the ruling against it holds: "Counted for the account, that thief could take every free start and keep the member from logging in" (`062:89`). One stolen device is enough.
- Without any set-back it closes all three, but then a member who logs in often waits 15 minutes for every login, for ever.

### C. A limit on devices

`vault-auth` can count the rows of `device_key`. That number does not mean what it seems to:

- "The rows of a revoked device stay" (`062:42`), and `vault-auth` does not learn of a revocation. Each recovery and each link adds a row, and so does each remembered browser (`082:146`). So the 16 of SCR-071 cannot be used: a limit on rows is a limit for the life of the account, and a member who reaches it can never add a device again, not even by a recovery.
- The table has no time, so "how often" needs a column or a count in memory.
- *A taken-over `vault-core`:* one free guess for each device that the limit allows, and through (c) at least one a second on each.
- *Somebody else* gains nothing: adding needs an approval by the member's device.

### D. No set-back by `Recover` and `Enrol`

The smallest change of all. *Honest members:* a second recovery soon after the first may wait up to 15 minutes. *A taken-over `vault-core`* keeps (b) and (c). *Somebody else* gains nothing: only the holder of the invite or of the words can start, and no login shares that wait. It closes (a) alone. **"Only a proof that `vault-auth` can check sets it back"** is option E for this one frame.

### E. A proof that `vault-auth` checks itself

**`Recover`.** Is the body signed by the recovery key that `auth.db` holds? Exactly this is true (*read*):

- `/recovery/device` carries a proof signed by the key `recovery/sig` (`071:96`), whose public half is `recovery_key.pubkey` in `auth.db`. The proof covers the method, the address, a nonce, a `jti`, a time and `bh`, the SHA-256 of the body (SCR-045). So the signature covers the hash of the body, and the hash covers `deviceId`, `devicePublicKey` and `registrationUpload`.
- **The frame `Recover` carries that hash and not the proof** (`070:178`). Today `vault-auth` can check nothing.
- **With the proof in the frame it still could not see that `device`, `pubkey` and `upload` are those of the body.** One real recovery would give `vault-core` a signature under which it sends an upload of its own. `vault-auth` needs the whole body (up to 32,768 bytes, `071:113`; a request has at most 293 today), or a second signature by the same key over these three fields alone. The second is a new signed object: a label in B6.2, a change in the client, and the review of B6.9 by Fable 5.2 (CEO, 2026-12-30).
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
- It changes `spec/auth.sql`, the user id of SCR-062 and three frames, because the finish has to name the start that it belongs to. It is a choice of OPAQUE parameters, so it belongs to the review of B6.9, which is done by Fable 5.2 (CEO, 2026-12-30).
- *Honest members:* a start that is lost at a restart is made again. *Somebody else* gains nothing.

### G. Accept the cost

*Honest members* wait no longer than today, and lose the protection of their password against the process that serves them. *Somebody else* gains nothing. For *a taken-over `vault-core`* "no more guesses than the wait allows" becomes "as many as the disk allows": the reviewer gives about 9 million a day for (a). The separate process would then protect the stored records and the tokens, and no longer the password against guessing. A common password falls quickly at that rate (*judgment*).

## 3. Recommendation

**Option A, in place of the present wait of `RegisterStart`.** *Judgment*, high confidence that it closes the three paths, medium for the numbers. *Decided by the CTO, 2026-12-30:* this option, 22 and 450 s, in memory. Not reviewed by a cryptographer.

> Every evaluation of the password function for an account takes one from a budget of that account, whichever question asks for it. A budget has 22. One comes back every 450 s, up to 22. While the process runs, nothing else gives any back: no login, no new password, no enrolment and no recovery. At each start of the process every budget begins at 22.

**So the bound is 22 at each start of the process, and one each 450 s.** The rule names the function and not the questions, so that a frame made later falls under it. That holds for the web frames of SCR-082 from now on: they answer for the same account with the same function (`082:122`).

The wait for each device keeps its steps and its set-back; new is only that its count is forgotten after a long rest (below). `RegisterStart` loses its own wait, which path (a) empties of meaning and which the budget replaces.

**The maps in memory are bounded.** *Decided by the CTO, 2026-12-30.* An entry of the budget goes when that budget is full again. An entry of the wait for a device goes 9,900 s after the last start of that device, and what else is kept for that device goes with it. Each map also has a ceiling; at the ceiling a device or an account without an entry gets `Wait`, and no entry is thrown out early.

- *Why not as soon as the wait is over:* the entry holds the count of the starts. Without it every wait would be 1 s, and the wait would never double.
- *Why 9,900 s:* it is the time in which an empty budget fills, 22 × 450 s. A thief gains nothing by resting that long to lose his count: however many starts he makes before the rest, he has fewer than one for each 900 s, which he gets without resting (*computed*). **The 9,900 s must not be lowered without doing this sum again:** a rest shorter than 8,877 s would pay (the check's figure).
- *The ceilings.* The least are 4,000 for the devices, which is 250 accounts with 16 devices each, and 314 for the budgets, which is 250 accounts and 64 unused invites (`070:160`) (*computed*). These are the tested size exactly, so the ceilings are set well above them: T22d7 states the bytes of an entry and chooses from that.
- *The `Wait` at a ceiling* carries the time until the next entry goes, at most 900 s. These refusals are counted apart from a member's wait, as a number only (INV-7), so that an operator can tell a full map from a member who waits.
- **The cost, plainly:** a taken-over `vault-core` can hold both maps full. Then no new login is answered for anybody, but for a device and an account that have an entry already, for as long as it goes on. Tokens and refreshes continue. It can refuse every login anyway.

**Why this one**

1. Of the options as listed it is the only one that closes all three alone, because while the process runs it gives nothing back for an event that `vault-core` can cause.
2. No frame, no code of an answer, no table and no contract file changes: `Wait` is an answer of all three questions already, and 450 fits its range.
3. It takes code away: the second `Logins` of T22d6, its two fields and the set-back in `Enrol` and `Recover`. With them goes the map that grows by one entry for each invented account id (the review of 218, should-fix 2). The map of the waits for each device grows in the same way, by `AddDevice` with invented ids, and is bounded as above.

**The numbers** (*decided by the CTO*). They are what two devices get from the present wait: 2 × 11 starts, the 11 being those before the wait reaches 900 s for good (at 0, 1, 3 … 1,023 s), and 2 for each 900 s. That is the level that SCR-070 accepted for a member with one device: his device, and "one device more". Three limits on that comparison: it is for each start of the process; before an account has a record SCR-070 accepted one wait, 105 and 96, and the budget gives about double; and it is without the second budget for web logins.

| *Run*; the two middle rows *worked out* from the first | First day | Each later day |
|---|---|---|
| One device under the present wait | 105 | 96 |
| Accepted in `070:182`, member with one device | 210 | 192 |
| Accepted in `064:22` and `070:182`, member with 16 devices | 1,785 | 1,632 |
| **Budget 22, one back each 450 s** | **213** | **192** |
| With a second budget of the same size for web logins (O2), *computed* as 2 × | 426 | 384 |

**"First day" is the first day of the account id, not of the member.** The count runs from the first use of an id, and `vault-core` names the id. A taken-over one can collect answers for an id, 22 and then 192 a day, for as long as it likes before a member enrols under it, and test them afterwards. The old wait had the same gap, at 96 a day.

**What it costs honest members.** A login takes one start, a new password two (`060`, decision 5: a login first), a recovery one and its first login another. Nobody waits before the 23rd start in a short time, and then at most 450 s.

**What a thief can do with it.** This is where the ruling for "per device" matters:

| Devices of the member in a thief's hands, each trying as fast as its own wait allows, for seven days (*run*; the member himself does not log in, on that device or another) | Lowest budget | Thief's starts refused |
|---|---|---|
| 1 | 13 | none |
| 2 | 2 | none |
| 3 | 0 | yes: he can keep it empty |

- **One stolen device cannot keep the member out, if the thief does not know the password.** That is the case for which the ruling was made. If the member goes on logging in on that same device, each login gives the thief quick starts again (`062:94`). In the check's model, with one such login an hour, the budget touches 0, and another device that logs in once an hour never waited in seven days.
- *With the password too* he succeeds at each login, his device never waits, and he can empty the budget with one device (*worked out*). He can then also set a new password and revoke the member's devices, so the budget gives him little that he does not have.
- **From two on it gets tight, and with three the thief can keep the budget empty.** New logins and new passwords of the member then wait, for as long as the thief goes on. His tokens live on, and with one of them he revokes the stolen devices: `Device/revoke` asks for no fresh login (*read*: `061:493` names no such condition, as it does for `wrappedArks` at `061:468`). An honest `vault-core` then refuses their starts, before it asks `vault-auth` (`060:374`: the proof, which refuses a revoked device, comes before the rate limit), and the budget fills. If he has no live token, an administrator can revoke them (`071:134`; SCR-073, question B). Until then each start that comes back, one in 450 s, is a race between the thief and the member, and a recovery has to win one too.
- *The other end of the scale:* 187 starts and one back each 53 s, which is 17 waits. Then even 16 stolen devices do not empty it (*run*: the lowest is 30), and a taken-over `vault-core` gets 1,817 on the first day and 1,630 on each later one.

**What is not restored, honestly**

- **Each start of `vault-auth` fills every budget** (*decided by the CTO*, a stated cost). Whoever can make the process start again and again has 22 guesses for each account each time. What that hangs on is not settled here, and **is a condition before real mail:** what the supervisor is and how often it starts the process again; which limit of memory the process has; and O-33, what unlocks the login secret after a start, which is the CEO's. If the answer to O-33 needs a person, nobody can force starts in a loop. If it is automatic, every forced end gives 22 guesses for each account.
- **One way to force an end was found by the check: memory.** In the code of T22d6 nothing takes an entry out of the map of waits for each device, and `AddDevice` takes any account and any device id. A taken-over `vault-core` can add entries without end, and where the process has a limit of memory, the kernel ends it. T22d7 bounds every map. **How fast memory fills: not measured.**
- By reading, the check found no other way: a panic in a call is answered with code 9, a broken frame closes one connection, another UID can send no signal, and a full disk is code 9. The frame reader was not fuzzed for this.
- The limit is 192 a day and not 96, and 384 with the second budget of O2. For a member with one device that is double the wait of his device; it is what SCR-070 accepted.
- `vault-core` can use up the budget, or fill a map up to its ceiling, and so keep every member from logging in. It can refuse service anyway.
- Nothing here holds against whoever can read `auth.db` and the login secret, root on the vault's host first of all.

**What would change it.** The review of B6.9 by Fable 5.2 (CEO, 2026-12-30), which may ask for F. A decision for form B of SCR-082, where a password opens mail: then 192 a day is too many, and E and F come before it. A pilot in which honest members meet the `Wait`. A pilot in which the lock-out by three stolen devices happens: then the numbers of the other end.

## 4. The changes

### Change 1: SCR-070, decision 11 (`070:182` and `070:181`)

- **Now:** "**`RegisterStart` evaluates the password function, so it is a guess** (SCR-062, change 5: "Each such start is one guess at the password"). It counts in a wait of its own for each account, with the same steps, which `Recover` and `Enrol` set back. It never delays a login. *Cost:* whoever has taken over `vault-core` has the guesses of one device more for each account."
- **Proposed:** "**`RegisterStart` evaluates the password function, so it is a guess** (SCR-062, change 5: "Each such start is one guess at the password"). It counts in the budget of the account (SCR-103), also for an account without a record, and has no wait beside it. `Recover` and `Enrol` give nothing back. It can delay a login only when the budget is empty. *Cost:* whoever has taken over `vault-core` has the budget of every account, full at each start of `vault-auth`, and what time gives back: 22, and one each 450 s."
- **`070:181`, now:** "It is asked before the wait and before the password function, and moves neither." **Proposed:** "It is asked before the budget of the account and before the password function, and moves neither."
- **Why:** path (a), and one rule for whatever evaluates the function.
- **Invariants and tests:** none changes; T22d7, tests 1, 4, 5 and 7.

### Change 2: SCR-070, test 10 (`070:225`)

- **Now:** "`RegisterStart` twice in a row waits; a login of the account's device does not."
- **Proposed:** "`RegisterStart` 22 times in a row is answered and the 23rd waits; a login of the account's device then waits too, and one of another account does not."

Test 6 (`070:221`) stays: "no wait has moved" now means the budget.

- **Why:** path (a), and one rule for whatever evaluates the function.
- **Invariants and tests:** none changes; T22d7, tests 1, 2, 4, 5 and 7.

### Change 3: SCR-064, decision 1 (`064:22`)

- **Now:** "It cannot end a wait of the backoff, because `vault-auth` measures that by itself (decision 3); but it checks the proofs, so it can use the guesses of every registered device of a member."
- **Proposed:** "It can get around the wait of a device: it can name new devices, and it can store a password that it knows and log in with it. What it cannot get around is the budget of the account, which `vault-auth` keeps by itself: 22 at each start of `vault-auth`, and one each 450 s (SCR-103)."
- **Why:** paths (b) and (c). The sentence promises what does not hold.
- **Invariants and tests:** none changes; T22d7, test 1.

### Change 4: SCR-064, decision 3 (`064:64` and `064:73`), and B3.4 (of SCR-051) as SCR-064, change 4, words it (`064:141`)

- **`064:64`, added at the end:** "Both also take one from the budget of the account (SCR-103). If both limits refuse, `Wait` carries the longer time. A start that is refused or malformed evaluates nothing and counts in neither."
- **`064:64`, now:** "The member's other devices do not wait." **Proposed:** "The member's other devices do not wait for this one, unless the budget of the account is empty."
- **`064:141`, now:** "A `LoginStart` counts in the backoff of the device it names, and a `PasswordStart` in that of the device whose token it carries." **Proposed, added after it:** "Every evaluation of the password function for an account, by these two, by `RegisterStart` or by a question added later, takes one from the budget of the account: 22 at each start of `vault-auth`, and one back each 450 s."
- **`064:73`, now:** "and `vault-core` cannot shorten one." **Added after it:** "That is true of the clock. A `vault-core` that was taken over can get around the wait of a device in other ways, and not around the budget (SCR-103)."
- **Why:** the text of the contract has to name both limits, and which time `Wait` carries.
- **Invariants and tests:** none changes; T22d7, tests 2, 3 and 5.

### Change 5: B5.7, "Rate limiting", as SCR-062, change 5, words it (`062:86`)

- **Now:** "… A successful login sets n of its own device to 0 and of no other; a finished change sets no n back. A device has at most 32 live access tokens; …"
- **Proposed:** between these two sentences: "Beside it `vault-auth` keeps for each account a budget of 22 starts, in memory. Every evaluation of the password function for the account takes one, whichever question asks for it. One comes back every 450 s, up to 22; while the process runs nothing else gives any back, and each start of the process begins with 22. When it is empty, a start waits for the next one. n is forgotten 9,900 s after the last start of the device."
- **`062:91`, "Known cost", added:** "Whoever has taken over `vault-core` has the budget of every account: 22 guesses at each start of `vault-auth`, and one more each 450 s. A thief with three or more devices of the member, or with one and the password, can keep the budget empty until they are revoked."
- **`062:89`, now:** "counted for the device, the member's other devices never wait for it." **Proposed:** "counted for the device, the member's other devices do not wait for a thief with one device who does not know the password. From three devices on, or with one and the password, they can (SCR-103)."
- **`062:92`, now:** "A thief with several devices of the member has that many times the guesses." **Added:** "The budget of the account is the most that all of them have together (SCR-103)."
- **`062:95`, now:** "A restart of `vault-auth` forgets the waits. The memory is one entry for each registered device." **Proposed:** "A restart of `vault-auth` forgets the waits and fills every budget. The memory is one entry for each device with a start in the last 9,900 s and one for each account whose budget is not full, and each map has a ceiling (SCR-103)."
- **Why:** section 3.
- **Invariants and tests:** none changes; T22d7, tests 1 to 4, 6 and 8 to 10.

### Change 6: B2.4, `vault-auth` (`spec/SPEC.md:273`)

- **Now:** "guessing → OPAQUE, backoff, Argon2id."
- **Proposed:** "guessing → OPAQUE, backoff for each device, a budget for each account, Argon2id. A `vault-core` that was taken over can get around the backoff and not around the budget, which is full at each start of the process and fills with time; it can also set a new password for a member without guessing any." The rest stays as SCR-062, change 6, has it.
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
| [**T22d7**](../plan/tasks/T22.md), new, S, 🔴 | The follow-up of T22d6, in `crates/inkfold-authsvc/src/login.rs` and `opaque.rs`, and `crates/vault-auth/src/guesses.rs` and `answers.rs`: the budget; the bound of every map; the wait of `RegisterStart` and its set-back go. **It counts at one place, the only one in product code that calls the two functions of `opaque.rs` that evaluate.** The comments on `Logins` and `Refusal::Wait` ("The device must wait") change with it. **Condition (*decided by the CTO*): merged before T37e merges, and before any `vault-auth` runs with a real member's password** |
| T22d4 | Nothing, and it does not wait for T22d7 (*decided by the CTO*) |
| T22d6 | Merged (218). **T22d7 supersedes one deliverable and its test in the card** (`plan/tasks/T22.md:822`): "A wait of its own for `RegisterStart`, for each account: the steps of B5.7, set back by `Enrol` and `Recover`, and no login ever waits for it". In "What stays open" of `plan/status/T22d6.md` the first point, the two ways to a guess, and the third, the entries for any 16 bytes, close with T22d7. The second, an `Enrol` between the look at the record and the password function, stays |
| T22d3 | Merged. Its code for a start during a finish stays; the budget needs none, because nothing sets it back |
| T37d | Nothing: it asks none of these questions |
| T37e | Nothing in its code: `Wait` is an answer that it handles already. It merges after T22d7, and test 10 of SCR-070 is the new one. T37f and T37g follow it |
| The card for the frames of SCR-082 | A web start takes from a budget too, from now on. The card lays down the second budget, for web logins only (O2), and changes `082:110` and `082:111`: a login of the member no longer sets everything back, and the totals are 426 on the first day and 384 on each later one |

### Tests that T22d7 must carry

1. The three paths of section 1, each as an attack over the socket: 22 starts are answered, the 23rd gets `Wait`. For (c), both ways of its step 1, with a login that succeeds between the guesses.
2. Starts of all three kinds and of several devices share one budget. Another account has its own.
3. After 449 s nothing has come back, after 450 s one, after 9,900 s 22 and not more. The clock is `vault-auth`'s own; a wall clock that jumps changes nothing.
4. No login, new password, `Enrol`, `Recover` or repeat of them gives any back.
5. Whatever is refused before the function is evaluated takes nothing: a start inside a wait, a malformed one, `Refused` 7, and the `Refused` 9 for a recovery of an account without a record. If both limits refuse, the longer time is answered.
6. One device that tries as fast as its wait allows for seven days: another device of the account that logs in once an hour is always answered.
7. A start with `first` for an account without a record counts, and the account has that much less after its enrolment.
8. **Every map in the memory of `vault-auth`,** with invented account ids and with invented devices: an entry of the budget is gone when that budget is full, one of a device 9,900 s after its last start and not 1 s earlier, and nothing else of that device is left. At the ceiling a new id gets `Wait` with the time until the next entry goes, at most 900 s; that refusal is counted apart from a member's wait, as a number only; an id with an entry is served as before, and no count is lost.
9. The tests of the wait for each device stay as they are. The tests of T22d6 about the account's own wait (its steps, its set-back, a start while the record is stored) describe what goes; they have to say what holds then. The one about the set-back is `an_enrolment_and_a_recovery_set_the_wait_back_and_a_repeat_or_a_refusal_does_not`. **If one is renamed, the gate `test-deletion` wants its name in an SCR:** the builder names it there first.
10. **A test that fails when a new caller evaluates the password function without the count.**
11. A new start of the process: every budget has 22.

## 5. What is not solved

- **A taken-over `vault-core` can replace a member's record and add devices by itself.** Only E changes that.
- Each start of the process fills the budgets. **Who can cause one has to be settled before real mail:** the supervisor, a limit of memory, and O-33, which is the CEO's. `inkfoldmail-admin unlock` (B5.7) is not built; its request has to say whether it fills one, and it must then be checked in `vault-auth` and not in `vault-core`.
- The numbers are worked out from accepted ones and were tried on no real member.
- **For the CEO there is nothing to decide here:** O-33 is his already, and is only named; no money, no account and no approval to carry real mail is touched. That approval stays his.

## Decided by the CTO, 2026-12-30

Not reviewed by a cryptographer.

| | Question | Decision |
|---|---|---|
| O1 | The numbers | 22, and one back each 450 s |
| O2 | Web logins (SCR-082). Whoever knows a login name can start one, so one shared budget would let a stranger take from the apps, against "A stranger can never make an installed app wait" (`082:110`) | A budget of their own, decided in the card of those frames. The general rule is in force for them from now on. With a second budget of the same size a taken-over `vault-core` has 426 on the first day and 384 on each later one |
| O3 | A signature that `vault-auth` checks (option E) | A request of its own, owed before form B of SCR-082, and put before the review of B6.9 together with F; that review is done by Fable 5.2 (CEO, 2026-12-30). Not a condition for T37e |
| O4 | What waits for T22d7 | T37e does not merge before it, and no `vault-auth` runs with a real member's password before it. T22d4 is not gated |
| The maps | How they are bounded | A device's entry goes 9,900 s after its last start, a budget's when it is full. Each map has a ceiling, well above the least; T22d7 chooses it from the bytes of an entry. No entry is thrown out early |
| Storage | Memory or `auth.db` | Memory. A budget begins at 22 at each start of the process. The bound, 22 at each start and one each 450 s, is a stated cost; who can restart `vault-auth` is a condition before real mail |

## Not checked

- In the run of (c) with `PasswordFinish` the test compared with a record that `vault-core` does not have; only the run with `Recover` used what `vault-core` has and no more. The comparison is the same (*worked out*).
- That path (c) can be faster than one guess a second was worked out and not run.
- How fast memory can be filled was not measured, and no text sets a limit of memory for the process.
- Path (c) and the guess ahead of a record were run once each in a debug build, on macOS, and the tests were removed. The rates of (a) and (b) are the reviewer's and were not run again. No rate in a release build is known.
- The budget itself was not built. Its figures come from a script that models it, and the check computed them again.
- Options E and F were worked out from the texts and not tried.
- Whether something that `vault-core` sends can end the process `vault-auth` was read by the check and not tested.
- The size of an entry in memory was not worked out.
- **Not reviewed by a cryptographer.**

## Tests renamed by T22d7

Added on 2026-12-30 with the CTO's leave, for the gate `test-deletion`. Both are in `crates/vault-auth/src/answers/tests/enrolment.rs`.

| Old name | New name |
|---|---|
| `the_start_of_a_record_waits_for_its_account_and_no_login_does` | `the_start_of_a_record_takes_from_the_budget_of_its_account_and_so_does_a_login` |
| `an_enrolment_and_a_recovery_set_the_wait_back_and_a_repeat_or_a_refusal_does_not` | `an_enrolment_a_recovery_a_repeat_and_a_refusal_give_no_try_back` |
