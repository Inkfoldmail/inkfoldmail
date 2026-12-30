# SCR-071: Linking a further device, recovery with the words, and a device that was blocked

- Status: accepted by the CTO under the CEO's delegation on 2026-12-29, after a Fable 5.2 check and two delta reads (the last of 849fb84) and the CTO's whole read of 849fb84; for building with disposable test keys only. Not reviewed by a cryptographer. **Read with [SCR-101](101-enrolment-wire-forms.md), 2026-12-30,** which adds the wire forms
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.7 ("Recovery", and a new "Another device"), B6.2 (six labels), B6.10 (two signed objects, one sealed), B3.4; SCR-060, decision 6; SCR-061, section 10 (`Device/revoke`); SCR-064 (two frames, named in SCR-070)
- Protected parts touched: B0.9, B6.1 to B6.8 (labels, one use of HPKE). INV-4: the sentences are in SCR-070, decision 5. INV-11: no new exception (decision 6). `CLAUDE.md`, "no account-scoped code writes `system.db`": allowed by the CEO on 2026-12-29 (question C of SCR-072; his words are in SCR-070). No invariant changes otherwise
- Human review needed: the CTO's, done (see the status). **Not reviewed by a cryptographer** (B6.9). For disposable test keys only
- Sources: B5.7, B5.10, B6.2, B6.6; the CEO's directive of 2026-12-28 (R-06, R-36); SCR-007 part 1, Changes 8 to 11; SCR-060 to 064; SCR-069 and 070; T22, OP-11, OP-27 and its ruling; H34, H36 and H43; ADR-003, 009 and 017 (**proposed**); SCR-082 (accepted by the CTO on 2026-12-29, pull request 117)

*Quoted* is from the source named. *Run*: by `scr/069-device-list-bytes.py`, which has the examples of SCR-069 to 071. *Worked out*, *judgment*, *recalled* are what they say.

## Summary

"A password alone cannot unlock historical mail or enroll a trusted device. Require an existing trusted device or the member’s independently held recovery secret." (the CEO's directive of 2026-12-28, R-06: `docs/company/directives/2026-12-28-architecture-decision.md:18`). This request gives both ways their steps: a **link**, in which an app that is already in hands the account key to a new one, and a **recovery** with the 24 words. It also answers OP-27: a blocked device comes back as a new device, by one of these two ways, and by no other.

In the figures, **T** is the trusted device, **N** the new one.

## Decisions

### 1. The link is a key, and it opens no password try

`s` is 16 random bytes drawn by T. The key is made as in SCR-070, decision 1, with `info` = `inkfoldmail/v1/link/sig`. The vault gets the public half. A link lives 15 minutes, serves once, and an account has at most 4 (all three *judgment*; ADR-009, **proposed**, has 15 minutes). **It lives in the memory of `vault-core` only.** A restart ends it, and T makes a new one.

**Guessing the password through a link** was the hard point: a login by a caller who is no registered device would have no counter of its own.

> **A link has no password step.** SCR-060's `/link/login/start` and `/link/login/finish` are not built. The password is checked where it is checked today: on T, whose approval needs an access token that came from a login (15 minutes at most), and on N, at its first login, after it is registered. Both stand under the wait of their own device (SCR-062). A link, however many are made, gives no try.

| Other way | What it loses |
|---|---|
| A login by N under the link, counted for T | A thief with an open T but no password gets tries that lock T; one more state machine before a device exists |
| A login by N under the link, counted for each link | 4 links open, made again and again: tries without end |
| No password at all, only T | An unlocked phone in the wrong hands links a device for good |

### 2. The QR code that T shows

> `inkfoldmail://link?v=1&h=<host>&port=<port>&mode=tailnet&spki=<43>&inst=<22>&acc=<22>&aik=<43>&c=<43>&s=<22>`

Same rules as SCR-070, decision 2; 287 characters in the example (*run*). `aik` is the account's AIK: N gets from T, and not from the vault, the key with which it checks everything afterwards. `c = SHA-256("inkfoldmail/v1/link/commit" ‖ LP(r))`, where `r` is 32 random bytes that T keeps for now.

### 3. The steps

| # | Who | Call | Proof by | What happens |
|---|---|---|---|---|
| 1 | T | `POST /link/create` `{linkKey}` | device, with token | `200` `{expires}` |
| 2 | N | `POST /link/device` `{handover}` (1,432 bytes) | link | `204`. The first one counts. The same bytes again: `204`. Another: `403` `x:linkUsed` |
| 3 | T | `POST /link/pending` `{linkKey}` | device, with token | `200` `{handover}`, or `null`. T checks the signature with the public key that it made itself, and `install_id` and `account_uuid` |
| 4 | T | `POST /link/reveal` `{linkKey, r}` | device, with token | `204`. Only after step 3, once. **T keeps the one hand-over of step 3 from here on** |
| 5 | N | `POST /link/collect` `{}` | link | `200` `{state:"waiting", r}` once `r` is there. N checks it against `c` and **shows six digits** |
| 6 | T | nothing | | **The member types the six digits of N into T.** T compares them with its own. Three wrong tries end the link |
| 7 | T | `POST /link/approve` `{linkKey, sealed, approval, signedDeviceList, ifUnchanged}` | device, with a token **from a login** | `204`. The vault adds the device (decision 5) |
| 8 | N | `POST /link/collect` `{}` | link | `200` `{state:"approved", sealed, approval, signedDeviceList}`. N checks them (decision 4), logs in as any device, and reads the rest with `Key/get` |

- **The hand-over** is made and signed by N with the link key: label `inkfoldmail/v1/sig/link-handover`, then `LP` of `install_id`, `account_uuid`, `device_id` (16 bytes from the operating system's random source), `device_pub` (32), `handover_pub` (X-Wing, 1,216: `crates/inkfold-crypto/src/hpke.rs:46`). 1,368 bytes and 64 of signature.
- **The code:** the first 8 bytes of `SHA-256("inkfoldmail/v1/link/code" ‖ LP(SHA-256(the signed part of the hand-over)) ‖ LP(r))`, as a big-endian number, modulo 1,000,000, always six digits.
- *Why `r` comes late:* somebody who photographed the code and sits in the vault could put a hand-over of their own in the place of N's. They would have to choose it before they know `r`, and `c` was fixed in the QR code. So one try fits with a chance of 1 in 1,000,000 (*worked out*).
- **The rule on which the six digits rest** (ruled). **T takes one hand-over for a link, the first that verifies, and takes it before it reveals `r`.** It works out its digits from that one, seals to that one, and never looks at a later answer of `/link/pending`. **N sends one hand-over for a link and draws `handover_pub` anew for each link,** also when it keeps its id and key (decision 5). The vault's "once" in step 4 does not stand in for this: the vault may be the attacker. *Measured by the check of 2026-12-29:* if T takes a hand-over after the reveal, the digits fit after some 300,000 tries, and that is no work at all.
- *Why typed and not confirmed:* people tap "the same" without looking (*judgment*). T never shows its own result. If a stranger used the QR code first, the member's own N says `x:linkUsed`, and there are no digits to type.
- New error names here: `x:linkUsed`, `x:deviceExists`, `x:tooManyDevices`; in SCR-070 `x:inviteUsed` and `x:edgeUnreachable`.
- N asks `collect` every 2 s, as in SCR-082. Steps 1, 3, 4 and 7 are state-changing or read secrets of the link, so all are `POST` with the usual proof.

### 4. What T seals, and what N believes

- **Sealed:** HPKE `seal_once`, suite `0x0002` of B6.6, to `handover_pub`. `info` = `inkfoldmail/v1/link/handover`; associated data = `LP(install_id) ‖ LP(account_uuid) ‖ LP(SHA-256(signed part of the hand-over))`, 88 bytes. Plaintext, 132 bytes: `LP(ark) ‖ LP(ark_version) ‖ LP(roster_fingerprint) ‖ LP(identity_pub)`: 32, 4, 32 and 32 bytes. This is the plaintext of the recovery wrap (SCR-007, Change 7) with the version in it, because here no associated data carries it. `sealed` has 1,268 bytes.
- **The approval,** signed by the **AIK**: label `inkfoldmail/v1/sig/link-approval`, then `LP` of `install_id`, `account_uuid`, `SHA-256(hand-over)`, `SHA-256(signed part of the new list)`, `SHA-256(sealed)`. 200 bytes and 64.
- **N accepts only if** the approval holds under the `aik` from the QR code, all five values are its own, the list holds under the same AIK (SCR-069) and has N's id and key, and the ARK opens a `wrappedAik` whose public key is that AIK. That list is N's first one, from which rollback counts.
- *Why the AIK signs and not T's device key:* N knows no device key of T that did not come from the vault.
- **T hands over the ARK, and a web login never gets it** (SCR-082, 1.8). The two have different labels, different types and different screens. Neither approval can stand for the other.

### 5. The vault's writes at an approval

`ifUnchanged` is the hash of the present list, as in SCR-061. The order is that of SCR-070, decision 7: `auth.db` (`AddDevice`), `account.db` (the row in `device` and the new list, one transaction: SCR-081, "A further device, by a link or a recovery", **proposed**, pull request 126), `system.db` (`device_index`). Each step takes the same content again as done. **An approval overwrites one thing: the stored list, by the new one, on purpose and behind `ifUnchanged`** (SCR-081). It overwrites nothing else. Until the last step the device can do nothing.

**Order of refusals for `/link/approve`.** All of it comes before the first write:
1. The caller as for every call with a token (SCR-060); a token that is not from a login, or a web session: `forbidden`.
2. The body: more than 16,384 bytes, or its shape.
3. The link: none, over, or not at step 6: `403` `x:linkUsed`.
4. The edge's authority: `503` `x:edgeUnreachable`.
5. The new id: `403` `x:deviceExists`, unless it is known nowhere, or is this account's with this key and not revoked. Two stores are asked: `device_index` for the account and `revoked`, and `auth.db` (`FindDevice`) for the account and the key, which `device_index` does not have.
6. **The list: equal to the stored one, byte for byte, passes here. Otherwise `ifUnchanged` is compared: *`stateMismatch`*.**
7. The number of devices, if the id is new: `403` `x:tooManyDevices`.

**One lock for each account in `vault-core` covers these checks and the three writes.** `Key/set`, `Device/revoke`, the enrolment and the recovery take the same lock. `vault-core` is the only writer of `account.db` and `system.db`, so no member's call changes anything between the check and the last write. An administrator or a reused token can revoke T meanwhile, so the last transaction reads T's standing again; if T is revoked, N stays an entry without use. Without the lock, `auth.db` would already be written when `ifUnchanged` fails.

- **If the vault stops on the way, or N never got its answer,** the link is gone with the memory. T makes a new one, and N answers it with *the same device id and key*, which it keeps for links until it has logged in. If the member types the 24 words into that N instead, decision 6 wins: a recovery draws a new id and key. If T finds this id and key in its list already, it sends that same list again and not a higher one. The three writes then finish or find everything there, and N gets a new `sealed`.
- If N is gone for good, T revokes its id. `Device/revoke` therefore also takes an id that has a row in `device` and none in `device_index`, and writes one there that is revoked. **It also takes an id that stands in `auth.db` alone** (a stop right after `AddDevice`), if `FindDevice` says that it is this account's. Until then such a row opens nothing, because a login asks both stores. T35b removes the rows that nobody revokes.
- An id that belongs to another account, has another key or is revoked: refused, `403` `x:deviceExists`. N draws another and starts again.
- At most 16 devices that are not revoked, the web device and every remembered browser among them, one that rests too (ruled; SCR-069, decision 5; both kinds have a row in `device_index`): else `403` `x:tooManyDevices`. The vault counts rows of `device_index`; it does not read the list.
- The 16,384 bytes of the body are enough (*worked out*: the largest list is 10,462 characters, `sealed` 1,691).
- The approval creates no KeyBundle. T sends one with the new `device_list_hash` right after it (`Key/set`).

**What the vault learns** from a link: that one was made, from which device, the new device's id and public keys, times and addresses. From a recovery: that it happened, and which ids it revokes. **It never gets** `s`, `r` before the hand-over is fixed (after that it relays `r` and could work out the digits, too late to change anything), the ARK or the words. **An administrator** sees in both cases no more than the number of devices, and can do no step of either.

### 6. Recovery with the 24 words, keys not stolen

For a member who has lost all devices, or the only one, and has the words. The words give two keys (SCR-007): the wrapping key of the ARK, and the identity `recovery/sig` that signs these calls. The proof is that of SCR-070, decision 5. The login name is not needed: `recovery_key` leads to the account. The app needs the address, the `spki` and the ids; they stand on the recovery sheet that the app shows at enrolment beside the words. **The words without the sheet recover nothing:** the key that signs is made with `account_uuid` as salt. The app says so when it shows the sheet: "Keep this page with your 24 words. The words alone cannot bring your mail back."

| Call | Body | Answer |
|---|---|---|
| `POST /recovery/wrap` | `{}` | `200` with the wrapped ARK, the four wrapped keys, the signed list, the binding, and the hash of each |
| `POST /recovery/password/start` | `registrationRequest` | `200` `registrationResponse` |
| `POST /recovery/device` | `deviceId`, `devicePublicKey`, `registrationUpload`, `signedDeviceList`, `revoke` (ids), `ifUnchanged` | `204` |

- **SCR-060 had `/recovery/password/finish` as a call of its own. It becomes part of `/recovery/device`,** so that new device, new password and new list are one write. A new password is always set: otherwise a member who lost it could recover and still not log in.
- `/recovery/wrap` changes nothing. It answers for `active` and `suspended` accounts; `/recovery/device` for `active` ones only.
- **The write,** in the order of SCR-070: `auth.db` `Recover`, one transaction: the record is replaced, the device inserted, **every token of the account ended, every web session and remembered browser with it**, and in `recovery_key` the new device and the SHA-256 of this body are written; then `account.db` (the same call of SCR-081, "A further device"); then `system.db` (the new device, the revocations).
- **A repeat is known by the hash of its body** (ruled by the CTO, 2026-12-29). `vault-core` works out the SHA-256 of the body as it came; `FindRecovery`, which every `/recovery/…` call asks anyway, gives the device and the hash of the account's latest recovery.
  - **Both equal, and the device is in `device_index`: `204` at once,** after the proof and the shape of the body and before every other check. Nothing is written. The member may have changed the password since, and an old body must not bring the former one back or end the tokens.
  - **Both equal, and the device is not there yet:** the vault stopped on the way. `Recover` answers `Done` and writes nothing; the other two writes finish.
  - **A known id with another hash, or with none** because an enrolment or a link wrote the row: `403` `x:deviceExists`, nothing written. `Recover` itself refuses it too (code 7), in its transaction.
  - So `204` always means that this body was applied. The body of an earlier recovery, sent after a later one, is refused.
- **Every new recovery draws a new device id and key,** also on a phone that is still registered or was half linked, and also if the app has lost its body or changes anything in it. The vault enforces it by the refusal above.
- **Order of refusals for `/recovery/device`** when it is not done yet, all under the lock of decision 5 and before `Recover`: the proof; the body (32,768 bytes); the account's state, `x:accountSuspended` for `suspended` and `forbidden` for every other but `active` (as in SCR-060, decision 3, row 9); the edge; the new id, which has to be unknown to `device_index` and to `auth.db` (`FindDevice`), unless both values are equal as above; an equal list passes, else `ifUnchanged`, *`stateMismatch`*; the number of devices left after `revoke`. Then the writes.
- `Recover` replaces a login record, and it is the only call beside the password change that may.
- `revoke` is chosen in the app. Its default is every other device; the web device and every remembered browser are always in it. Web access is off afterwards. **If the 256 revoked ids of the list have no room for all of them, the vault still revokes every id in `revoke`** (ruled): `device_index` takes them in the third write. The new list then only adds the new device, for which it needs a free place, and the member reads the sentence of SCR-069, decision 6.
- N opens the ARK with the words, the AIK with the ARK, and checks the list with it. **A vault can show an older list here,** because N has nothing to compare with. The app shows the devices of the list and asks two things: whether one is missing, and whether one stands there that the member had removed. Either means an older list. The default of `revoke` covers the second.
- **The door:** the store is asked with an `AuthContext` that `vault-core` makes from the verified recovery identity. It takes an account id and nothing else (T16b5, pull request 115), so this is no fifth call without a user.

**What recovery does not do in V1:**
- **New words.** H34: "V1 cannot replace a member's recovery words once they are lost" (`adr/000-decisions.md:459`). SCR-061 allows `wrappedArks` in `Key/set` with a token from a login. Then the wrap could belong to other words than `recovery_key` does, and a thief with an open phone and the password could shut out the member's words. **So in V1 `Key/set` refuses `wrappedArks` with `forbidden`, always,** and three of the four wrapped keys too (SCR-070, decision 4, which amends SCR-061).
- **A reset after a theft** (H43, `adr/000-decisions.md:467`: new keys, with the words). Its bytes and its rules at the edge are not designed (O-12). A device that was *stolen, open or with its storage read,* has the account key. Revoking it stops its calls and not that key. Until the reset exists the honest answer is a new account, and the app must say so.

### 7. OP-27: how a blocked device comes back

The rule stands (the CTO's ruling): "Reuse revokes the device" (`spec/SPEC.md:729`), as SCR-060 defines *reused*. A revoked id never returns (SCR-069).

> **The same phone comes back as a new device: with a new id and a new device key.** Either another device of the member links it, or the member types the 24 words into it. It may keep the mail and the keys that it has stored. The old id stays in `revoked`.

| Situation | Way back |
|---|---|
| Another app or the command-line client is there | Link, two minutes |
| It was the only device, the words are there | Recovery, on the same phone |
| It was the only device and the words are lost | **None.** The phone still holds what it has stored, and may export it. "Losing both can mean permanent loss" is in the CEO's decision (`docs/company/decisions.md:39`) |
| An administrator revoked the only device. SCR-073 is accepted, and this rests on its question B: may an administrator revoke another member's devices? The CEO said yes on 2026-12-29 (its row is in `docs/company/decisions.md`). **That it reaches a member's only device is the CTO's reading, told to the CEO and not answered** | Recovery with the words |
| The edge's authority has been unknown for too long (36 h in ADR-016, **proposed**) | Waits until the edge is back |

So a member's only device is not locked out for ever once recovery is built, provided the words exist. **Before the recovery cards are on `main`, no real account.** That is the ruling already, and it is a release condition here.

*Rejected by the CTO:* if the device is the **last** app that is not revoked, a reuse ends its tokens and does not revoke it; the member types the password again. *For:* no recovery because of one lost answer. *Against:* a thief with a copy of that phone's keys and the password goes on as before, and nothing tells the member. The rule stays as it is: the models of SCR-060 and 062 found no honest device revoked if the client keeps to the rules. Look again if the pilot shows one.

`Device/revoke` refuses to revoke the last device (SCR-061). **The web device and the remembered browsers do not count there** (ruled for the browsers): none of them can approve anything. The vault knows their ids from `web_access` and `web_session` (SCR-082, 1.7).

### 8. What a web session is to these calls

SCR-082 owns the web login. This is the seam, and it is the same under form A and form B. How long each lives is in SCR-082, 1.7.

| | A remembered browser | A session that forgets |
|---|---|---|
| Device list, the 16 | **In it, kind 3, and counted** (SCR-069, decision 5) | Not in it. The *web device* is, once |
| Revoking an app device | **Revokes every remembered browser,** whichever device confirmed it: the app puts them all into `revoked` | Ends all of them |
| A lost or stolen app device | As above | It knew the web device's key. So the app that revokes it also revokes the web device and makes a new one. That key is wrapped under the ARK, so every app of the member can open it |
| Logout, "end" in an app, expiry | The entry rests. No id is spent (SCR-069, decision 6) | It is deleted |
| A reused refresh token | **The browser is revoked.** The exception for the one made ahead for web words is in SCR-082, 1.7 and 2.3 | The session ends; nothing is revoked |
| The last device that a member may not revoke | Does not count as one | Is none |
| Recovery | Revoked, always; web access is off | Ended |
| Suspension | Its login ends and the entry rests | Ended |
| Invites, links, recovery, `Key/set`, `Device/*` | Refused: `404` or `forbidden` (SCR-082, 1.2). The 24 words are never typed into the page | The same |

**A member who has only a browser** begins on a borrowed app (SCR-070, 9), keeps the 24 words with the sheet, and comes back by recovery on a borrowed app. Afterwards the app is deleted from the borrowed device. **Its entry stays in the list and is not revoked:** SCR-069 wants one app in every list. The next recovery revokes it.

**The confirmation that the apps offer.** The installed app must be able to confirm a web login. The protocol is SCR-082's alone (2.1; with 1.10 for a browser that is new in the list). Of it only this is repeated here: the app takes the page's picture, or its text as a copy, and compares **all 32 bytes** of the hash in it. No digits are typed. The function is card T51q. It shares `seal_once` with the approval of a link (T51o) and nothing else: it takes web keys and has no way to be given an ARK.

*Why a link keeps its six digits and a web login has none* (the CTO, 2026-12-29): digits are enough only if a commitment comes first. For a link, `c` stands in the QR code before anybody can choose a hand-over (decision 3). A web login has no such step, so the vault could try key pairs until one gives the same six digits (SCR-082, 2.1).

## Options for the whole

| Question | Taken | Others, and what each loses |
|---|---|---|
| Who compares the code | The member types it into T | Both show it, and the member taps "the same": people tap without looking (*judgment*) |
| Trust in the QR code alone, no digits | No | One step less; whoever photographs the screen and is quicker gets the account key |
| The link in a table | In memory | A restart in those 15 minutes would not matter; one more table with a secret's public half |
| Hand over the wrapped keys through T | Through the vault, with `Key/get` | T would seal up to 64 KiB more for nothing: the ARK opens them |

*Judgment*, high confidence for 1, 3, 4 and 7, medium for the numbers. What would change it: the cryptographer; a second look at iOS cameras and links of this length.

## Example (*run*; test values)

`s` = `50 … 5f`, account `00 … 0f`: seed `a8b6c00240ff390a71e9943d5eceebf0d33b3efdb44bc050d3c20763c320f8a4`, public key `e1b4ecc9f2a26baf225ad52ed2a62a0a91412557a650a0e32a2065b337d764b7`. `r` = 32 times `c1`: `c` = `a93e643344090f46395f13957d6489542edbf058ee31be395bb47090463df890`. Hand-over of install `10 … 1f`, device `30 … 3f` with key 32 times `a2` and `handover_pub` 1,216 times `d1`: SHA-256 `b5f0f83a59ba6d1e7882c47c977a5a73d7eaf3d84ac6ee0cf4d9ce418d2dbb66`, code **443731**.

The associated data of `sealed` for that hand-over, 88 bytes: `0000000000000010101112131415161718191a1b1c1d1e1f0000000000000010000102030405060708090a0b0c0d0e0f0000000000000020b5f0f83a59ba6d1e7882c47c977a5a73d7eaf3d84ac6ee0cf4d9ce418d2dbb66`.

The approval of that hand-over with version 2 of the list in SCR-069 and a stand-in for `sealed`, 1,268 times `e1` (X-Wing was not run): 200 bytes, SHA-256 `e42ee81716215cc11227a35751d7e6bf83e55b03fd7e3226d0c0c968353b7d03`. Signed with the AIK of the seed 32 times `b3`, public key `5912dac020dcdaba767ceca64243e845176215c485e418e50f80205d81218a91`: `1bdf4c6a3de91e38416641bb222688f4df938d3603671cf0ab2aa240e9c65d1c6f6fb95b98e1b81910154cf5fa1b17dceb055e30fcfb16df4e54875e9ec0380d`.

## Tests that the cards must carry

1. Four links, each used to the end, with a wrong password in the head: the count of password tries is the one before. No path under `/link` or `/recovery` answers whether a password is right.
2. A second hand-over; the same one twice; after 15 minutes; after a restart; the fifth link; a link of another account.
3. `reveal` before `pending` and twice; an `r` that does not fit `c`: N stops and shows no digits. `collect` before `reveal` gives no `r`.
4. A hand-over exchanged by the vault: signed by another key, T refuses it; signed with a stolen `s`, the digits differ. **A second hand-over that verifies, offered to T after the reveal: it is never used,** neither for the digits nor for `sealed`. N makes a new `handover_pub` for each link, with a kept id too.
5. `approve` with a token from a refresh or older than 15 minutes, from a web session, with an old `ifUnchanged`, as the 17th device: refused, and **none of the three files has changed**. The same list again with an old `ifUnchanged` passes. Each neighbouring pair of the order of refusals. A `Key/set` at the same moment: one of the two is refused whole.
6. N with an approval for another hand-over, list, `sealed`, install or account; under another AIK; a list without N: stops. Each neighbouring pair of checks.
7. A link approval presented as a web approval and the other way round: refused by label and by type.
8. A crash at each step of decision 5, and a lost answer to N: a second link with the same id and key ends with one device and a list of the same version. A crash at each step of decision 6; the recovery body sent again finishes; another body with a new id after it: a second recovery, whole. **Recover, change the password, send the old body again: `204`, the new password still works and the tokens live on.** The same body after a stop between the first and the second write: the record is not replaced again. **A known id with another body, and an id that an enrolment or a stopped link wrote: `x:deviceExists`, nothing written.** The body of a recovery after a later one: refused.
9. `/recovery/device` with an old `ifUnchanged` or as the 17th device: the old password and all tokens still work. After a recovery: old tokens, old sessions, revoked devices and the old password are refused; every remembered browser is among the revoked ids; the web page is off; the 24 words still work. An account that is `suspended`: `x:accountSuspended`; `offboarding`: `forbidden`.
10. A revoked id at `/link/device` and `/recovery/device`: refused. A reused token on the only device, then recovery on the same phone: it works again with a new id. Revoking the last app while a web device and a browser are listed: `forbidden`. A stop right after `AddDevice`, then `Device/revoke` of that id: it is revoked. **With 256 revoked ids in the list:** `Device/revoke` of an app, and a recovery with `revoke`: the devices and every browser are refused from then on, the list has no new revoked id, and the app says that it could not record it.
11. `Key/set` with `wrappedArks`, with a token from a login: `forbidden`.
12. An administrator's token at every path of this request for another account: nothing. `inv_12_…`.

## Text the spec gains

> **B5.7, Another device:** decisions 1 to 5. **B5.7, Recovery:** "24 BIP-39 words (256 bits) unwrap the ARK" gains decision 6; "An admin can reset authentication factors" goes (the CEO, 2026-12-28: no authority to "enroll devices for it"; H36, `adr/000-decisions.md:461`: a forgotten password needs the words).
> **B5.7**, after "Reuse revokes the device": "A revoked id never returns. The device comes back with a new id, by a link or by recovery."
> **B6.2** gains `inkfoldmail/v1/link/sig` and `inkfoldmail/v1/link/handover` (HKDF and HPKE `info`), `link/commit`, `link/code` (hashed bytes), `sig/link-handover` and `sig/link-approval` (signed bytes). **B6.10** gains the objects of decisions 3 and 4.

## What this does not decide

The reset (O-12); how a device keeps the ARK (O-08); public mode (SCR-070, 8); the web login (SCR-082); certificates (T38); notices to the other devices about a new one.

## The CTO's rulings (2026-12-29, *judgment*)

1. OP-27: the rule stays. No exception for a member's last device.
2. One lock for each account in `vault-core`. It binds T47 (`Key/set`, `Device/revoke`) too.
3. For SCR-082: the web device's key is wrapped under the ARK, and revoking an app device ends all web sessions.
4. No real account before the recovery calls (T37g) are on `main`.
5. A web login compares all 32 bytes, as SCR-082 has it; a link keeps its digits, because the commitment comes first.
6. A repeat of `/recovery/device` is known by the hash of its body, kept beside the recovery key: equal is `204`; a known id with another hash, or with none, is `x:deviceExists` (decision 6). This replaces an earlier ruling of the same day that looked at `device_index` alone.
7. T takes one hand-over before it reveals `r`; N sends one for each link, with a new `handover_pub` (decision 3).
8. A remembered browser counts among the 16 and not as the last device, and revoking an app device revokes every one of them.
9. When the list's 256 revoked ids are full, `Device/revoke` and a recovery still revoke at the vault, in `device_index`. Only the signed list cannot record it, and the member is told so.

Not ruled one by one, and written here as recommended: no password step under a link (*high*); typed digits, and the AIK that signs the approval (*high*); the last app device cannot be revoked by its member, also when web access is on (*high*). The last one loses this: a member with only a browser cannot block a borrowed phone that was not wiped, except by a recovery on another device.

The CEO answered question C of SCR-072 on 2026-12-29: "yes to the shared database". The CTO's reading of it is in SCR-070. The new words of INV-4 (SCR-070, decision 5) name three calls that change an account: `/enrol/account`, `/enrol/activate` and `/recovery/device`. `/link/device` changes nothing but the link itself; a registered device makes the change to the account.

## Not checked

No Rust was built. No phone scanned a code. The rule of `Recover` was run in SQLite, not in our code. X-Wing was not run for the example: the sizes 1,216 and 1,120 come from `crates/inkfold-crypto/src/hpke.rs`, lines 46 and 55. The sources of T16b5 were read on its branch and may change.

## Row for the decisions log (added on 2026-12-29)

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | SCR-071 accepted, for test keys only: a further device joins by a link that a trusted device makes, shows as a QR code and approves after the member has typed six digits, with a token from a login; the account key goes over sealed to the new device. A link gives no try at the password. Recovery with the 24 words adds a device, sets a new password and ends all tokens in one call, and a repeat is known by the hash of its body. A revoked device comes back only as a new one (OP-27). The words cannot be replaced in V1 | CTO, under the CEO's delegation | Without it nobody has a second device, and an only device that is blocked is lost | A password login under the link; a revoked id that returns; confirming by a tap | Not reviewed by a cryptographer. No reset after a theft yet: such a member needs a new account |
