# SCR-106: The end of a used invite

- Status: **proposed**, 2026-12-30. Nothing here is in force. The CTO accepts it only after an independent Fable 5.2 check and his own read of the whole text. For building with disposable test keys only. Not reviewed by a cryptographer or any other human. `spec/SPEC.md`, the accepted requests and the cards are not edited here
- Date: 2026-12-30
- Author: drafted for the CTO by an agent (Opus 5.6). The decisions are the CTO's working rulings of 2026-12-30
- Spec sections changed: none. B5.10 says nothing of withdrawing an invite
- Accepted requests changed: SCR-070, decisions 4, 8 and 10; SCR-101, point 6, with its ruling O-17. This request is read beside them
- Protected parts touched (B0.9): **"JSON strictness and the error model (B5.6)"**, in one answer: one case of `forbidden` in `Invite/set` becomes `destroyed`. No name and no shape is new
- Invariants: INV-4 is applied. **INV-12 is not changed, in words or in reading; the table of rights that SCR-070 puts under its name changes in words, in two cells** (change 3). **INV-11: ruled as untouched, but its words speak against that: O1**
- Human review needed: none beyond the CTO, unless O1 is ruled otherwise. No cryptography is chosen
- Sources: `spec/SPEC.md` B1.2, B5.10; SCR-070, 072, 073, 088 and 101 (accepted); card T32c7 on pull request 228 at `c339c63f` (not on `main`) and the review there; `plan/status/T32c5.md`; `plan/tasks/T35.md`; `crates/inkfold-tenancy/src/system/`
- Line numbers: `main` at `f83ccd66`. `070:57` is line 57 of `scr/070-invites-and-enrolment.md`, and so on; `joining.rs` is the one in `crates/inkfold-tenancy/src/system/`

*Ruled*: a working ruling of the CTO. *Read* is in a file. *Worked out* is a step of logic by the author. **No code was run.**

## Summary

An invite is used when a first device joins with it. The account becomes `active` only with `/enrol/activate`. If that never comes, nobody can end the account today and its login is taken for good. This request lets `destroy` of `Invite/set` end it.

## What is wrong

- SCR-070 says that it can be done: "the invited person gets `x:inviteUsed`, tells the inviter, and the inviter ends that account and makes a new one" (`070:130`).
- No call does it. The table gives an owner "an unused invite" and an administrator "an unused invite of a member" (`070:158`), and SCR-101 answers `forbidden` for a used one (`101:128`). `Account/set` changes `active` and `suspended` only (`073:75`), and `Account/offboard` takes no other state (`073:79`).
- Only the first owner can be removed so, by `init` (`070:146`).

## Decisions (*ruled*)

1. **What.** `destroy` ends an account whose state is `invited` and whose invite is used, before and after the invite runs out. Every other used invite stays `forbidden`. That guards every member: the row of a used invite stays for as long as the account.
2. **Who.** Anyone who may withdraw an invite under SCR-070, decision 10: an owner for any role, an administrator for members only. The code has this rule as `reaches` (`joining.rs:226-228`). Who made the invite does not matter.
3. **The log.** Entry 9, `inviteWithdrawn`, without a detail, with the caller as actor. `remove_owner` writes it for a used invite already (`joining.rs:892`). **The log then cannot tell that a device had joined.**
4. **When.** At once. There is no waiting time.
5. **`auth.db`.** Its rows are left to card T35b (SCR-070, decision 4).
6. **Addresses.** An account with a row in `address` is refused whole: nothing of it is removed.
7. **The old invite key** is left alone. It is made from the secret and the account id (`070:23`), and a new invite has a new id.
8. **The edge's half** waits, as SCR-070, decision 10, leaves it (`070:164`).

**The guard.** One transaction takes the write lock at its start. The state `invited` and a set `used_at` are conditions inside the deleting statements and are not only read before them. `activate` takes the same lock (`joining.rs:683`), so one of the two sees what the other did, and an account that became active meanwhile is never reached.
*Worked out:* once the row of the invite is gone, no later statement can ask for `used_at`. So the statements on `device_index` and `invite` ask for both, and the one on `account`, which has to come last, asks for the state (T32c7, deliverable 2, has the same). The three statements of `remove_owner` have no such condition (`joining.rs:884-888`): code shared with it must not lose the guard.

**What it destroys.** Three rows of `system.db`: the account, its invite and its one device. An `invited` account has no second device, because a link and a recovery both ask for an `active` one (*read*: `joining.rs:540`, `:582`). No mail can be opened with what is lost: no login ever worked (`070:103`).

**What it is.** An administrator's function through `InviteScope`, which only `vault-core` names (`xtask/layers.txt:115`). It is no member's own action, so it is no sixth case of the `system.db` rule of `CLAUDE.md`. It reads nothing in the account's own database.

## What it costs

- **A client that means an unused invite may meet a used one.** Until now `forbidden` stopped it. Now a device that joined a moment before is removed, and the answer is the same `destroyed` (O6).
- **The person in between loses the enrolment.** Their `/enrol/activate` is refused, and they need a new invite, a new device id and new words. Sent again, the body of `/enrol/account` no longer gets the `204` of `070:123`, but the `401` for an unknown key (`070:81`) (*worked out*).
- **Any administrator can do this to any invited member,** not only to those whom they invited.
- **It cannot be undone.**

## Changes

### Change 1: SCR-070, decision 4 (`070:57`)
- **Now:** "**The invite of an account that a device has joined stays,** also after it ran out, for as long as the account: `/enrol/activate` asks for `used_at`."
- **Proposed,** added after it: "An account that was never activated can be ended (decision 10). Its device and its invite go with it, and what it has in the other two files belongs to nobody, like the rows of a broken enrolment."
- **Why:** decisions 1 and 5.

### Change 2: SCR-070, decision 8 (`070:130`)
- **Now:** "tells the inviter, and the inviter ends that account and makes a new one."
- **Proposed:** "tells the inviter, and the inviter, or anyone else who may withdraw that invite, ends that account with `destroy` (decision 10) and makes a new one."
- **Why:** decision 2.

### Change 3: SCR-070, decision 10, the table (`070:154-158`)
- **Now,** whole:

  > | | Owner | Admin | Never, for either |
  > |---|---|---|---|
  > | Invite | any role | members only (B5.10) | see `s` after the invite is made, or make one for an account that exists |
  > | See | login, role, expiry, used or not | the same | the wraps, the device list, the binding, the recovery key |
  > | Withdraw | an unused invite | an unused invite of a member | undo a revocation, add a device, set a password, start a recovery, approve a link |

- **Proposed,** the last row; the others stay:

  > | Withdraw | an unused invite, or a used one whose account is still `invited`: that ends the account | the same, of a member | undo a revocation, add a device, set a password, start a recovery, approve a link |

- **Why:** decisions 1 and 2. "Unused" cannot be read as "used", so the words change.
- **INV-12** itself reads (`spec/SPEC.md:205`): "Without an enabled and disclosed ORK, no role can obtain another account's ARK. When enabled, the ORK is shown permanently to every member, and each use is audited and notified". Nobody obtains an ARK here.

### Change 4: SCR-070, decision 10, the text (`070:160`)
- **Now:** "`destroy` withdraws."
- **Proposed:** "`destroy` withdraws an unused invite, and ends an account that is still `invited` and whose invite is used. An account that has an address is not ended."
- **Now:** "9 `inviteWithdrawn` (no detail)"
- **Proposed:** "9 `inviteWithdrawn` (no detail; also for an account that was ended, and the entry does not say that a device had joined)"
- **Why:** decisions 1, 3 and 6.

### Change 5: SCR-101, point 6 (`101:128`) and O-17 (`101:392`)
- **Now** (`101:128`): "A role that the caller may not give, or an invite that the caller may not withdraw, is `forbidden`, and so is withdrawing a used invite."
- **Proposed:** "A role that the caller may not give, or an invite that the caller may not withdraw, is `forbidden`, and so is withdrawing a used invite, unless its account is still `invited`: then the account is ended, and its id stands in `destroyed`."
- **Now** (`101:392`): "a used invite is `forbidden`"
- **Proposed:** "a used invite is `forbidden`, unless its account is still `invited` (SCR-106)"
- **Why:** decision 1. This reverses a part of a ruling of the same day.

## Tests a build card must carry

1. Owner, administrator and member against each role and each state, with the invite used and unused. **An `active` account with a used invite is `forbidden`, and no row changes.**
2. Before the invite's `expires`, at that second and after it.
3. Against `activate` from two threads: the account is active and whole, or nothing of it is left. The same with the guard taken out must fail.
4. Afterwards the login can be invited again under a new id. `first_device` and `activate` of the old id are refused.
5. One entry 9 with the caller as actor. The same call again: `notFound`, and no entry.
6. An account with a row in `address`: refused, and every row stays.
7. A crash at every step: all three rows and no entry, or none of the rows and one entry.

**A merged test changes:** `only_an_unused_invite_is_withdrawn` (`crates/inkfold-tenancy/src/system/tests/joining.rs:524`) asserts `forbidden` for account `0x10`, which is `invited` with a used invite. That is true no longer. T32c7 activates this account before the call, so that the case stays `forbidden` and the name stays true, and gives the ended account a test of its own. The other four refusals stay.

## What this does not change

`init --new-owner-invite` and `remove_owner`; the removal of unused invites that ran out; `Account/set` and `Account/offboard`; the order of the set errors of a new invite; `notFound` for an id without an invite; the wire form of `Invite/set`.

## Effects elsewhere

- **T32c7** (pull request 228) builds it and waits for the acceptance. **T37e** answers `destroyed` for it. **T35b:** O3.
- **At acceptance:** the row in `docs/company/decisions.md`; a pointer in the status lines of SCR-070 and SCR-101 and in their paragraphs of `scr/README.md`; the status here.

## Open, for the CTO

| # | The two texts | Recommendation |
|---|---|---|
| **O1** | **The ruling: INV-11 is untouched.** INV-11 (`spec/SPEC.md:204`): "No member or admin can read, enumerate or modify another account's mail, keys, devices or metadata". This call deletes another account's row in `device_index` and, with the account, its `aik_pub`. To withdraw an unused invite deletes neither. SCR-073 gave the revoking of devices a sentence of its own in INV-11 on the CEO's yes, read as "the two things named and nothing more" (`073:131`) | Rule it in words before T32c7 is released. For the ruling: `070:130`, accepted, already has the inviter end such an account, and nothing is read. Against: an invariant is not changed by a reading. *Judgment*, medium confidence: a sentence in INV-11, "An administrator may also end an account that was never activated.", and the CEO is told |
| **O2** | **Decision 6 refuses an account with an address.** SCR-088 (`088:85`): "An invited account may have rows". So such an account can come about, and it would still hold its login for good. `plan/status/T32c5.md:66` asks something else of the card that first writes an address: it "has to remove the row with the invite". Nor does the ruling name the answer: today the reference fails in SQLite, which ends the whole call and not only this id | Keep the refusal while nothing writes an address. Answer `forbidden` for that id alone, so that it holds up no other. The card that first writes an address settles the removal |
| **O3** | **Decision 5 leaves the rows to T35b.** SCR-070 (`070:57`): "T35b removes them." The card has only accounts that go "`offboarding` → `deleted`", and is "not to be released" (`plan/tasks/T35.md:40-42`). Here the leftovers are a whole login record, a recovery key, a device key and the account's file, not the rows of a broken enrolment | Add them to T35b's outline. Until then they open nothing (`070:57`: "none can log in") and take room |
| **O4** | SCR-072 (`072:67`): "**Deleting one** needs a kind of its own, which comes with T35b": an `intent`. This request deletes an account without one | No `intent`: only `system.db` is written, in one transaction, as when an unused invite is withdrawn. Read `072:67` as speaking of an account with a mailbox |
| **O5** | The table says that an administrator never may "undo a revocation" (`070:158`). If the one device was revoked before, its revoked row goes too | Accept it. An unknown device is refused like a revoked one, and the id stays taken in `auth.db` until T35b |
| **O6** | The table lets both see "used or not" (`070:157`), but no method shows it: `Account/get` has no such member (`073:60-68`), and the answer `destroyed` does not say it | No new member. The client says before every `destroy` that a device which has joined is removed too |

## Not checked

- No Rust and no SQL was run. That `activate` and this call exclude each other is *read* in the code and *worked out*.
- What `vault-core` answers after such an end is worked out from SCR-070; T37e is not built.
- Card T32c7 was read at `c339c63f` and may have changed since.
