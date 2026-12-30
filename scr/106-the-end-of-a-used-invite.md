# SCR-106: The end of a used invite

- Status: **proposed**, 2026-12-30. Nothing here is in force. **Amended on 2026-12-30 to follow [SCR-003](003-domains-and-addresses.md), part a (accepted):** the address of the account goes with it. **The sentence for INV-11 (change 6) needs the CEO's yes. The question, now with the address in it, is asked and unanswered;** nothing here is accepted or built without it. *Before the amendment:* An independent Fable 5.2 check of head `a555d1a2` said "accept with changes" (pull request 236); its changes are worked in with the CTO's rulings of the same day, and the delta check of `c2add0c5` found the revision good. Read whole by the CTO at `c2add0c5` on 2026-12-30. A Fable 5.2 check of the amendment at `efa9a333` said "accept" (pull request 251). For building with disposable test keys only. Not reviewed by a cryptographer or any other human. `spec/SPEC.md`, the accepted requests and the cards are not edited here
- Date: 2026-12-30
- Author: drafted for the CTO by an agent (Opus 5.6). The decisions are the CTO's working rulings of 2026-12-30
- Spec sections changed: B1.2, INV-11 (one sentence, change 6). B5.10 says nothing of withdrawing an invite and stays
- Accepted requests changed: SCR-070, decisions 4, 8 and 10; SCR-101, point 6, with its ruling O-17. This request is read beside them, and beside SCR-072, whose line 67 is read here and not changed (O4)
- Protected parts touched (B0.9): **"JSON strictness and the error model (B5.6)"**, in two answers of `Invite/set`: one case of `forbidden` becomes `destroyed`, and an account that has an address other than its primary one is `forbidden` for its id alone, where the whole call would fail today. No name and no shape is new
- Invariants: INV-4 is applied. **INV-12 is not changed, in words or in reading; the table of rights that SCR-070 puts under its name changes in words, in two cells** (change 3). **INV-11 gains one sentence** (change 6; O1)
- Human review needed: **the CEO, for the sentence of INV-11: asked on 2026-12-30, unanswered.** No cryptography is chosen
- Sources: `spec/SPEC.md` B1.2, B5.10, B5.11; SCR-003, part a (decisions 1 and 3, O2, and "Part a changes SCR-106 as follows"), SCR-070, 072, 073, 088 and 101 (all accepted); card T32c7 on `main` (`plan/tasks/T32.md`); the check on pull request 236; `plan/status/T32c5.md`; `plan/tasks/T20.md`, `T35.md` and `T37.md`; `crates/inkfold-tenancy/src/system/`
- Line numbers: `main` at `910469ae`. `070:57` is line 57 of `scr/070-invites-and-enrolment.md`, and so on; `joining.rs` is the one in `crates/inkfold-tenancy/src/system/`

*Ruled*: a working ruling of the CTO. *Read* is in a file. *Worked out* is a step of logic by the author. *Run* was tried in SQLite with a throwaway script. **No Rust was run.**

## Summary

An invite is used when a first device joins with it. The account becomes `active` only with `/enrol/activate`. If that never comes, nobody can end the account today and its login is taken for good. This request lets `destroy` of `Invite/set` end it.

## What is wrong

- SCR-070 says that it can be done: "the invited person gets `x:inviteUsed`, tells the inviter, and the inviter ends that account and makes a new one" (`070:130`).
- No call does it. The table gives an owner "an unused invite" and an administrator "an unused invite of a member" (`070:158`), and SCR-101 answers `forbidden` for a used one (`101:128`). `Account/set` changes `active` and `suspended` only (`073:75`), and `Account/offboard` takes no other state (`073:79`).
- Only the first owner can be removed so, by `init`. That is the precedent: "removes that account from `system.db`, with its rows in `device_index` and `invite`, in one transaction" (`070:146`, accepted).

## Decisions (*ruled*)

1. **What.** `destroy` ends an account whose state is `invited` and whose invite is used, before and after the invite runs out. Every other used invite stays `forbidden`. That guards every member: the row of a used invite stays for as long as the account.
2. **Who.** Anyone who may withdraw an invite under SCR-070, decision 10: an owner for any role, an administrator for members only. The code has this rule as `reaches` (`joining.rs:226-228`). Who made the invite does not matter.
3. **The log.** Entry 9, `inviteWithdrawn`, without a detail, with the caller as actor. `remove_owner` writes it for a used invite already (`joining.rs:892`). **The log then cannot tell that a device had joined.** `first_device` writes no entry either, so nothing shows that somebody had used the invite, also where another person took it (`070:130`). **A trace of that is owed.** It is not made here, because a detail or a new action is a new form under SCR-072, change 5, and needs a request of its own.
4. **When.** At once. There is no waiting time.
5. **`auth.db`.** Its rows are left to card T35b (SCR-070, decision 4).
6. **Addresses** (as SCR-003, part a, has it). **The address goes with the account:** its one primary address, first of all rows. An account that has an address of another kind is refused whole, `forbidden` for that id alone, by a condition in every statement and not by the reference: nothing of it is deleted. No such account can come about: only a primary address is made for an account that is `invited`.
7. **The old invite key** is left alone. It is made from the secret and the account id (`070:23`), and a new invite has a new id.
8. **The edge's half** waits, as SCR-070, decision 10, leaves it (`070:164`).

**The guard.** One transaction takes the write lock at its start, and each id has a savepoint. `activate` takes the same lock (`joining.rs:683`), so one of the two sees what the other did, and an account that became active meanwhile is never reached. The conditions stand inside the deleting statements and are not only read before them. For a used invite the four statements are, in this order (table names shortened, as in SCR-003, part a):

```sql
DELETE FROM address WHERE account_uuid=?1 AND kind='primary'
  AND EXISTS(SELECT 1 FROM account AS a WHERE a.uuid=?1 AND a.state='invited')
  AND EXISTS(SELECT 1 FROM invite AS i WHERE i.account_uuid=?1 AND i.used_at IS NOT NULL)
  AND NOT EXISTS(SELECT 1 FROM address AS d WHERE d.account_uuid=?1 AND d.kind<>'primary');
DELETE FROM device_index WHERE account_uuid=?1
  AND EXISTS(SELECT 1 FROM account AS a WHERE a.uuid=?1 AND a.state='invited')
  AND EXISTS(SELECT 1 FROM invite AS i WHERE i.account_uuid=?1 AND i.used_at IS NOT NULL)
  AND NOT EXISTS(SELECT 1 FROM address AS d WHERE d.account_uuid=?1 AND d.kind<>'primary');
DELETE FROM invite WHERE account_uuid=?1 AND used_at IS NOT NULL
  AND EXISTS(SELECT 1 FROM account AS a WHERE a.uuid=?1 AND a.state='invited')
  AND NOT EXISTS(SELECT 1 FROM address AS d WHERE d.account_uuid=?1 AND d.kind<>'primary');
DELETE FROM account WHERE uuid=?1 AND state='invited'
  AND NOT EXISTS(SELECT 1 FROM address AS d WHERE d.account_uuid=?1);
```

**The guard is the conditions, and each of the first three statements has all three:** the account is `invited`, its invite is used, and it has no address of another kind. Every active member has a used invite and an address, so without `invited` in the first one an active member's address would be deleted (*run*). Without `used_at` alone it takes the address of an invited account whose invite is unused, and `invited` still keeps an active member's (*run*; SCR-003, as amended on 2026-12-30, says the same). Once the row of the invite is gone, no later statement can ask for `used_at`: the one on `account`, which has to come last, asks for the state and that no address is left.

**The second line** is the count of the rows and the savepoint. If not exactly one row of `address`, one of `invite` and one of `account` went, the id is refused, `forbidden`, and its savepoint undoes the rest. **The number of device rows is no condition.** So an invited account that has no address, made before version 5 of `system.db`, cannot be ended by this path; with SCR-003, O7, no such account exists outside tests.

**For an unused invite** the statement on `address` comes first in `remove_unused` (`joining.rs:255`). It and the one on `invite` ask that `used_at` is empty, that the account is `invited`, that no device has joined and that there is no address of another kind. When `destroy` calls it, the same counts are asked for.

The three statements of `remove_owner` carry none of these conditions (`joining.rs:884-888`): code shared with it must not lose the guard.

*Run* on 2026-12-30, over `spec/system.sql` with the index of SCR-003, decision 5, and foreign keys on; the statements were taken from this file, each case without any rollback. The counts are those of `address`, `device_index`, `invite`, `account`:

| Account | Counts | What is left |
|---|---|---|
| `invited`, used invite, one device; the same without a device | 1, 1, 1, 1; 1, 0, 1, 1 | nothing of it |
| `invited`, used invite, with an alias beside the primary address, or an alias only | 0, 0, 0, 0 | all of it |
| `active` (also with an alias), `suspended`, `offboarding`, `deleted`, each with its used invite | 0, 0, 0, 0 | all of it |
| `invited`, unused invite; an id that nobody has | 0, 0, 0, 0 | all of it |
| `invited`, used invite, no address | 0, 1, 1, 1 | nothing: here only the second line refuses |

**What it destroys.** In `system.db`: the account, its primary address, its invite and every row of `device_index` of the account. One such row is expected, because a link and a recovery both ask for an `active` account (*read*: `joining.rs:540`, `:582`).

**Why these four tables are all** (*read* in `001.sql` to `003.sql` and `admin.rs`, then *worked out*). Four columns refer to `account`: `device_index.account_uuid`, `invite.account_uuid`, `invite.created_by` and `address.account_uuid`. An `invited` account has made no invite, since a caller must be `active` (`admin.rs:426`). The address goes first (decision 6). No `intent` waits for it: a limit is ordered only for an `active` or `suspended` account (`admin.rs:387`), and the other kind is a member's own call. Audit entries have no reference and stay.

**No mail is lost.** Only after the activation the device "makes the mailboxes and sends its first KeyBundle" (`070:104`), and until an account has a KeyBundle "its mail gets `451`" (`088:85`). So an `invited` account holds no mail, with an address or without.

**What it is.** An administrator's function through `InviteScope`, which only `vault-core` names (`xtask/layers.txt:115`). It is no member's own action, so it is no sixth case of the `system.db` rule of `CLAUDE.md`. It reads nothing in the account's own database.

## What it costs

- **A client that means an unused invite may meet a used one.** Until now `forbidden` stopped it. Now a device that joined a moment before is removed, and the answer is the same `destroyed` (O6).
- **To invite the same person again takes two calls.** `create` runs before `destroy` in one call (`joining.rs:131-142`), so a `create` for the same login is refused there with `invalidProperties` `["login"]`.
- **The person in between loses the enrolment.** Their `/enrol/activate` is refused, and they need a new invite, a new device id and new words. Sent again, the body of `/enrol/account` no longer gets the `204` of `070:123`, but the `401` for an unknown key (`070:81`) (*worked out*).
- **Any administrator can do this to any invited member,** not only to those whom they invited.
- **It cannot be undone.**

## Changes

### Change 1: SCR-070, decision 4 (`070:57`)
- **Now:** "**The invite of an account that a device has joined stays,** also after it ran out, for as long as the account: `/enrol/activate` asks for `used_at`."
- **Proposed,** added after it: "An account that was never activated can be ended (decision 10). Its primary address, its devices and its invite go with it, and what it has in the other two files belongs to nobody, like the rows of a broken enrolment."
- **Why:** decisions 1, 5 and 6.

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
- **Proposed:** "`destroy` withdraws an unused invite, and ends an account that is still `invited` and whose invite is used."
- **Now:** "9 `inviteWithdrawn` (no detail)"
- **Proposed:** "9 `inviteWithdrawn` (no detail; also for an account that was ended, and the entry does not say that a device had joined)"
- **Why:** decisions 1 and 3.

### Change 5: SCR-101, point 6 (`101:128`) and O-17 (`101:392`)
- **Now** (`101:128`): "A role that the caller may not give, or an invite that the caller may not withdraw, is `forbidden`, and so is withdrawing a used invite."
- **Proposed:** "A role that the caller may not give, or an invite that the caller may not withdraw, is `forbidden`, and so is withdrawing a used invite, unless its account is still `invited`: then the account is ended, and its id stands in `destroyed`. No other id of the call is held up by a refused one."
- **Now** (`101:392`): "a used invite is `forbidden`"
- **Proposed:** "a used invite is `forbidden`, unless its account is still `invited` (SCR-106)"
- **Why:** decisions 1 and 6. This reverses a part of a ruling of the same day.

### Change 6: B1.2, INV-11 (`spec/SPEC.md:204`). **Needs the CEO's yes; not in force until he gives it**
- **Now:** "No member or admin can read, enumerate or modify another account's mail, keys, devices or metadata", and after it the two sentences that SCR-073, change 5, adds (`073:128-129`).
- **Proposed,** added after those: "An administrator may also end an account whose invite was used and that was never activated, with its devices, its invite and its address. Nothing of it is read."
- "Nothing of it is read" is meant of the account's mail, keys and devices. The call itself looks at the role and the state of the account, at `used_at` and at whether it has an address, and returns none of them.
- **Why:** O1.
- **Invariants and tests:** INV-11; tests 1, 6 and 8.

## Tests a build card must carry

1. Owner, administrator and member against each role and each state, with the invite used and unused. **An `active` account with a used invite is `forbidden`, and no row changes.**
2. Before the invite's `expires`, at that second and after it.
3. Against `activate` from two threads: the account is active and whole, or nothing of it is left. The same with the guard taken out must fail.
4. Afterwards the login can be invited again under a new id. `first_device` and `activate` of the old id are refused.
5. One entry 9 with the caller as actor. The same call again: `notFound`, and no entry.
6. An invited account, once with a used invite and once with an unused one: it goes with its address, and the login **and the address** can be made again under a new id. With an alias put there by raw SQL: `forbidden`, and every row stays.
7. A crash at every step: every row and no entry, or none of the rows and one entry.
8. One refused id holds up no other: a call with an account that has an alias, an `active` one and one that can be ended ends the last.
9. `answer` gives `false`: nothing changes.
10. A `create` for the login of the account that the same call ends: refused with `invalidProperties` `["login"]`, while the end goes through. A second call makes the invite.

**On the card that builds the look into `device_index` at the handshake (T20c5, over T38a):** a certificate whose device has no row is refused like one of a revoked device. B5.11 has that revocation "goes through `device_index`, which the vault checks at the handshake" (`spec/SPEC.md:851`), and after an end there is no row.

**A merged test changes:** `only_an_unused_invite_is_withdrawn` (`crates/inkfold-tenancy/src/system/tests/joining.rs:524`) asserts `forbidden` for account `0x10`, which is `invited` with a used invite. That is true no longer. T32c7 activates this account before the call, so that the case stays `forbidden` and the name stays true, and gives the ended account a test of its own. The other four refusals stay.

## What this does not change

What `init --new-owner-invite`, `remove_owner` and the clean-up of unused invites that ran out are for, and whom they reach. They change in one point, by SCR-003, part a: **the clean-up takes the address too, in `remove_unused`, for both of its callers, and `remove_owner` takes it first.** Nor does this change `Account/set` and `Account/offboard`; the order of the set errors of a new invite; `notFound` for an id without an invite; the wire form of `Invite/set`.

## O1: INV-11, open with the CEO

The CTO first held INV-11 as untouched and has ruled with the check that its words are touched. **The CEO was asked on 2026-12-30 and has not answered.** The question now has the address in it, in place of the one first put to him (SCR-003, "To tell the CEO").

- **For a sentence and his yes.** The words are "modify another account's mail, keys, devices or metadata", and the call deletes the device rows, the address, the stored `aik_pub` and the account row of an account that a person has joined with keys of their own. SCR-073 gave the CTO's words to what B5.10 names, and took to the CEO what it does not name; his yes was read as "the two things named and nothing more" (`073:131`). B5.10 is silent on withdrawing. No answer of his in `docs/company/decisions.md` covers it.
- **Against.** SCR-070 has INV-11 "applied and not changed" (`070:7`), although an unused invite takes its account row with it, and `070:130`, accepted, has the inviter end such an account. New are only the device rows and the key, and nothing is read. The address goes with an unused invite too (SCR-003, decision 3).
- **Why the first weighs more** (*judgment* of the check, about 75%). `070:130` is half a sentence in a note on costs, without a method and without a question to anybody. An invariant is not widened by it.
- **What would change it:** a word of the CEO that the administrator's invites in B5.10 cover accounts that never became active.
- **If he says no,** this request is not accepted as it stands, and such an account keeps its login.

## The other points, ruled by the CTO on 2026-12-30 after the check

| # | The two texts | The ruling |
|---|---|---|
| **O2** | Decision 6 refused an account with an address. SCR-088 (`088:85`): "An invited account may have rows". Such an account would have held its login for good, and with SCR-003, part a, **every** invited account has an address. `plan/status/T32c5.md:66` asks of the card that first writes an address that it "has to remove the row with the invite" | **Settled by SCR-003, part a** (its O2): the address goes with the account, for a used invite and an unused one. Only an address of another kind is refused (decision 6) |
| **O3** | Decision 5 leaves the rows to T35b. SCR-070 (`070:57`): "T35b removes them." The card has only accounts that go "`offboarding` → `deleted`", and is "not to be released" (`plan/tasks/T35.md:40-42`). Here the leftovers are a whole login record, a recovery key, a device key and the account's file | T35b's outline gains them, at acceptance. Until then they open nothing (`070:57`: "none can log in") and take room |
| **O4** | SCR-072 (`072:67`): "**Deleting one** needs a kind of its own, which comes with T35b": an `intent`. This request deletes an account without one | No `intent`. It finishes work across files after a crash; here one transaction writes one file, and what is left elsewhere is left on purpose. `072:67` is read as speaking of an account with a mailbox. `070:146` removes an account without an `intent` already |
| **O5** | An administrator never may "undo a revocation" (`070:158`). If a device of the account was revoked before, its row goes too | Accepted. An unknown device is refused at a login like a revoked one, its account is gone, and a new enrolment needs a new invite. For certificates the condition under "Tests" holds |
| **O6** | The table lets both see "used or not" (`070:157`), but no method shows it: `Account/get` has no such member (`073:60-68`), and `destroyed` does not say it | **Owed:** a way to see it, by a request of its own. Until then the client says before every `destroy` that a device which has joined is removed too. **That rule has its home in T51n** (`plan/tasks/T37.md`, section 4), beside its deliverable 5, which makes an invite for somebody else; it has no deliverable for `destroy` yet. T51n carries the call and the rule. The warning as a person sees it is owed to the client card that builds the screen, and to the command of `inkfoldmail-admin` if one withdraws invites |

## Effects elsewhere

- **T32c7** (`plan/tasks/T32.md`) builds this. It waits for the CEO's answer and then for the acceptance. It follows this request as it stood before the amendment, so it has to be corrected first, there and not here (the list is SCR-003's, for the card as it is on `main`):
  - **"Waits":** the new card in `inkfold-tenancy` of SCR-003, part a, too, because "exactly one row of `address`" holds only once an invite makes one;
  - **ruling 6:** decision 6 as above;
  - **deliverable 1:** "**but if its account has an address it is refused too.**" goes;
  - **deliverable 2:** the conditions and the counts of the four statements; the paragraph that keeps the condition on `address` out of `remove_unused` goes;
  - **deliverable 4:** the order is `address`, `device_index`, `invite`, `account`; `remove_owner` deletes the same four;
  - **test 9:** as test 6 above, with the alias as the case that is refused, and other ids of the same call that go through. **Test 1** also compares the address of each target after a refusal. **Test 10:** the merged tests pass with the address among the rows;
  - **"Tests can fail":** the state and `used_at` left out of the statement on `address`, one at a time; the condition on an address of another kind left out of each of the first three statements, one at a time (the test looks at the rows with the second line taken out, or that line hides the fault); the count check left out (an invited account without an address, put there by raw SQL, must stay whole); `address` not first.
- **T37e** answers `destroyed` or `forbidden` as above. **T20c5:** the test of a certificate without a row. **T51n:** the call, the rule of O6, and that inviting again takes a second call. The visible warning: as O6 says.
- **At acceptance,** which needs the CEO's yes first:
  - the rows in `docs/company/decisions.md`: his answer in his words, and the acceptance;
  - a pointer in the status lines of SCR-070, SCR-073 (INV-11) and SCR-101, and in their paragraphs of `scr/README.md`; the status here;
  - **T35b's outline** (`plan/tasks/T35.md`): what an ended account leaves in `auth.db` and its file;
  - the lines on T20c5 and T51n in their cards.
- **Owed, each by a request of its own:** a trace in the log that the invite had been used (decision 3); a way to see "used or not" (O6).

## Not checked

- No Rust was run. The SQL ran in Python's SQLite (3.50.4), not in the library that rusqlite bundles, and `activate` was not tried against it from two threads. That `activate` and this call exclude each other is *read* in the code and *worked out*.
- What `vault-auth` does with rows of an account that `system.db` does not know, and whether the start of `vault-core` meets the file that is left. A broken enrolment and `remove_owner` leave the same today.
- What `vault-core` answers after such an end is worked out from SCR-070; T37e is not built.
