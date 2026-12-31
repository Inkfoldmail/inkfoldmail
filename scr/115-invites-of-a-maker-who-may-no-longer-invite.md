# SCR-115: What happens to the invites of an account that is offboarded or suspended

- Status: **proposed**, 2026-12-30. The CEO answered the one question below with yes on 2026-12-31 (the decisions log); the CTO's acceptance is still owed. Nothing here is in force. It stayed proposed for the CEO's answer on one question, now given: whether an invited person may learn, from an invite that no longer works, that the administrator who invited them is suspended. Nothing is built on that point
- Author: drafted by an agent for the CTO
- Spec sections changed: B5.7 and B5.10 through SCR-070 (decisions 5, 6, 7 and 10, and its test 6). No byte of a form changes
- Protected parts touched (B0.9): "JSON strictness and the error model (B5.6)": two answers that exist are given in one more case. INV-4's words do not change; what an invite opens is only narrowed
- Invariants: **INV-11** (its words do not change; see the known cost under "INV-11")
- Ruled by the CTO, 2026-12-30: rule (c), all four pieces. The request as a whole is still proposed; the channel that the check in `activate` opens is with the CEO (see "Open questions")
- Amends: SCR-070. Stands beside SCR-106 (proposed) and does not build on it
- Line numbers: `main` at `59e41196`. `joining.rs` and `admin.rs` are those of `origin/420-t35a` at `b7ef0411` (pull request 299, merged, in train 5), in `crates/inkfold-tenancy/src/system/`

*Read* is in a file. *Worked out* is a step of logic. *Judgment* has no source. Nothing was run.

## What happens today

- An invite is found by its key and its expiry alone (`joining.rs`, `SystemDb::invite`, line 348; *read*). `created_by` is stored (`joining.rs:323`) and no path that uses an invite reads it. Its one reader is `remove_owner`, which looks for `created_by IS NULL` (*read*).
- `offboard` (`admin.rs:393`) sets the state, revokes the target's own devices, kills its addresses and writes entry 7. It touches no invite (*read*). `set_accounts` does the same for suspension: state and entry only.
- **An unused invite** works for up to 86,400 s from its making (`101` point 5). So an owner who made an owner-invite and is then offboarded or suspended can still enrol with it.
- **A used invite whose account is not yet active is worse, and has no end** (*read*, then *worked out*). Activation asks that `used_at` is set and that the account is `invited` (`joining.rs:492` on). It reads neither `expires` nor `created_by`, and SCR-070 has it so (`070:102`: "so never before the third write"; its test 6: also when the invite has run out). The maker drew `s` (`070:21`), so the maker can enrol with their own invite, keep the words, and not activate. After the offboarding nothing has touched that account or its device, and `/enrol/activate` with the recovery key makes it an `active` owner. No call today can end it: withdrawing a used invite is `forbidden` (`101:128`), `Account/set` and `Account/offboard` take no `invited` account (`073:75`, `073:80`). **Where this is true:** in `inkfold-tenancy` and in the accepted texts. **No program serves it yet:** on `main` and on pull request 299 nothing serves `/enrol/*` or `Invite/set` (outside tests, only the wire types of `inkfold-wire` and `inkfold-tenancy` itself name them; `xtask/layers.txt:121-122` lets only `vault-core` call). And for now "the real vault answers `x:edgeUnreachable`" to every enrolment (`070:126`). Nothing else ends such an account: in particular `Account/set` cannot activate or change an `invited` one (`admin.rs:637-645`), so `activate` is the only way from `invited` to `active`, and a check inside its transaction closes the path.
- **What is not covered by any option here:** an account that the maker had activated before. It is an `active` account like any other; another owner sees it in `Account/get` and its `inviteMade` entry in the log, and can suspend or offboard it.
- `plan/status/T35a.md:58-59` owes a request for "unused invites made by an account that is offboarded or suspended". That line covers only the unused case; the used, not activated one is not on it, and this request has both.

A member makes no invite (`set_invites` asks for an administrator). So a maker is an owner or an administrator, or was one.

## Options

| | What | Closes unused | Closes used, not activated | Reversible with the suspension | Writes |
|---|---|---|---|---|---|
| **a** | Offboarding removes the maker's unused invites, same transaction | for offboarding | **no** | – | deletes `invite` and `account` rows, adds entries |
| **b** | The same at suspension | yes | **no** | **no** | the same |
| **c** | **The invite counts only while its maker may still make it** (asked at use and at activation) | yes | **yes** | yes | none |
| **d** | Nothing; the operator is told | no | no | – | none |

**Ruled by the CTO, 2026-12-30: (c), all four pieces.** An invite counts only while its maker is active and may still give that role, checked at the look-up, at the first device and inside the transaction of `activate`. No deletion and no write. Suspension, demotion and offboarding of the maker all stop it; a suspended maker who comes back makes it count again (an unused invite only if it has not run out). (a), (b) and (d) are not taken. One operator step stays for what no option reaches: after someone leaves, another owner reviews the accounts whose `inviteMade` entry names the leaver as actor, since an account activated before the leaving stays as it is.

Why, as drafted (*judgment*):

- `073:113` has "No device is revoked and no token ended, so `active` gives everything back". (b) breaks that: a removed invite does not come back. (c) keeps it.
- Offboarding has no way back (`073:115`), so under (c) its invites are dead for good without a deletion. What (c) leaves: an unused invite runs out within a day and the next new invite clears it (SCR-070, decision 4), and another owner can withdraw it at once. A used one keeps its account `invited` and its login taken; only SCR-106 (proposed) would end it.
- *What would change it:* a wish to free the login at once at an offboarding (then add (a) on top); SCR-106 accepted (then another owner ends the dead accounts by `destroy`).

### The pieces of (c), all ruled by the CTO

| Piece | What |
|---|---|
| c1 | refused at use (look-up, first device) while the maker is suspended |
| c2 | the same inside `activate` |
| c3 | the same for an offboarded maker (the same condition, `state='active'`) |
| c4 | the role half: a demoted maker |

### The rule of (c)

A maker **may still make** an invite if their account is `active`, and is `owner`, or is `admin` and the invited account is `member`. That is `reaches` (`joining.rs`, "Whom an administrator may invite") read again at use. An invite with `created_by` empty (the first owner's, `070:56`: "`created_by` is `NULL` only for the first owner") is not asked.

The role half covers a demotion, which is the same hole: an owner made an administrator or a member would otherwise keep a working owner-invite. Its cost is under "Costs".

```sql
i.created_by IS NULL OR EXISTS(
  SELECT 1 FROM main.account AS m JOIN main.account AS a ON a.uuid=i.account_uuid
  WHERE m.uuid=i.created_by AND m.state='active'
    AND (m.role='owner' OR (m.role='admin' AND a.role='member')))
```

Asked in three places:

1. `SystemDb::invite`: only for an unused invite (`used_at IS NOT NULL OR ...`). Refused is "no invite".
2. `first_device`, inside its transaction, **after** the branch for the same body and before the device is added: `NoInvite`. So an honest repeat still gets `204` (`070:110`).
3. `activate`, inside its transaction, only on the step from `invited` to `active`: `Forbidden`. A second call for an active account stays `204` (`070:102`): the maker no longer matters.

### What changes in accepted text

| Where | As it stands | Proposed |
|---|---|---|
| `070:81` | "An unknown, expired or withdrawn key is answered exactly as an unknown device at a login" | add after "withdrawn": ", and the key of an unused invite whose maker may no longer make it," |
| `070:102` | "**It is refused with `403` `forbidden` unless the invite is used** (`used_at` is set)" | add: "An `invited` account is refused with `forbidden` also while the maker of its invite may no longer make it (not `active`, or the role no longer allows the invited role)." |
| `070:162` | "**And nothing ends the key:** whoever made an invite can sign another enrolment binding with it at any time." | unchanged; add before it: "An invite opens nothing while its maker may not make it." (The binding is the edge's half, not decided there) |
| `070:57` | "**The invite of an account that a device has joined stays,**" | unchanged |
| `070:123` | "That finishes the work wherever it stopped, and gets `204` until the invite runs out." | "... until the invite runs out. If the maker may no longer make it before the third write, the same bytes get the answer of an unknown key." A repeat after the third write stays `204` |
| `070:221` (test 6) | "after the third: `204`, also when the invite has run out meanwhile" | add: "but `forbidden` while the maker may no longer make the invite" |

Also added to SCR-070, decision 5: **"`created_by` is never changed after the insert, and a maker's row is never deleted while an invite names it."** An empty `created_by` is the exemption of the first owner, so a later card that purged a deleted account and emptied the column to satisfy the reference (`003.sql:3`, no `ON DELETE`) would turn that maker's invites into the first owner's.

**INV-4's words do not change.** `101:128` is unchanged: who may withdraw what stays.

### What (a) and (b) would have taken (not ruled)

- **The function exists but does not do this yet.** `remove_unused(transaction, which, parameter)` (`joining.rs:255`, private) takes an SQL fragment. It deletes every invite that matches it, is unused (`used_at IS NULL`), whose account is `invited` and has no device; then those `account` rows; it returns the **count**, and writes **no** audit entry. Its two callers pass `expires<=?1` (line 170) and `account_uuid=?1` (line 213). **None passes `created_by`.**
- (a) needs: the fragment `created_by=?1`; the ids returned instead of the count (entry 9's target is the invited account); `pub(super)`; in `offboard_in_steps`, after the state is set, one `audit::append(.., Some(actor), invited, Action::InviteWithdrawn)` for each (`070:160`: "9 `inviteWithdrawn` (no detail); the target is the account"). With SCR-003, part a (part a accepted, `scr/003-domains-and-addresses.md`, status line; not built in this code), the `address` row goes first (`scr/003-domains-and-addresses.md`, "For an unused invite").
- A sentence for `070:158` ("an unused invite of a member" is all an administrator may withdraw) and for `073:114` ("In one transaction: the state; every device revoked; every address `killed`; the audit entry"): an administrator who offboards a member that was an owner when it made an owner-invite would otherwise remove an invite they could not withdraw. Proposed: the offboarding removes all of them, and `070:158` says that this is no withdrawal by the caller. The other choice (remove only what the caller reaches) leaves the owner-invite working.
- (b) needs the same in `set` (`admin.rs:587`), and `073:113` reworded, since `active` no longer gives everything back.

### (d): what the operator is told

A sentence in the card's status file under "For the operator's guide" (there is no guide file yet): "After you suspend or offboard an owner or administrator, look in the log for `inviteMade` entries by that account and withdraw each invite that is still open." It does not help with a used invite: that withdrawal is `forbidden`.

## `system.db`, INV-11 and the owner

- **`system.db`:** (c) adds no write, no column and no new case of the rule of `CLAUDE.md` "no account-scoped code writes `system.db`, except in the five cases". (a) and (b), not taken, would have written through `AdminScope` (`xtask/layers.txt:119`), which is administration and not account-scoped code.
- **INV-11.** The check sits in `Joining`, the type for a member's own calls (`xtask/layers.txt:122`), and in the look-up. **The server looks at another account's role and state and returns none of it.** The precedent is SCR-106 (proposed, `106:134`): a call that "looks at the role and the state of the account, at `used_at` and at whether it has an address, and returns none of them" is not counted there as reading; what that request put to the CEO is its deletion (`106:163`, its O1).
- **Known cost: a channel (open with the CEO; see "Open questions").** The holder of a used invite gets `204` at `/enrol/account` (the same body) and then `forbidden` at `/enrol/activate`. A used invite cannot be withdrawn, so that `forbidden` means that the maker's state or role changed; asked again later, it shows when a suspension starts and ends. So a person who is no administrator can follow that much of one account's state, which SCR-073 gives to administrators.
- **The CEO:** see "Open questions": whether the channel above is allowed is his (the account-data rule). Apart from it: no money, account, DNS or key, no deletion and no new right; an invite only gives less.

## Costs of (c)

- An invited person whose maker is suspended cannot enrol or activate until the suspension ends. An unused invite may run out meanwhile.
- **The role half and offboarding, plainly:** an honest invitee who had already enrolled when the maker was offboarded or demoted stays `invited` for good, with the login taken and 24 words written down for nothing, until SCR-106's removal exists; SCR-106 is proposed and waits for the CEO. An unused invite of such a maker is dead too: an owner makes a new one under a new id. Accepted by the CTO.
- The invited person is not told why. At the look-up the answer is that of an unknown key, **and it counts as a wrong try**: B5.7's 30 attempts an hour for an address count requests "whose key is unknown or whose signature is wrong" (`070:84`). So an honest invitee who retries while the maker is suspended uses those up.
- The look-up does one more read only for a key that is stored (the maker's row). `crates/inkfold-authsvc/src/gate/joining.rs:85-87` asks: "Do the same work for every key, also for one that is not there." One statement holds the condition, so the extra work is small; it is not measured, and it is a difference.
- A stop between the first and the third write leaves rows in `auth.db`, as an invite that runs out does.

## Owed

- A way for another owner to end an `invited` account. That is SCR-106 (proposed; with the CEO for its deletion). This request does not decide it.

## Open questions

1. A person who is no administrator learns from `204` and then `forbidden` that the maker of their invite is no longer active. SCR-073 gives an account's state to administrators. Whether that is allowed is the CEO's (the account-data rule); this request is not accepted before his answer. Nothing is built on rule (c) for that channel until then.

## Tests (c)

| Test | The fault it must notice |
|---|---|
| `inv_4_an_invite_of_a_suspended_maker_opens_nothing_until_they_are_active` | the condition missing at the look-up or in `first_device`; a removal in place of a refusal |
| `inv_4_a_used_invite_of_an_offboarded_maker_is_never_activated` | the condition missing in `activate` |
| the same for a demotion: owner to admin and to member, against an owner-, admin- and member-invite | the role half missing or too wide |
| the same body again after the maker is suspended: done; `activate` of an already active account: done | the check placed too early |
| the first owner's invite (`created_by` empty) enrols and activates | `NULL` treated as "no maker" |
| the maker suspended between the look-up and `first_device` | the condition only outside the transaction |
| a refused call changes no byte of `system.db` | a write before the check |
| no call of administration changes `created_by` or deletes the row of an account that an invite names (suspend, demote, offboard the maker; the columns compared before and after) | the column emptied or a maker's row removed, which would make the invite the first owner's |
| the refusal at the look-up is answered as an unknown key | an answer of its own, which tells a stranger that the key is stored |

For (a), if ruled: offboarding removes the invite, its account and writes one entry 9 each; a crash before and after the commit; an invite of another maker and a used one stay; `answer` false: nothing.

## The card

**T35c**, a follow-up of T35a. S, 🔴 (authorisation). It covers the unused case that `plan/status/T35a.md:58-59` owes and the used, not activated case, which that line does not name.

- **Depends on:** this request accepted. (c) needs no line of pull request 299; the offboarded state can be set by the test. T32c7 (SCR-106) and the cards of SCR-003, part a, change the same file, so one goes after the other.
- **Owns:** in `joining.rs`: `SystemDb::invite`, `first_device_in_steps`, `activate_in_steps`; `crates/inkfold-tenancy/src/system/tests/joining.rs`; `plan/status/T35c.md`.
- **Merged tests, read in part and not run:** none is expected to change. In `inkfold-tenancy/src/system/tests/joining.rs` (`b7ef0411`) the tests that suspend `anna`, the maker, call only making, withdrawing, `further_device` and `recovered_device` (lines 253-282, 750-760), and the loop over states at activation (lines 701-711) changes the invitee. `first_device` or `activate` are also called in `inkfold-admin-api/src/handlers/tests.rs` (lines 94-128, 551) and in `inkfold-authsvc/src/gate/tests/offboarded.rs` (lines 31-67, new in pull request 299): at each join the maker's own `set_invites` had just succeeded, which asks for an active caller (`joining.rs:129`), or the invite is the first owner's. `tests/admin/offboard.rs` calls neither by name. Only the fixtures of these files outside `tests/joining.rs` were read (by the check).
- **Acceptance:** the tests above; `cargo mutants` on the three functions.
