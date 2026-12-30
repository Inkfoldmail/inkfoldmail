# SCR-073: The administration methods

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29, after a Fable 5.2 check and its delta check.** **What rests on question B is accepted: the CEO's answer of 2026-12-29** (the row "An administrator may revoke another member's devices and stop their addresses" in `docs/company/decisions.md`): the second sentence of change 5, and every row, shape and effect of `Device/revoke` with `"install"` and of `Account/offboard`. **It does not allow an administrator to add a device, set a password, recover an account or read a member's mail, keys, device names or labels.** No card is released by it. Change 7 is SCR-082's
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.10 (which methods V1 has, their shapes, who may act on whom, the example), B5.6 (the authorisation table for administration), B2.1 row A9 and INV-11 (words)
- Protected parts touched: "JSON strictness and the error model (B5.6)": no new error name, one new member object. **INV-11: change 5**
- Human review needed: the CEO for question B (change 5): answered yes on 2026-12-29. No cryptography
- Replaces: SCR-061, section 15 (`scr/061-jmap-methods.md:607`), and the row on AF-33 (`:682`): the key of the authorisation table (change 2)
- Sources: B0.2, B2.1, B5.6, B5.10; SCR-038 decision 2, 053, 060, 061, 072 (accepted); T18 OP-11; AF-33; the decisions rows of 2026-12-28 on organisation recovery and on suspension; the CEO's answers of 2026-12-29 on the web app. ADR-013, 017, 018, 019 are **Proposed**

It takes over the part of SCR-009 (not written) that T34 and T35 need. *Observed*, *worked out*, *judgment*, *recalled* as in SCR-061.

## Summary

B5.10 names the administration methods and shows one call. SCR-061, section 15, left their shapes to a later request. This is it, with the smallest set that runs an organisation: see the accounts, suspend, change a role or a limit, read the log; and, by the CEO's yes on question B, revoke a device and begin an offboarding.

## Change 1: which methods V1 has

| Method of B5.10 | V1 | Why |
|---|---|---|
| `Account/get`, `/query`, `/set` | yes | |
| `Device/revoke` with `"install"` | yes, by the CEO's yes on B; `forbidden` until T35a is built, as today | |
| `Account/offboard` | the start only, by the CEO's yes on B; `unknownMethod` until T35a is built | The deletion waits: T35b |
| `AuditLog/query` | yes | |
| `Domain/get` | yes | |
| `Domain/set`, `Address/get`, `Address/set` | `unknownMethod` until SCR-003 | How a route is made is not accepted, and the vault holds only an HMAC of an address: an administrator would see a list of numbers |
| `Invite/set` | `unknownMethod` until SCR-070 (proposed), which gives its shape | |
| `Install/get`, `/set` | `unknownMethod` until O-31 and SCR-033 | The configuration is signed by the owners' key (B5.9), so a method cannot change it |
| `OrgRecovery/get`, `/set` | **`unknownMethod`, no code** | The CEO, 2026-12-28: "No organisation recovery in V1" |

## Change 2: the door

- An administration call has `accountId` `"install"` and needs `urn:x-inkfoldmail:admin` in `using`. **`"install"` chooses the list:** with it a name is looked up among the administration methods first, without it among the 24 of SCR-061. So `Device/revoke`, which is in both (AF-33), has one meaning for each `accountId`, also when `using` has both capabilities.
- **This replaces a sentence of an accepted request.** SCR-061, section 15: "the authorisation table is keyed on capability **and** method". `using` can name both capabilities, and then that key gives two rows for one call. The capability is still asked for; `accountId` decides. *Worked out*, high confidence.
- `Mailbox/get` with `"install"` stays `forbidden`. `Account/get` with an account id is `unknownMethod`: without `"install"` no such name exists. A name that is in neither list is `unknownMethod`. `Device/revoke` with `"install"` and without the admin capability in `using` is `forbidden`, as today.
- **Who sees the capability.** The Session shows it to every caller once the server has the methods (`Served`, T18b1), since a member may use four of them: `Account/get`, `Account/query`, `AuditLog/query` and `Domain/get`. It stays out of `accountCapabilities` (SCR-060).
- The order of refusals is that of SCR-061, 1.7: method, row, role, account, number of objects. The door counts `ids` of `Device/revoke` and `Account/offboard`.
- **The table** is `&[(AdminMethod, Role, Reach)]`, one row for each method **and** role: 15 rows for the five methods that do not rest on B, and 6 more with T35a. A missing row is refused, and CI fails on it.

| Method | owner | admin | member |
|---|---|---|---|
| `Account/get`, `/query` | all | all | self |
| `Account/set` | all but self | members | none |
| `Device/revoke` (B) | all but self | members | none |
| `Account/offboard` (B) | all but self | members | none |
| `AuditLog/query` | all, but `reuseRevoked` only about self | the same | entries about self |
| `Domain/get` | all | all | all |

  One exception to "all but self": an owner may change the `quotaBytes` of the own account.
- **Three things are narrower than B5.10** (*judgment*, high confidence). (1) An administrator acts on members only, not on an owner or another administrator. B5.10 only bars "granting owner or admin"; without this rule an administrator could suspend every owner. (2) Nobody changes the own role or state. A member who calls `Device/revoke` with `"install"` is `forbidden` and uses the own `accountId`. (3) An offboarding kills every address at its start, where B5.10, step 2, lets the administrator choose for each (change 4).
- **There is always an owner.** The caller's role and state, and the standing of the calling device, are read again **inside the write transaction**. Two owners who demote each other at the same moment: the second is no owner any more and is `forbidden`. Two owners who revoke each other's only device: the second call comes from a revoked device and is `forbidden`, so one owner can still log in. So no count of owners is needed (*worked out*).

## Change 3: the shapes

Rules of SCR-061, section 1. No type here has a `state` (D1). **The example of B5.10 therefore changes in three places:** it loses `"newState":"s91"`; its id `u7K` takes the form of SCR-053; and its patch, `{"state":"suspended","quotaBytes":10737418240}`, becomes `{"state":"suspended"}`, since a limit has a patch of its own (below). The first two examples below are the new text.

**Account**

| Member | Type | Set by `/set` | Meaning |
|---|---|---|---|
| `id` | account id | no | |
| `login` | text | no | |
| `role` | `owner`, `admin`, `member` | yes | |
| `state` | the five of B5.10 | `active`, `suspended` | |
| `quotaBytes` | integer | yes | The limit in force |
| `quotaPending` | integer or `null` | no | A limit that was ordered and has not taken effect yet |
| `updated` | integer | no | Seconds since 1970 |

There is **no member for the storage used**, for device ids, for aliases or for the last login. SCR-038 lets an administrator learn only that "the mailbox holds more than the new limit".

- **`Account/get`**: `ids`, or `null` for all. More than 256 for `null`: `requestTooLarge`, then the client asks `/query`. For a member `null` gives the own account, and another id is `notFound`, the same as one that nobody has.
- **`Account/query`**: `position` (0 or more), `limit` (1 to 256, optional). Answer: `accountId`, `position`, `ids` in the order of the ids, `total`. No filter: a client has at most a few hundred accounts and sorts them itself.
- **`Account/set`**: `update` only. Patch keys `role`, `state`, `quotaBytes`. **A patch with `quotaBytes` has no other key,** else `invalidArguments`: a limit can be refused by the other database after the rest is done, and an entry is done whole or not at all.
  - Set errors, in order: `notFound` → `forbidden` (reach; an administrator who grants `admin` or `owner`) → `invalidProperties` `["state"]` (only `active` ↔ `suspended`) → `invalidProperties` `["role"]` (the account is `invited`, `offboarding` or `deleted`) → `invalidProperties` `["quotaBytes"]` (the same three states, since an invited account may have no mailbox yet and gets its limit with the invitation; or the mailbox holds more than that).
  - `updated` with `null` for a limit means that the order is taken. If the account's database was busy, `quotaPending` shows it and the vault goes on trying. The call tries each limit once and stops trying after 10 s (*judgment*).
  - `role` and `state` of a whole call are one transaction in `system.db`, with their audit entries.
  - Ruled by the CTO, 2026-12-30, corrected the same day: if a later part of the call fails after limits were ordered, the call is the method error (`forbidden` or `serverFail`); the orders stand; one that took effect is in the log, one that waits shows as `quotaPending` and is logged (`quotaChanged`) when it takes effect; whoever may still read the accounts sees it through `Account/get` or the log (after `forbidden` that is usually not the caller, but another owner).
- **`Device/revoke`**: the shape of SCR-061, section 10. An unknown id, and one outside the caller's reach, are both `notRevoked` `notFound`. **It may take the last device**, unlike a member's own call. The administrator gets the id from the member; no method lists it.
- **`Account/offboard`**: `accountId`, `ids` (1 to 16 accounts). Answer: `offboarded` (ids), `notOffboarded` (id → set error: `notFound`; `forbidden`; `invalidProperties` `["state"]` unless `active` or `suspended`).
- **`AuditLog/query`**: `before` (a `seq`, or `null` or absent for the newest), `limit` (1 to 256, optional). Answer: `accountId`, `list`, `hasMore`. An entry has `seq`, `at`, `actor` (account id or `null`), `action` (SCR-072, change 5), `account`, `role`, `quotaBytes`; the last two are `null` unless the action has them. The id of a device is not shown. The entry `reuseRevoked` is given only to the account it is about (SCR-072, change 5).
- **`Domain/get`**: `ids` or `null`; `id` (text of the number), `name`, `state`.

```json
["Account/set",{"accountId":"install","update":{"10111213-1415-1617-1819-1a1b1c1d1e1f":{"state":"suspended"}}},"a0"]
```
```json
["Account/set",{"accountId":"install","updated":{"10111213-1415-1617-1819-1a1b1c1d1e1f":null},"notUpdated":{}},"a0"]
```
```json
["Account/get",{"accountId":"install","ids":null,"properties":["login","role","state","quotaBytes","quotaPending"]},"a1"]
```
```json
["Account/get",{"accountId":"install","list":[{"id":"00010203-0405-0607-0809-0a0b0c0d0e0f","login":"a","role":"owner","state":"active","quotaBytes":10737418240,"quotaPending":null},{"id":"10111213-1415-1617-1819-1a1b1c1d1e1f","login":"b","role":"member","state":"suspended","quotaBytes":10737418240,"quotaPending":null}],"notFound":[]},"a1"]
```
Amended, ruled by the CTO, 2026-12-30: the answer above shows the owner's own account too, as the table of change 2 says.
```json
["Account/offboard",{"accountId":"install","ids":["10111213-1415-1617-1819-1a1b1c1d1e1f"]},"a2"]
```
```json
["Account/offboard",{"accountId":"install","offboarded":["10111213-1415-1617-1819-1a1b1c1d1e1f"],"notOffboarded":{}},"a2"]
```
```json
["AuditLog/query",{"accountId":"install","before":null,"limit":1},"a3"]
```
```json
["AuditLog/query",{"accountId":"install","list":[{"seq":3,"at":1798000000,"actor":"00010203-0405-0607-0809-0a0b0c0d0e0f","action":"accountSuspended","account":"10111213-1415-1617-1819-1a1b1c1d1e1f","role":null,"quotaBytes":null}],"hasMore":true},"a3"]
```
Amended, ruled by the CTO, 2026-12-30: the answer above has `seq` 3 and `hasMore` true, since the two invites are logged before the suspension.

## Change 4: what the two states do

- **`suspended`.** Every request of the account is refused from the next one on (SCR-060, row 9), and its open sockets are closed. No device is revoked and no token ended, so `active` gives everything back. Mail goes on arriving. **The edge does not hear of it yet:** its frame is SCR-005's, so before that a message the vault has already handed over still goes out.
- **`offboarding`.** In one transaction: the state; every device revoked; every address `killed`; the audit entry. *Observed* in `crates/inkfold-authsvc/src/gate.rs`: a revoked device and any state but `active` are both refused, so "Revoke all devices and tokens" (B5.10, step 1) needs no new question to `vault-auth`. The mailbox is kept.
- **There is no way back from `offboarding`** (B5.10 has no such arrow), and the devices would stay revoked. The client says so before it sends the call, and offers "suspend" as the form that can be undone.
- **Killing all addresses at once** is narrower than B5.10, step 2 ("kill it, reassign it to a successor …, or set an auto-reply"). The other two choices need a route, which SCR-003 brings. The row of a killed address stays, so SCR-003 can still let it go to a successor; whether it may is decided there. The rule stands: new mail only, and no key of one account ever goes to another.

## Change 5: INV-11 and B5.10 contradict each other (question B, accepted: the CEO's answer of 2026-12-29)

- *Observed:* INV-11 (`spec/SPEC.md:204`): "No member or admin can read, enumerate or modify another account's mail, keys, devices or metadata". B5.10 (`:788-794`) gives an administrator the accounts, `Account/set` "(suspend, quota, role)", `Device/revoke` "(others)" and `Account/offboard`.
- **What each part rests on:**

| Part | Rests on | Rests on question B? |
|---|---|---|
| suspend, and end a suspension | the CEO, 2026-12-28: "An administrator may suspend an account"; B5.10 | no |
| the limit | B5.10 as it stands; SCR-038, decision 2 (accepted). The CEO's yes of 2026-12-29 is for the store call that sets it | no |
| the role | B5.10 as it stands (ruled by the CTO, 2026-12-29: not on B) | no |
| the list of accounts with login, role, state and limit | B5.10 as it stands, `Account/get\|query`; *reading*: as for the role | no |
| revoke another account's devices; stop its addresses | the CEO's answer of 2026-12-29 | **yes**; T35a |

- **Proposed,** added to INV-11 with this request: "An administrator may list the accounts with their login, role, state and limit, suspend an account, and set its role and limit (B5.10). No administration method returns anything of its mail, keys, device names or labels."
- **Accepted with the CEO's yes to B,** as a sentence of its own: "An administrator may also revoke the devices of another account and stop its addresses."
- **Question B, decided by the CEO on 2026-12-29.** The CTO asked: "May an administrator revoke another member's devices and stop their addresses? I recommend yes." The CEO's answer, whole, to this and two other questions: "yes to all three questions".
  - *The CTO's reading, not the CEO's words:* the two things named and nothing more. **Not allowed by it:** adding a device, a password, recovery, reading.
  - *Not said in the question. The CTO's reading, told to the CEO on 2026-12-29, not answered:* addresses are stopped through `Account/offboard`, which has no way back in V1 (change 4); an administrator may take a member's last device (change 3); an owner may act on administrators and on other owners (change 2).

## Change 6: what is promised about an owner

- The CEO, 2026-12-29: "UI will be on same server, however, the apps can be installed on other devices as well so not sure how that will work" (the row "The browser app: two answers of the CEO" of `docs/company/decisions.md`, on `146-web-page-client`, pull request 117). *The CTO's reading, not the CEO's words:* the web app is a page that the install's own vault serves. Whoever runs the server can change that page and take the key of a member who logs in with it. **So no text may say that an owner cannot read a member's mail.** What is true, and may be said:

> No administration function shows an administrator a member's mail, keys or labels. Administrators act through these functions, and what they do stands in a list that the member can read. The person who runs the server can change its programs, the list and the web page. A member who logs in on the web page trusts that person with the mailbox.

- B2.1, row A9, gains: "with host root also the web page and the audit list". The words of INV-3 and INV-12 belong to SCR-082.

## Change 7: administration from a web session. **Open, for SCR-082**

A web session has no lasting device, and INV-4 binds "every state-changing call" to "a registered, non-revoked device key" (`:197`). Whether a web session has such a key is SCR-082's. Recommendation, on either answer:

| From a web session | Functions | Why |
|---|---|---|
| yes | `Account/get`, `/query`, `AuditLog/query`, `Domain/get` | They change nothing |
| no | `Account/set`, `Device/revoke`, `Account/offboard` | A password typed on a borrowed computer would be enough to lock out or end other people's accounts. An administrator uses a device that is registered |

*Judgment*, medium confidence. What would change it: an administrator who has only the browser; then `suspended` alone could be let in, since it can be undone. **Until SCR-082 is accepted nothing is built for it:** the door knows registered devices only, so every administration call from a web session is refused.

For the member's own methods (T47), with the same mark: `Quota/get`, `Alias/get`, `/set`, `Device/get`, `/set` and `/revoke` could be allowed; `Key/set` should not, since it replaces the keys of every device.

## Tests that the build cards must carry

- **Shapes.** Every example is read and written back byte for byte. `quotaBytes` −1, 2^53, with a second key; `state` `offboarding`; an unknown member; a double key: refused.
- **The matrix, `inv_11_…`:** every method × owner, administrator, member × target self, member, administrator, owner, unknown. The expected table is written out in the test. A refused call changes no byte of `system.db`.
- **The door:** every one of the 24 methods with `"install"`; every administration method with the own account id; `Device/revoke` with each `accountId` and each `using`, before and after its rows exist.
- **At once:** two owners demote each other; two owners revoke each other's only device; an administrator is suspended between the door and the transaction; a limit and an offboarding of one account.
- **Limits:** below the use; busy, then taken by the replay; a crash after every step.
- **Nothing leaks:** a marker in the login, in a label, in an encrypted name and in the mail appears in no log, and only the login in an answer.

## What this does not decide

Routes and successors; making an account; the deletion of an account and what the owners sign for it (ADR-019, proposed); what the edge is told; the command line's way in (`inkfoldmail-admin`, T30); the web session itself (SCR-082).

`Key/set` with `wrappedOpenpgp` and a token from a refresh is `forbidden`, as SCR-081 (proposed) has it. SCR-060 uses `x:passwordLoginNeeded` for the same condition elsewhere; whether the two become one name is not decided here.

## Not checked

No Rust was run, and the examples were written by hand, not by our code; the Fable 5.2 check parsed them. Whether 10 s fits the time limit of a request was not compared with T20c.
