# SCR-061: The arguments and objects of the JMAP methods

- Status: accepted by the CTO under the CEO's delegation, 2026-12-29; checked by Opus 5.6 agents under the CEO's interim rule, the Fable 5.2 read is owed; not reviewed by a cryptographer. **Corrected on 2026-12-29, accepted by the CTO under the CEO's delegation,** with card T02c2 (pull request 100): the order in which a patch of a message is written (3.4), and that `holdUntil` is never negative (section 5). **Read with [SCR-105](105-amendments-from-the-store-and-member-cards.md), 2026-12-30,** which adds a failed commit to 1.5 and who checks what to section 2; its item A, on section 6, is a working reading and open with the CEO
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO
- Spec sections changed: B5.6 (the shape of each method; the example gains two members; `Feedback/set`), B5.5 and `spec/account.sql` (table `submission`; two new indexes on accepted tables; table `submission_key`; what the sweep and `fsck` ask), B5.4 (when `sending` begins, and the repeat after a deferral), B5.7 (what a client does when revoked)
- Protected parts touched (B0.9): "JSON strictness and the error model (B5.6)": new error names and their level. "The commit ordering and `/changes` design (B5.5)": the arguments of `/changes`, one write transaction for a `/set`, and the sweep; the commit protocol for mail and the states stay
- Human review needed: none beyond the CTO for the shapes. No cryptography is chosen here. What waits for O-10, O-13, O-20 or O-23 waits for B6.9. **Not reviewed by a cryptographer**
- Sources: B5.2, B5.4 to B5.8, B5.10, B5.11; SCR-007 part 1, 036, 038, 045, 047, 048, 049, 053, 054, 056 (accepted); card T18 (OP-5, OP-7, OP-8, OP-15), T20 (OP-12); findings AF-32, AF-33, R-25; `spec/crypto.md` (draft); ADR-001, 003, 004, 006, 009, 011, 013, 017, 018, 020 (all **Proposed**); RFC 8620 and RFC 8621 in `vectors/third-party/jmap/`; the review of the UI document, the check of this request and the CTO's rulings on it, all 2026-12-29. Texts read on `main` at `990460b`, SCR-056 at `28cb15d`; line numbers are those of `990460b`

*Observed*: read in the named file. *Worked out*: a sum or a step of logic. *Judgment*: an opinion. *Measured by the check*: run by the check of this request, not by its drafter. *Recalled*: from memory, no text in the repository. RFC 8621 is in `vectors/third-party/jmap/rfc8621.txt`, pinned with this request; "8621:*n*" below is a line of that file, *observed*. RFC 9425 is not in the repository, so what is said of it is *recalled*.

## Summary

B5.6 names 23 methods and shows the fields of one. This request gives each of them its arguments, answer, members and errors, as the smallest set a version 1 client needs.
**Part 1** (common rules, Mailbox, EncryptedEmail, Thread, EmailSubmission, the submission key) unblocks T02c, T18a2, T19 and T25's shapes. **Part 2** has the rest. Both are to be accepted together; a row that waits stays marked as waiting.
Paths, the Session object, HTTP statuses and login are SCR-060's.

## The methods at a glance

| Method | Capability | Version 1 |
|---|---|---|
| `Mailbox/get`, `/changes`, `/set` | crypto | yes |
| `EncryptedEmail/get`, `/query`, `/changes`, `/set` | crypto | yes; `destroy` waits for the ruling on shredding (SCR-038, "Later"), and until then each id is answered `forbidden` |
| `EncryptedEmail/import` | crypto | **waits**: SCR-006, SCR-007, O-20 |
| `Thread/get` | crypto | yes |
| `EmailSubmission/set` | submission | shape yes; the sealed bytes wait for O-23, and the vault's submitting part for SCR-005 |
| `EmailSubmission/get` | submission | yes, **a 24th method** (ruling 1) |
| `Key/get`, `/set` | crypto | yes; signatures with test keys only |
| `Device/get`, `/set`, `/revoke` | crypto | yes |
| `Device/renewCert` | crypto | yes, public mode |
| `PushSubscription/get`, `/set` | core | yes |
| `Quota/get` | crypto | yes |
| `Alias/get`, `/set` | crypto | list, label and kill: yes. Create and revive **wait** for the bytes of a grant (SCR-003) |
| `KeyLookup/query` | crypto | shape only; T46, built last (ruling 7) |
| `Feedback/set` | crypto | **no** (ADR-020): answers `unknownMethod` |

"crypto" is `urn:x-inkfoldmail:crypto`, "submission" is `urn:ietf:params:jmap:submission`, "core" is `urn:ietf:params:jmap:core`.
A method belongs to one capability (ruling 2).

# Part 1

## 1. Rules for every method

**1.1 Names.** Members are the column names of B5.5 in camelCase, as in the example of B5.6. Ids, states, bytes and integers are written as in SCR-053. "Bytes *n*" is a base64url text that decodes to exactly *n* bytes.

**1.2 Absent and null.** An argument marked "optional" may be left out. `null` is allowed only where the table says so. An unknown member, a missing required member, a `null` where none is allowed, or a value outside its limits makes the **whole call** `invalidArguments`: the typed reader cannot tell one item from another (*worked out* from `deny_unknown_fields`, B5.6). Set-level errors are only for what the reader cannot see.

**1.3 `/get`.** `accountId`; `ids`: list of 0 to 256 ids, or `null` where the table allows it; `properties`: optional list of members, or `null` for all. The answer has `accountId`, `state` (only for the two types that have one), `list`, `notFound`. `id` is always in the answer, and an id asked twice is answered once (RFC 8620, 5.1). An unknown property is `invalidArguments`. A member is in the answer exactly if `properties` names it, or if `properties` is absent or `null`; a member without a value is then `null` and not left out. A member that its table marks "never returned" or "not returned" (`blobId` and `keyId` of a submission, `handle`) is no property: asking for it is `invalidArguments`. Members are written in the order of the type's table, and arguments in the order of the text that lists them. `list` for `ids: null` is in the order of the ids.
*Rule for clients:* always send `properties`. A member added later then never reaches an old client whose reader is strict, and that is how B7's "JMAP changes are additive" holds with `deny_unknown_fields`. In the same way a later member is never put into `created`, and a new argument of an answer comes only with a new argument of the call. So both sides stay strict, which answers T02's OP-4. A new **value** in a closed list (a role, a state, a keyword) is not additive in this sense and needs its own request.

**1.4 `/changes`.** Only `Mailbox` and `EncryptedEmail` (SCR-053: "These two are the only types with `/changes`"). `accountId`, `sinceState`, `maxChanges` (optional or `null`; 0 is `invalidArguments`). The answer is that of RFC 8620, 5.2: `accountId`, `oldState`, `newState`, `hasMoreChanges`, `created`, `updated`, `destroyed`. The vault returns at most 4,096 ids (*judgment*); 500,000 messages (B0.3) are at least 123 calls, and about 611 with the five entries for each that SCR-038, decision 4, assumes (*worked out*). `s0` is a valid start and gives everything while V1 trims nothing (SCR-038, decision 4).
An item stands in one list only: created then updated is `created`, updated then destroyed is `destroyed`, created then destroyed is left out (T18). So a page may be empty with `hasMoreChanges` true, and the client goes on. An id from `created` that `/get` calls `notFound` was destroyed later, and a later page says so.

**1.5 `/set`.** `accountId`, then only the arguments that the method's table lists. An argument of RFC 8620 that is not listed is unknown (1.2).

- `create` maps a creation id (an `Id` of RFC 8620, 1.2: 1 to 255 of `A-Z a-z 0-9 - _`) to an object. `update` maps an id to a patch. `destroy` is a list of ids; an id twice is handled and answered once.
- `create`, `update` and `destroy` together hold at most 256 entries, else `requestTooLarge`. The door counts elements, so an id twice in `destroy` counts twice here (T18).
- The answer always has all the maps and lists that belong to the arguments the method knows, **empty and not `null`** when there is nothing: `created`, `notCreated`, `updated`, `notUpdated`, `destroyed`, `notDestroyed`. A value in `updated` is always `null`: the vault changes nothing the client did not ask for.
- `created` gives `id` and every member the vault set or defaulted.
- Creates run first, then updates, then destroys, each in the order of its keys as `inkfold-wire` sorts them (ids by number); `destroy` in the order of the list.
- **The whole call is one write transaction.** `oldState` is read and `ifInState` compared inside it, before the first entry, and `newState` is read inside it, after the last one. Each entry is done or not done as a whole (RFC 8620, 5.3): an entry that fails is rolled back alone, with a savepoint. The transaction is that of the account's database. What a method also changes in `system.db` (the state of an alias) goes by the `intent` of B5.5, and is not part of it. Those types have no state, so no client can miss a change by it. So nothing that another device or the edge writes can stand between `oldState` and `newState`. Blob files are deleted after the commit. *Measured by the check:* with one transaction for each entry, a client never hears of a message that arrives between two of them.
- **What raises which state.** A create, update or destroy of a mailbox writes one entry of type 1. An update or destroy of a message, keywords, mailboxes and `threadHint` included, writes one entry of type 2, whatever the number of its patch keys, and none of type 1. Submissions, uploads and keys write none. `/get` and `/query` read the state in the same read transaction as the rows.
- An id in both `update` and `destroy` is destroyed, and the update is answered `willDestroy`. The update is not done even if the destroy then fails, so while `EncryptedEmail` answers `forbidden` to a destroy nothing changes for that id. Whether the object is gone is said by `destroyed` and `notDestroyed` only.
- A patch that changes nothing succeeds and writes no entry in `changelog`.

**1.6 Patches.** A patch is an object whose keys come from the closed list in the method's table. A key is a whole member (`"sort"`) or one entry of a map (`"keywords/$seen"`), and the key fixes the type of its value. For an entry the value is `true` (set) or `null` (remove; no error if it is not there). No key needs the escapes of JSON Pointer. A reader can do this without `untagged` (SCR-048): it reads the key, then the type which that key names (*measured by the check*: one hand-written visitor over `inkfold_wire::read` takes the patches of this request and refuses the wrong ones listed under T02c).

**1.7 Order of refusals.** For a call: (1) the size of the answers so far in this request → `requestTooLarge` (SCR-060), and then the door, in the order of `door::Refusal`: method (its capability included), row, role, account; (2) number of `ids` (those of `Device/revoke` too) or entries → `requestTooLarge`, which the door counts before any handler reads the arguments (T18, "The order of the checks"); (3) shape and limits of values → `invalidArguments`; (4) `ifInState` or `sinceState`; (5) what the method's own section says. Nothing is written before (5). For an entry of `/set`: the id exists → `willDestroy` → the method's own list, in its order. One entry gets one error, the first.

**1.8 Error objects.** A method error is `["error",{"type":…},callId]`. A set error is `{"type":…}`, with `properties` for `invalidProperties` and `existingId` for `alreadyExists`. No `description`, so no input can come back in one (INV-7).

**Departures from RFC 8620, all of them named:**

| # | Departure | Why |
|---|---|---|
| D1 | No `state`, `ifInState`, `oldState`, `newState` except for the two types with a state | `state` has rows for these two only (`spec/account.sql`) |
| D2 | No `#` arguments, no `#k1` ids (T18 OP-7) | A child of a new mailbox takes two calls. Our own client is the only one |
| D3 | Empty maps instead of `null` in the answer of `/set` | One form for one meaning. An RFC client reads both |
| D4 | A bad value fails the whole call, not one entry | 1.2 |
| D5 | A server-set member in a patch is always refused, equal or not | It is not in the closed list |
| D6 | An unknown filter, sort or patch key is `invalidArguments`, not `unsupportedFilter`, `unsupportedSort` or `invalidPatch` | The strict reader refuses it first; three names fewer |
| D7 | `alreadyExists` in a `/set` (RFC 8620 defines it for `/copy`, line 2320) | The safe repeat of a submission, section 5 |
| D8 | `/get` for some types refuses `ids: null` | RFC 8620, 5.1 allows it: "if this is supported for that data type" |
| D9 | `PushSubscription` takes `accountId` | T18, ruling 3: a call that names no account is refused |
| D10 | The client chooses the `id` of an `EmailSubmission` (RFC 8620, 1.2: "All record ids are assigned by the server") | Section 5: the id is inside the signed body |
| D11 | `/query`: a negative `position` is refused; no `anchor`, `anchorOffset`, `collation` or filter operators; `isAscending` must be there | The RFC has an offset from the end and a default of true. One form for one meaning, and no use for the rest |
| D12 | `null` in a patch is allowed only where the table allows it; the RFC sets the default | A default is a value; the client writes it |

**Departures from RFC 8621.** Only names are taken from it; the objects are ours.

| # | Departure | RFC 8621 |
|---|---|---|
| D13 | `blobNotFound` stands in `EmailSubmission/set` and has no member `notFound`. A create names one blob, so the client knows which | Defined for `Email/set`, and wants the blob ids in it (8621:2934-2940) |
| — | Not there, among others: `Mailbox/query` and `/queryChanges`, `updatedProperties`, `onDestroyRemoveEmails`, `myRights`, `isSubscribed`, the counts | 8621:761, 832, 745, 852, 623, 696, 554 |
| — | Not there: `collapseThreads`, `Thread/changes`, free keywords | 8621:2506, 1215, 1378 |
| — | Not there: `Identity/*`, `onSuccessUpdateEmail`, `onSuccessDestroyEmail`, the errors `tooManyRecipients` and `invalidRecipients` | 8621:4055, 4525, 4543, 4608, 4616 |
| — | Other names: `sort` for `sortOrder`, `encName` for `name`, `state` for `undoStatus`, `holdUntil` for `sendAt` | 8621:542, 491, 4241, 4233 |

## 2. Mailbox

| Member | Type | Client sets | Null | Limits and meaning |
|---|---|---|---|---|
| `id` | mailbox id | no | no | |
| `role` | text | at create only | yes, default | `inbox`, `junk`, `sent`, `drafts`, `trash`, `archive`. Each at most once in an account, as RFC 8621 asks (8621:525-527). RFC 8621 registers `inbox` (10.5.1, 8621:5514-5525). For the others it points to the IANA registry "IMAP Mailbox Name Attributes", in lower case (section 2, 8621:533-536). That registry is not in the repository, so `junk`, `sent`, `drafts`, `trash` and `archive` are *recalled* as its names |
| `encName` | bytes | create (required), update | no | 1 to 1,024 bytes (*judgment*). The vault never looks inside |
| `parentId` | mailbox id | create, update | yes, default | An existing mailbox; no circle |
| `sort` | integer | create, update | no, default 0 | 0 to 2^31 − 1. Lower comes first (as `sortOrder`, 8621:542-549); equal ones by `id` |

- **The name. Gap.** No text gives a key, an algorithm, a label or a layout for `enc_name` (`spec/crypto.md`, O-10). This request names none. A UI can be built against test bytes. **No real mailbox can be created before O-10 is answered**, and that includes the two that every account needs.
- **Roles.** The vault acts on `inbox` and `junk` only (SCR-038, decision 9). The other four let every device find the same Sent or Trash. Cost: the vault learns which mailbox that is. It can already guess it from the mail in it. *Judgment*, medium confidence (ruling 9).
- **Count.** At most 256 mailboxes for an account (*judgment*; R-25 asks for a number), so `Mailbox/get` with `ids: null` always fits in one call.
- **No message counts.** A count would make each delivery log a Mailbox change too (SCR-038, decision 1). A client gets the unread number from `EncryptedEmail/query` with `limit: 0` and `calculateTotal`: one call for each mailbox, 16 in a request (B5.6).
- **Destroy.** Only an empty mailbox without children. `inbox` and `junk` never. The mail is not moved or destroyed with it: `foreign_keys=ON` refuses that already (*measured* in SCR-038, decision 9), and destroying mail is for good. Cost: to delete a folder of 100,000 messages a client first moves them out, 256 at a time, in 391 calls (*worked out*).

**`Mailbox/get`**: `ids` may be `null`. **`Mailbox/changes`**: 1.4; no `updatedProperties` (8621:745).
**`Mailbox/set`**: `accountId`, `ifInState` (optional or `null`), `create`, `update`, `destroy` (each optional). Patch keys: `encName`, `parentId`, `sort`.

Set errors, in this order:

| For | Errors |
|---|---|
| create | `overQuota` (256 exist) → `invalidProperties` `["role"]` (role taken) → `invalidProperties` `["parentId"]` (does not exist) |
| update | `notFound` → `willDestroy` → `invalidProperties` `["parentId"]` (does not exist, or makes a circle) |
| destroy | `notFound` → `forbidden` (`inbox`, `junk`) → `mailboxHasChild` → `mailboxHasEmail` (8621:864-869) |

```json
["Mailbox/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["role","encName","parentId","sort"]},"c0"]
```
```json
["Mailbox/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","state":"s2","list":[
  {"id":"m1","role":"inbox","encName":"AQID","parentId":null,"sort":0},
  {"id":"m2","role":"junk","encName":"BAUG","parentId":null,"sort":1}],"notFound":[]},"c0"]
```
```json
["Mailbox/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","sinceState":"s0"},"c1"]
```
```json
["Mailbox/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s0","newState":"s2","hasMoreChanges":false,"created":["m1","m2"],"updated":[],"destroyed":[]},"c1"]
```
```json
["Mailbox/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ifInState":"s2","create":{"k1":{"role":"sent","encName":"BwgJ","sort":2}},"update":{"m2":{"sort":9}},"destroy":["m1"]},"c2"]
```
```json
["Mailbox/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s2","newState":"s4","created":{"k1":{"id":"m3","parentId":null}},"notCreated":{},
  "updated":{"m2":null},"notUpdated":{},"destroyed":[],"notDestroyed":{"m1":{"type":"forbidden"}}},"c2"]
```

## 3. EncryptedEmail

| Member | Type | Client sets | Null | Limits and meaning |
|---|---|---|---|---|
| `id` | email id | no | no | |
| `blobId` | blob id | no | no | The body, `seipd`, by download (SCR-060) |
| `pkesk` | bytes | no | no | With `envelope` at most 1,048,576 bytes together (SCR-054) |
| `envelope` | bytes | no | no | |
| `routing` | bytes 39 | no | no | **New.** The stored routing record, byte for byte (SCR-047) |
| `edgeSig` | bytes 64 | no | no | |
| `sealEpoch` | integer | no | no | **New.** 0 to 2^32 − 1. Chooses the edge's key |
| `mailboxIds` | map: mailbox id → `true` | update | no | At least one entry |
| `keywords` | map: keyword → `true` | update | no | May be empty. `$seen`, `$flagged`, `$answered`, `$forwarded`, `$draft`, and no other |
| `receivedHour` | integer | no | no | Whole hours since 1970-01-01 UTC. No text gives a more exact time of arrival |
| `sizeBucket` | integer | no | no | 0 to 7 |
| `threadHint` | bytes 32 | update | yes | **New.** `HMAC(thread_key, root Message-ID)` (B8), set by a client. 32 bytes if the hash is SHA-256, which O-27 leaves open |

No signature covers `mailboxIds`, `keywords` and `threadHint`. The mailbox that the edge chose is in `routing`. A client that has opened a message works out the thread hint itself and does not show a message in a thread whose hint does not match.

- **Why `routing` and `sealEpoch`.** *Observed*: the envelope opens only with `aad = routing_bytes` (B5.2, step 3, `spec/SPEC.md` line 448), and `edgeSig` covers `LP(pkesk) ‖ LP(seipd) ‖ LP(envelope) ‖ LP(routing) ‖ epoch` (step 7, line 452). The example of B5.6 has neither. **The client uses the 39 stored bytes and never builds them** from `receivedHour` and `sizeBucket` (SCR-047, lines 61-62: "nobody encodes the record again in order to open or check an envelope"). The example stays a valid call; a client that sends it cannot open what it gets.
- **Keywords are a closed list.** The vault reads them (B2.3), so a free text would put the name of a label in plaintext on the server. A label is a mailbox: its name is encrypted, and a message may be in several. Cost: an import loses other keywords. (Ruling 4.)
- **`pkesk` is never `null` on the wire.** A destroyed message is in `notFound` and in `destroyed`, whatever the vault keeps of it. So a client never sees the difference between the shredding options that SCR-038 leaves for the cryptographer. B5.5's `NULL` (line 663) is then a matter of storage, and a row whose `pkesk` is `NULL` is not served. A strict reader makes this hard to change later (ruling 10).

### 3.1 What a client may trust, and when

*Observed*: `edgeSig` covers the whole encrypted body (step 7), so it **cannot be checked in a message list**. The envelope is HPKE base mode (step 3), and only `routing_bytes` is authenticated with it (`spec/crypto.md`, line 924). *Worked out*: whoever knows the account's public key, the vault included, can make an envelope that opens, with any subject, any sender and any `auth_summary` in it.

| Stage | The client has | It must | It may show |
|---|---|---|---|
| 1. List | `routing`, `envelope`, without the body | Read `routing` strictly (SCR-047). Check that its account is **its own**, and that its hour and bucket equal `receivedHour` and `sizeBucket`. Open the envelope with the stored bytes | Sender, subject, date and snippet, as **claims**. No "verified" mark, no result of SPF, DKIM or DMARC. `date` is the sender's, not the arrival. The list shows that the message is not checked yet. **Nothing is done with an unchecked field:** no reply address, no contact, no filter or automatic move, no link is taken from it. Those come from stage 3 |
| 2. Body here, not checked | also `pkesk` and the whole `seipd` | Check `edgeSig` over the received bytes with the **pinned** key of `sealEpoch`, never a key that only the vault names (how a client gets it: O-24, ADR-001, Proposed). If the pinned record says that this epoch ended as compromised, the seal proves nothing (B5.1: "clients distrust the affected epoch's results"): the client goes on to stage 3 and shows the message as "not verified", without `auth_summary` and without the uses that stage 1 forbids. How a client learns that is O-24 | Nothing of the body |
| 3. Seal good | | Open the body. Its hash must be the envelope's `content_sha256` (what exactly it covers: SCR-056, O-15) | The message, and the edge's `auth_summary` as the edge's statement |
| Any check fails | | Keep the message. Do not delete, move or answer it by itself | "This message failed its check", and no content |

A client may keep the good result for a message on the device, bound to the bytes it checked, and then mark it in its list. The spam result in an unchecked envelope may **add** a warning, never remove one.

Two messages are one message, and the client shows one, only if `routing` **and** `edgeSig` are byte for byte equal. The delivery id alone is not enough: a different sealed message must never be hidden. The client joins them only after both have passed stage 3. Until then it shows both.

**This takes two points that SCR-047 (lines 272-281, 292) leaves to SCR-006:** the client's check of the account, and the comparison of hour and bucket. SCR-047 asks the request that decides the first to decide the vault's own check at ingest too, "or says why not". It is not decided here: it needs a `Nack` code (SCR-004, card T17, OP-7). The client keeps the message and shows that it failed, so it is not "stored and never shown". **Two harms remain until the vault's check is decided.** The metadata of one account can lie in another's database, and the edge has had its `Ack`, so the mail is lost to its owner. Both need a fault of the edge, which makes both copies from one pair (SCR-047, P13; test 21 of T12c4 holds it to that). SCR-004 decides the check with a `Nack` code, and T17b does not ship without it.

*Option not proposed:* let the signature cover a hash of the body instead of the body, and serve that hash. Then a list could be checked. It changes step 7, which is protected and part of O-13, so it is a question for the cryptographer. Recommendation: ask it there, before the first real mail, since old signatures cannot be changed later. *Judgment*, medium confidence.

### 3.2 `EncryptedEmail/get`

`ids` is required and not `null`: 1.3 with D8.
**Size.** If more than one different id is asked, the vault counts the whole answer of the call **as written**, every member of every message included; *n* stored bytes are (4*n* + 2) / 3 characters of base64url, rounded down. Above 8,388,608 bytes (*judgment*) the call is `requestTooLarge`. So one call never needs more than the half of the answer's share that SCR-060 (decision 2) keeps for it. SCR-060 counts the answers of a request in the same unit. A call with one id always passes, so a client that halves its list always gets on. Without the rule 256 messages at the limit of SCR-054 are 357,914,112 characters (*worked out*; AF-32 had a gigabyte, before that limit). Five of the largest fit, six do not.

```json
{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],
 "methodCalls":[["EncryptedEmail/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["e7Q","e9"],
   "properties":["blobId","pkesk","envelope","routing","edgeSig","sealEpoch","mailboxIds","keywords","receivedHour","sizeBucket","threadHint"]},"c0"]]}
```
```json
["EncryptedEmail/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","state":"s4K2","list":[{"id":"e7Q","blobId":"b9f00102030405060708090a0b0c0d0e","pkesk":"wcFM","envelope":"VkUB",
  "routing":"AQABAgMEBQYHCAkKCwwNDg8AAAeKIALi_LSZE8oCrTOf_QyyEpri",
  "edgeSig":"GlvssnGiaIQ0aPMrDr4u7pSm_qbwuIMuHQPHhFThF2JVwpLO9kuyzHNljQobdxlQbm98BvsaAmYQE7yy-eWp9A","sealEpoch":1,
  "mailboxIds":{"m1":true},"keywords":{"$seen":true},"receivedHour":494112,"sizeBucket":2,"threadHint":null}],"notFound":["e9"]},"c0"]
```
(`pkesk` and `envelope` are cut to 3 bytes here. The examples that show `e9` as destroyed show the form for the time after shredding is ruled.)

### 3.3 `EncryptedEmail/query`

The vault has no subject, sender, recipient or text. A search for those happens in the client, over what it has opened. The vault can answer this and nothing else:

| Argument | Type | Rule |
|---|---|---|
| `filter` | object, optional or `null` | One flat object; all its members must hold. `inMailbox` (mailbox id), `hasKeyword`, `notKeyword` (one keyword each), `afterHour` (`receivedHour` ≥), `beforeHour` (`receivedHour` <). No `operator`: a union of two objects cannot be read without `untagged` (SCR-048) |
| `sort` | list, optional or `null` | Exactly one `{"property":"receivedHour","isAscending":bool}`, both members required. Default: newest first. Equal hours by `id`, in the same direction |
| `position` | integer ≥ 0, optional | Default 0. Negative: `invalidArguments` |
| `limit` | integer ≥ 0, optional or `null` | Default 256. If it is absent, `null` or larger than 256, 256 is used and the answer has `limit` (RFC 8620, 5.5). 0 is allowed |
| `calculateTotal` | bool, optional | Default false. With true the answer has `total` |

Left out: `anchor`, `anchorOffset`, `collapseThreads` (8621:2506-2511; its default is false), `queryChanges`. The answer: `accountId`, `queryState`, `canCalculateChanges` (always `false`), `position`, `ids`, and `total` and `limit` as above. `queryState` is the state of `EncryptedEmail`: if it differs between two pages, the client asks again from the start. An `inMailbox` that does not exist finds nothing.
*Order within an hour is not the order of arrival for the member*; no text has a finer time.

```json
["EncryptedEmail/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","filter":{"inMailbox":"m1","notKeyword":"$seen"},"limit":0,"calculateTotal":true},"c0"]
```
```json
["EncryptedEmail/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","queryState":"s4K2","canCalculateChanges":false,"position":0,"ids":[],"total":17},"c0"]
```

### 3.4 `EncryptedEmail/changes` and `/set`

`/changes`: 1.4.

```json
["EncryptedEmail/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","sinceState":"s4K0","maxChanges":100},"c0"]
```
```json
["EncryptedEmail/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s4K0","newState":"s4K2","hasMoreChanges":false,"created":[],"updated":["e7Q"],"destroyed":["e9"]},"c0"]
```

`/set`: `accountId`, `ifInState` (optional or `null`), `update`, `destroy` (each optional). No `create`: mail comes from the edge or from `import`.
Patch keys: `mailboxIds/<mailbox id>` and `keywords/<keyword>` (value `true` or `null`), `threadHint` (bytes 32 or `null`). `mailboxIds` or `keywords` as a whole is not a key: two devices that change different flags must not undo each other.
A patch is written in the order of the example below: `keywords/…` first, then `mailboxIds/…`, then `threadHint` (*corrected*, new). A reader takes any order.

| For | Errors, in this order |
|---|---|
| update | `notFound` → `willDestroy` → `invalidProperties` `["mailboxIds"]` (a mailbox does not exist, or none is left) |
| destroy | `notFound`; else the message is destroyed for good (SCR-006, accepted 2026-12-31; card T19b1) |

**Destroy waited (history; replaced on 2026-12-31 by SCR-006, amendment 2: destroy works, as the next paragraph says).** SCR-038, "Later", puts shredding and any deletion of a message behind the cryptographer. Until that is ruled, an id of the account is answered `forbidden` and nothing changes; the UI offers "move to Trash" and no "delete for good". **Cost: nobody can free storage by deleting mail. A full quota stops incoming mail, and sending too, because an upload is charged. Only a higher limit from an administrator helps.** So the ruling is needed before real mail.

**What it is: crypto-shredding** (B5.5). It is for good, at once, and for every mailbox. "Move to Trash" is an update. After a success the id is in `destroyed`, the body cannot be downloaded, and `size_bytes` goes back to the quota. The UI says what B5.5 says about copies in backups. (*Changed on 2026-12-31 by SCR-006, amendment 2: the UI must not name 35 days until the vault runs the removal; "What it will be" is now what it is.*) Which bytes the vault erases, and in what order, stays with the cryptographer (SCR-038, "Later").

```json
["EncryptedEmail/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","update":{"e7Q":{"keywords/$flagged":true,"mailboxIds/m1":null,"mailboxIds/m3":true}},"destroy":["e8","e9"]},"c0"]
```
```json
["EncryptedEmail/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s4K2","newState":"s4K3","updated":{"e7Q":null},"notUpdated":{},"destroyed":[],"notDestroyed":{"e8":{"type":"forbidden"},"e9":{"type":"notFound"}}},"c0"]
```

**What can be downloaded.** A download serves a blob that a row of `email` names, and no other. An upload or the blob of a submission is `404`, the same as one that does not exist (SCR-060).

### 3.5 `EncryptedEmail/import`, sent copies and drafts: blocked

*Observed*: SCR-038, decision 11 (lines 486-487, accepted): the vault "does not store mail sealed by a client before SCR-006 and SCR-007 are answered. Cost: sent copies, drafts and imports wait." So B5.4, step 2 ("The client stores its own sent copy, encrypted to itself") cannot be built today.

**What it needs, in this order:**

1. The client's signature: what it covers, its label, which device key makes it (O-20, the cryptographer).
2. The associated data of an envelope that a client seals. The record of SCR-047 has a delivery id and the edge's hour, and neither exists here (SCR-047, "What this does not decide").
3. An origin in the table `email`, and `edge_sig` and `seal_epoch` that may be absent: option B of SCR-038, decision 11. The SQLite we bundle (3.55.0) can drop `NOT NULL` with `ALTER TABLE … ALTER COLUMN … DROP NOT NULL` (*measured* in the comparison with the RFCs); 3.50.4 cannot. A change of an accepted table is still simpler before the first real install (*judgment*).
4. A rule for a UI: such mail never shows as checked by the edge.

**The shape, for later, not for T02c now:** `accountId`, `ifInState`, `emails`: map of creation id to `{blobId, pkesk, envelope, mailboxIds, keywords, receivedHour, sizeBucket, threadHint}` plus what 1 and 2 add. `blobId` is an upload of the same account; its charge moves with it and is not taken twice (T20). At most 256 entries. The answer has `created` and `notCreated`. Until then the method answers `unknownMethod`, as `Feedback/set` does:

```json
["EncryptedEmail/import",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","emails":{}},"c0"]
```
```json
["error",{"type":"unknownMethod"},"c0"]
```

**What a version 1 client does until then:**

| | Sent mail | Drafts | Import |
|---|---|---|---|
| A. Local only | Kept encrypted on the device that sent it. Lost with the device, not on the others | The same | Not offered |
| **B. A copy to oneself (ruled)** | The client adds the member's own address to the envelope recipients, and not to the message. The copy comes back through the edge like any mail to a local account (B5.4, E-11), with an edge seal. A client moves a message to `sent` and sets `$seen` only after stage 3 of 3.1, and only if the sealed `auth_summary` says that it is a local submission by this same account (ADR-011, point 3, Proposed). A matching `Message-ID` is never enough, because every recipient knows it. Until the bytes of `auth_summary` are fixed (O-16, T05d), the copy stays where the edge put it | As in A | Not offered |

For B: no change to spec, schema or cryptography. Costs: one of the 100 recipients, so 99 are left (B5.4 counts messages a day; if the edge counts recipients, one of those too); until `auth_summary` is fixed, the member's own sent mail stands in the Inbox as unread; if the own copy cannot be delivered, for example with a full mailbox, the submission ends as `undelivered`; the copy comes when the message is sent and not when it is held; it counts against the quota; and blind recipients are not in it, so the client keeps those locally. If the member is a recipient already, nothing is added. It rests on ADR-018 (Proposed) allowing a recipient who is not named in the message. In both, the client keeps its own copy at least until the submission is final, because "send again" needs it (ADR-006, point 4). The UI says that drafts are on this device only. What would change it: O-20 answered before T25 is built.

## 4. Thread

"Client-assisted" (B5.6) means: a client works out `threadHint` after it has opened a message and writes it with `EncryptedEmail/set`. The vault only groups equal hints. A message without a hint is in no thread, so a UI treats it as a thread of one.

| Member | Type | Client sets | Null | Limits and meaning |
|---|---|---|---|---|
| `id` | the text of a `threadHint` | no | no | 43 characters |
| `emailIds` | list of email ids | no | no | Oldest `receivedHour` first, then `id`. If there are more than 1,024 (*judgment*), the newest 1,024 |

**`Thread/get`**: `ids` required, not `null`. No `state` (D1). A hint that no message has is in `notFound`. A thread changes when its messages do, so a client asks again after `EncryptedEmail/changes`.

```json
["Thread/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g"]},"c0"]
```
```json
["Thread/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g","emailIds":["e7Q","e7S"]}],"notFound":[]},"c0"]
```

## 5. EmailSubmission

**How the message travels.** A sealed message can be as large as the largest bucket, 64 MiB. Base64url in a JSON request would make it a third larger, and a request has no such limit. So the client uploads the sealed bytes first, and the submission names the blob. *Worked out.*

| Member | Type | Client sets | Null | Limits and meaning |
|---|---|---|---|---|
| `id` | 32 hexadecimal digits, the form of a blob id | **create, required** | no | 16 random bytes from the client. It must be the client's: the same id is inside the signed body (ADR-018, Proposed) |
| `blobId` | blob id | create, required | — | An upload of this account that has not expired. Not returned |
| `keyId` | bytes 32 | create, required | — | SHA-256 of the submission public key (ADR-006, Proposed). Not returned |
| `recipientCount` | integer | create, required | no | 1 to 100 (B5.4) |
| `holdUntil` | integer, 0 or more | create | yes, default | Whole seconds since 1970 (SCR-038). A negative one is `invalidArguments` (*corrected*, new). `null` or a time already past: no hold. At most 604,800 s, 7 days, after the vault's clock (ADR-006, Proposed) |
| `state` | text | update, to `canceled` only | no | `held`, `queued`, `sending`, `delivered`, `failed`, `canceled` (B5.4) |
| `failure` | text | no | yes | `null` unless `state` is `failed`. `keyExpired`: no edge ever had it, sealing and sending again is safe. `refused`: the edge refused it in a check. `undelivered`: at least one recipient did not get it, also when others did; the bounce says who. What makes the vault give `keyExpired` is below. From ADR-006 and ADR-018 (Proposed); the bytes of `OutStatus` are not accepted |
| `updated` | integer | no | no | When `state` last changed, whole seconds since 1970 |

- **What the vault cannot check.** The message is sealed to the edge. The vault takes `id`, `recipientCount`, `keyId` and `holdUntil` on the client's word. The edge finds the real ones inside and decides (ADR-018, Proposed). The vault's count is only an early "no", never the limit. If the outer and inner hold times differ, the edge does not send before the inner one. SCR-005 must make this a deferral and not a refusal (ADR-018, point 3, check 7, refuses it), or a clock that differs by a second loses the message.
- **What is inside the blob** is not fixed (O-23). By ADR-018 the signature is made first and sealed with the message, never put beside it; blind recipients stand only in the signed list, and the message has no `Bcc` field. Until O-23 is answered, T25 uses bytes of no meaning.
- **A lost answer.** The client sends the same create again, with the same `id`. The vault answers `alreadyExists` with `existingId`, before it looks at anything else. That means only that the vault has this id. The client then reads the state with `EmailSubmission/get` and shows that. An id that the vault has taken belongs to one sealed blob: a client that changes anything, the hold time or the key included, cancels the old submission and makes a new id. After any other set error the vault has no row. The client then seals again under the **same** id, so that a late copy of the first call can never make a second submission. The vault keeps every id (ADR-006, point 6).
- **Sending again.** The client makes a new id for the same message only when the old one is `canceled`, or `failed` with `keyExpired` or `refused`. After `undelivered` it may make a new submission for the recipients that the bounce names, and for no other, because the others have the message. The bounce counts only after stage 3 of 3.1. A submission that stays `sending` cannot be sent again by the client for now: it cannot be cancelled, and nobody knows whether the message went out. The client says that, offers no "send again", and keeps its own copy. If a cancel is answered `cannotUnsend`, no new submission takes its place. SCR-005 decides whether and how the sender may send again, together with the end of an unknown outcome.
- **The first state.** Without a hold the new submission is `queued`, else `held`. The vault moves it from `held` to `queued` when the time has come.
- **When `sending` begins.** ADR-018 says that no record fixes the moment. Here: the vault sets `sending` in a transaction **before** the first `Submit`, and it never goes back to `queued`. It is set only when a link to the edge is up, so a message that waits for a link can still be cancelled. ADR-018 (Proposed) leaves a submission that the edge defers in `queued`; that is given up, so that the state alone says whether the edge may have it.
- **After a deferral** the vault sends the same `Submit` with the same id again. **After a lost answer or a restart of the vault nothing is ruled here.** ADR-006, point 4 (Proposed), says that such a one counts as relayed and "The vault does not send it again"; the check of this request proposes to send it again under the same id, because the edge answers a known id from its record (ADR-018, point 6). **SCR-005 decides, and the part of T25 that submits to the edge is not built before it.** The client's side and the table do not wait.
- **`keyExpired`** is given when the key's end has passed and the row is `held` or `queued`, so no edge ever had it. A waiting row whose `key_id` names no kept key counts as one whose key has ended. The vault asks this in the transaction that would set `sending`, before it sets it, so a message with a dead key is never relayed after an outage. The key's end is the day on which the edge destroys it, 21 days after issue (ADR-006, point 3), and not its `not_after` (*worked out*): a message sealed on the last valid day may be held for 7 days and is still good. An edge that destroys its keys early (ADR-006, point 7) has no frame yet to say so: SCR-005.
- **A suspended account's queue** is left open. ADR-018 marks its sentence on it as not in force. How the codes of `OutStatus` become `refused` and `undelivered` is SCR-005's.
- **Cancel.** Allowed in `held` and `queued`. In any later state `cannotUnsend` (8621:4636-4638). Cancelling a cancelled one succeeds. A cancelled submission is not opened again: the client makes a new one. A compromised vault can ignore a cancel (ADR-006), so the UI promises no more than "undo".
- **No destroy.** The vault must keep the id. A final submission loses its sealed bytes and the charge for them.
- **How many.** At most 2,000 that are `held` or `queued`, for an account (*judgment*; the highest daily figure of B5.4), else `overQuota`. `sending` does not count, or rows of unknown outcome would fill the limit for good.
- **Outcome unknown.** ADR-018 describes it and says that its place in the schema is the CEO's (VB-14). So `state` has the six values, and **a client must not say "not sent"** for one that stays `sending`. **Such a row keeps its blob, of up to 64 MiB, and the charge for it, and the member cannot remove it. A quota full of them stops incoming mail** (*measured by the check*: a delivery of 1 byte is refused). SCR-005 must give it an end before real mail. The table already allows `sending` without a blob, and has `created`, so that needs no rebuild.
- **Bounces** come as ordinary sealed mail (B5.4). How the result for each recipient reaches the client has no text beyond ADR-018's "sealed to the sender's account".

**`EmailSubmission/set`**: `accountId`, `create`, `update` (each optional). No `destroy`, no `ifInState` (D1), no `onSuccessUpdateEmail` and no `onSuccessDestroyEmail` (8621:4525-4549). The only patch is `{"state":"canceled"}`; any other value is `invalidArguments`.

| For | Errors, in this order |
|---|---|
| create | `alreadyExists` → `overQuota` → `invalidProperties` `["holdUntil"]` (more than 7 days) → `invalidProperties` `["keyId"]` (not a key that is valid now: fetch the key, seal again) → `blobNotFound` (D13) |
| update | `notFound` → `cannotUnsend` |

ADR-006 (Proposed) says `invalidArguments` for the hold and the key. That name is for a whole call; one bad entry among several needs a set error.

```json
["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","create":{"k1":{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","blobId":"b9f00102030405060708090a0b0c0d0e",
  "keyId":"aHubLHClxmXOsn-yl2Hu2RaIZQhROP1uEsEzYtcR_0E","recipientCount":2,"holdUntil":1778803210}}},"c0"]
```
```json
["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","created":{"k1":{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","state":"held","failure":null,"updated":1778803200}},"notCreated":{},"updated":{},"notUpdated":{}},"c0"]
```
```json
["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","update":{"d24d31ffb4ef5d15fba115260bc3c0e0":{"state":"canceled"}}},"c1"]
```
```json
["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","created":{},"notCreated":{},"updated":{},"notUpdated":{"d24d31ffb4ef5d15fba115260bc3c0e0":{"type":"cannotUnsend"}}},"c1"]
```

**`EmailSubmission/get` (ruling 1, not in B5.6).** Without it a client learns the state once, in the answer to `/set`. It can never show "sent" or "failed", learn that a key expired (then no bounce comes, because no edge ever had the message), or undo from a second device. `ids`: a list, or `null` for the 256 that are not final and changed last; the others are asked for by id. Members `id`, `recipientCount`, `holdUntil`, `state`, `failure`, `updated`. No `state` of the type and no `StateChange`: the client asks when a send screen is open and at start. It touches the list in B5.6, `METHODS` and `TABLE` of `inkfold-jmap`, and the row test of T18.

```json
["EmailSubmission/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["recipientCount","holdUntil","state","failure","updated"]},"c0"]
```
```json
["EmailSubmission/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","recipientCount":2,"holdUntil":1778803210,"state":"held","failure":null,"updated":1778803200}],"notFound":[]},"c0"]
```

**The submission key.** The client reads it from `Key/get`, member `submissionKey`: the `signed` bytes of the newest `SubmissionKey` frame (SCR-036), unchanged, or `null` if the vault has none. The client checks the signature with the **pinned** edge key (B5.4) and the dates before it seals anything. With `null`, or with a key that is out of date, it holds the message locally and says so. `Key/get` with this one member is part of Part 1; its other members are in Part 2. The vault cannot check `keyId` before the bytes of the key record are accepted; until then it takes any 32 bytes, and it gives no `keyExpired`. Two keys are valid at once for a day (ADR-006, point 1), so `keyId` passes if it names any kept key that is valid now by its dates, and not only the newest. A key that the edge destroyed early (ADR-006, point 7) still passes here, because no frame says so: SCR-005. A client therefore seals only to the newest key, read just before it seals.

```json
["Key/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["submissionKey"]},"c0"]
```
```json
["Key/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"singleton","submissionKey":"AQID"}],"notFound":[]},"c0"]
```

## 6. Tables that Part 1 needs

None of this is in `spec/account.sql` (version 1). T16c brings the tables and indexes of the account, with their line in `contracts.lock`. `submission_key` is in `system.db`, so it is T32b's.

```sql
-- B5.5, word for word
CREATE TABLE email_keyword(email_id INTEGER REFERENCES email ON DELETE CASCADE, keyword TEXT, PRIMARY KEY(email_id,keyword)) WITHOUT ROWID;
CREATE TABLE upload(blob_id BLOB PRIMARY KEY, size INTEGER NOT NULL, expires INTEGER NOT NULL);
-- CHANGED: B5.5 has "sealed BLOB NOT NULL", and neither size_bytes, key_id, failure nor created
CREATE TABLE submission(id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=16), blob_id BLOB UNIQUE, size_bytes INTEGER NOT NULL CHECK(size_bytes>=0), key_id BLOB NOT NULL CHECK(length(key_id)=32), rcpt_count INTEGER NOT NULL CHECK(rcpt_count BETWEEN 1 AND 100), hold_until INTEGER, state TEXT NOT NULL CHECK(state IN('held','queued','sending','delivered','failed','canceled')), failure TEXT CHECK(failure IN('keyExpired','refused','undelivered')), created INTEGER NOT NULL, updated INTEGER NOT NULL, CHECK((state='failed')=(failure IS NOT NULL)), CHECK((blob_id IS NULL)=(size_bytes=0)), CHECK(state NOT IN('held','queued') OR blob_id IS NOT NULL), CHECK(state NOT IN('delivered','failed','canceled') OR blob_id IS NULL));
-- NEW
CREATE UNIQUE INDEX mailbox_role ON mailbox(role);
CREATE INDEX email_hour ON email(received_hour,id);
```

In `system.db`, and not in `spec/account.sql`: the keys of the install, written by the code of the link, read by all.

```sql
-- NEW
CREATE TABLE submission_key(seq INTEGER PRIMARY KEY, signed BLOB NOT NULL);
```

- *`submission.blob_id`.* The sealed bytes are already a file, and charged, after the upload. Copying up to 64 MiB into a row would write them twice more, through the log. `blob_id` is `NULL` and `size_bytes` 0 in a final state. Option, not taken (ruling 5): keep `sealed`, no change to B5.5, at that cost.
- *The life of the blob.* The sweep for orphan blobs and `fsck` ask three tables: `email`, `upload` and `submission`. A create deletes the row in `upload` and inserts the one in `submission` in the same write transaction, so the charge does not change and the sweep always finds one of the two. Before the commit it checks that the blob file is there, as SCR-038, decision 5, asks of a delivery; if not, `blobNotFound`. At a final state one transaction sets `blob_id` to `NULL`, `size_bytes` to 0 and lowers `used_bytes`; the file is deleted after it, or by the sweep after a crash. An expired upload loses its row and its charge in one transaction, and then its file.
- *The `CHECK`s.* `key_id` lets the vault find the waiting rows whose key has ended. `created` is there for the end that SCR-005 gives to an unknown outcome. `held` and `queued` always have a blob, a final row never has one, and `sending` may be either.
- *`submission_key`.* The newest is the highest `seq`. The vault removes a row only after the key's end, 21 days after issue (ADR-006, point 3).
- *`mailbox_role`.* SQLite lets many rows have `NULL` in a unique index (see "Checks"). It makes "a second inbox" impossible in the file and not only in T16c's code.
- *`email_hour`.* For the default list. Its use is not measured.

## 7. Error names

For SCR-060's registry. The seven of B5.6 stay.

| Name | Level | Source | Used by |
|---|---|---|---|
| `unknownMethod` | method | RFC 8620, 3.6.2 | a method that this version does not have |
| `requestTooLarge` | method | RFC 8620, 5.1, 5.3 | too many entries; 3.2 |
| `invalidArguments`, `stateMismatch`, `cannotCalculateChanges` | method | B5.6 | |
| `forbidden` | both | B5.6 | `EncryptedEmail/set` `destroy`, for now; `inbox` and `junk`; Part 2 |
| `overQuota` | set | B5.6 | number of mailboxes, of submissions that are `held` or `queued` |
| `notFound`, `willDestroy`, `invalidProperties` | set | RFC 8620, 5.3 | |
| `alreadyExists` | set, with `existingId` | RFC 8620, 5.4; D7 | EmailSubmission |
| `mailboxHasChild`, `mailboxHasEmail`, `cannotUnsend` | set | 8621:864-869, 4636-4638 | `Mailbox/set`, `EmailSubmission/set` |
| `blobNotFound` | set, without `notFound` | 8621:2934-2940; D13 | `EmailSubmission/set` |
| `rateLimit` | **method** (RFC 8620, 5.3 has it for a set error only) | | Part 2, `KeyLookup` |

No method gives `invalidPatch`, `tooLarge` or `singleton` as a set error, so they leave SCR-060's list of set errors. `tooLarge` (B5.6) is given by nobody in version 1 and stays reserved: an upload that is too large is `400` `limit` (SCR-060). An id that an entry is about and that is not in the account is `notFound`; one that an entry only refers to is `invalidProperties` (`parentId`, `mailboxIds`) or `blobNotFound`. A state that is well formed but newer than the vault's, or too old, is `cannotCalculateChanges` (SCR-038, decision 3). A malformed id or state is `invalidArguments`.

# Part 2

The rules of section 1 apply. No type here has a `state` (D1).

## 8. Quota

| Member | Type | Null | Meaning |
|---|---|---|---|
| `id` | the text `singleton` | no | RFC 8620, 5.3 has the word for a type with one object |
| `used` | integer | no | `quota.used_bytes` |
| `hardLimit` | integer | no | `quota.limit_bytes` |

**`Quota/get`**: `ids` may be `null`. RFC 9425 has more members (*recalled*); one account with one limit needs none.
**The number shown is what is charged, not the size of the messages.** It is the stored length of each body with its padding, `pkesk`, `envelope` and `routing`, plus uploads and submissions that are not final (SCR-038, decision 2, line 133: "Cost: padding is charged … The client has to explain that"). A body just over 16 MiB is charged as 64 MiB. The UI shows `used` of `hardLimit`, calls it "storage used", says once that sizes are rounded up for privacy, and never adds up message sizes of its own next to it. The text for a member is the CPO's.

```json
["Quota/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null},"c0"]
```
```json
["Quota/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"singleton","used":67109478,"hardLimit":5368709120}],"notFound":[]},"c0"]
```

## 9. Key

| Member | Type | Client sets | Null | Limits and meaning |
|---|---|---|---|---|
| `id` | `singleton` | no | no | |
| `submissionKey` | bytes | no | yes | Part 1, section 5. At most 1,048,572 bytes (SCR-036) |
| `keyBundle` | bytes | yes | yes, until the first | The signed container of SCR-049, 1 to 16,384 bytes |
| `signedDeviceList` | bytes | yes | yes, until the first | 1 to 16,384 bytes (*judgment*). No accepted bytes (T22, OP-10) |
| `wrappedArks` | bytes 213 | yes | yes | One recovery `WrappedArk` (SCR-007, part 1). The column is `NOT NULL` today; ADR-009 (Proposed) needs it to be able to be empty |

**`Key/get`**: `ids` may be `null`. **`Key/set`**: `accountId`, `ifUnchanged`, `update` with the one id `singleton`. Patch keys: the three members a client sets, never `null`. All of one patch is one transaction, because a reset changes all three.
`ifUnchanged`: object, required; for each member in the patch, and no other, the SHA-256 (bytes 32) of the bytes that the device read, or `null` if there were none. If one differs, nothing is written: `stateMismatch`, at step (4) of 1.7. The device then reads again and decides anew.
Set errors: `notFound` (another id) → `forbidden` (`wrappedArks` with an access token that did not come from a login) → `invalidProperties` `["keyBundle"]` if it is the first KeyBundle and `inbox` or `junk` is missing (SCR-038, decision 9).

- **The vault cannot verify what it stores here**: it does not link `inkfold-crypto` (`xtask/layers.txt`; O-37). It keeps the bytes; the edge and other clients check them. "Until … only tests sign a KeyBundle" (SCR-049) stays.
- **Two devices at once.** Without `ifUnchanged` the last write wins, and the recovery words that the member wrote down last could open nothing. The vault compares bytes and reads none of them.
- **A new recovery wrap needs a login.** `wrappedArks` is written only with an access token that came from a login and not from a refresh (SCR-060, decision 5, has the same for a new password), else `forbidden`. Otherwise an unlocked device in the wrong hands can replace it.
- **Gap: the wrapped OpenPGP, MEK, thread and AIK keys** (`WrappedKey`, SCR-007) have no column and no member. SCR-006 has to place them; without them a new device cannot open old mail.
- The pin receipt that ADR-001 (Proposed) wants from `Key/get` has no accepted frame, so no member.

```json
["Key/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ifUnchanged":{"keyBundle":null},"update":{"singleton":{"keyBundle":"AQID"}}},"c0"]
```
```json
["Key/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","updated":{"singleton":null},"notUpdated":{}},"c0"]
```

## 10. Device

| Member | Type | Client sets | Null | Limits and meaning |
|---|---|---|---|---|
| `id` | device id | no | no | |
| `encName` | bytes | update | yes | 1 to 1,024 bytes (*judgment*). Same gap as a mailbox name (O-10) |
| `created` | integer | no | no | Whole seconds since 1970 |
| `revoked` | bool | by `Device/revoke` | no | **The vault's word, unsigned.** Show it beside the signed device list, not in place of it |
| `cert` | bytes | no | yes | DER, public mode only |

At most 16 devices (ADR-005 and ADR-017, Proposed). A device is added by a link or by recovery, never by `Device/set` (ADR-009, Proposed; SCR-060).

**`Device/get`**: `ids` may be `null`. **`Device/set`**: `accountId`, `update`; the patch key is `encName`. Errors: `notFound`.

**`Device/revoke`**: `accountId`, `ids` (1 to 16). Not a method of RFC 8620. The answer has `revoked` (ids) and `notRevoked` (id → set error: `notFound`; `forbidden` if no device would be left that is not revoked: *judgment*, it stops a member from locking himself out by mistake). Revoking a revoked device succeeds. It works at once and without a signature (ADR-003, point 4, Proposed). The client then signs a new device list and sends it with `Key/set`.
*In the UI:* ask whether the device was stolen. If so, a revocation is not enough: a thief with the copied keys can sign a new list. The client asks for the recovery words and makes a reset in the same step (ADR-003, point 4). Without the words it says that the revocation depends on the server being honest.

**`Device/renewCert`**: `accountId` only. It renews the certificate of the **calling** device for the **same public key**, so no new request format has to be parsed. The answer: `accountId`, `cert`. `forbidden` before day 60 (B5.11) and in tailnet mode. Up to 180 days after the end is ADR-009 (Proposed). Cost: the certificate key does not change over the life of a device. *Judgment*, medium confidence.

```json
["Device/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["encName","created","revoked"]},"c0"]
```
```json
["Device/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"dddab0c5fe1ec70989d926c1d6e988d2","encName":"AQID","created":1778803200,"revoked":false}],"notFound":[]},"c0"]
```
```json
["Device/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","update":{"dddab0c5fe1ec70989d926c1d6e988d2":{"encName":"BAUG"}}},"c1"]
```
```json
["Device/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","updated":{"dddab0c5fe1ec70989d926c1d6e988d2":null},"notUpdated":{}},"c1"]
```
```json
["Device/revoke",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["dddab0c5fe1ec70989d926c1d6e988d2"]},"c2"]
```
```json
["Device/revoke",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","revoked":["dddab0c5fe1ec70989d926c1d6e988d2"],"notRevoked":{}},"c2"]
```
```json
["Device/renewCert",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f"},"c3"]
```
```json
["Device/renewCert",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","cert":"MIIB"},"c3"]
```

### 10.1 What a client does when it is told `deviceRevoked`

*Observed*: no text gives a rule, and none asks a client to wipe its keys (searched in `spec/`, `adr/` and `scr/`). The answer is not signed (ADR-003, point 4, line 107: the vault "may mark any device revoked at once, with no signature"). B5.7 has "Reuse revokes the device" (line 729), so an honest client can cause it by accident too: by SCR-060, with a refresh token sent again more than 120 s after a token of a later pair was first used. The account key is only on trusted devices and under the recovery words (ADR-017, point 1, Proposed). *Worked out*: a client that deletes its keys on this answer lets a faulty or hostile vault destroy the mailbox of a member with one device and no words.

**The rule** (ruling 6):

1. Stop every call, close the WebSocket, forget the access and refresh tokens. Do not try again in a loop.
2. **Keep** the account key, the device key, the local mail, drafts and unsent messages. Show "revoked by the server". Reading what is local stays possible, behind the device's own lock.
3. Offer the ways back: a device link or recovery (ADR-003, ADR-009).
4. **Delete keys only when the person at the device asks for it** and confirms, after a warning that names the case "this may be your only copy". Never by a timer, and never on a message from the server.
5. A signed device list that shows the device as revoked changes the text ("removed by one of your devices") and **not** rule 4. Every device holds the key that signs the list (ADR-003), so a thief with one device could otherwise wipe all the others.
6. So that it does not happen by accident, the client follows "The client's half" of SCR-060, decision 5.

Cost: a stolen device keeps what it has. No answer could change that: a thief keeps it offline. The UI must not promise a remote wipe. *Judgment*, high confidence on 1, 2 and 4, medium on 5. What would change it: a signed "erase" order that a stolen device cannot make, which no text has.

## 11. PushSubscription

| Member | Type | Client sets | Null | Limits and meaning |
|---|---|---|---|---|
| `id` | device id | no | no | The calling device. One subscription for each |
| `handle` | bytes 32 | create, required | — | From the relay (B5.8: "a 256-bit value"). **Never returned** (as RFC 8620, 7.2.1 does for `url` and `keys`) |

**`PushSubscription/get`**: `ids` may be `null`; it shows the calling device's own subscription only. An empty list means "register again": the vault drops a handle that the relay reports as gone.
**`PushSubscription/set`**: `accountId`, `create` (at most one entry; it replaces the old one), `destroy` (optional). Errors: `notFound`.
Left out: `url`, `keys`, `verificationCode` and `expires` (Web Push; there is no web client in V1, CTO decision H40), `types` (a push only wakes the app: ADR-020). How the vault keeps the handle at rest is O-10; it must be able to read it.

```json
["PushSubscription/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","create":{"k1":{"handle":"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g"}}},"c0"]
```
```json
["PushSubscription/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","created":{"k1":{"id":"dddab0c5fe1ec70989d926c1d6e988d2"}},"notCreated":{},"destroyed":[],"notDestroyed":{}},"c0"]
```
```json
["PushSubscription/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null},"c1"]
```
```json
["PushSubscription/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"dddab0c5fe1ec70989d926c1d6e988d2"}],"notFound":[]},"c1"]
```

## 12. Alias

| Member | Type | Client sets | Null | Limits and meaning |
|---|---|---|---|---|
| `id` | bytes 32, `address.hmac_addr` | no | no | Changes when `dir_key` does ("Rotate `dir_key` monthly", B2.3). A client never stores it |
| `state` | `active`, `killed` | update, to `killed` only | no | B5.5 |
| `encLabel` | bytes | update | yes | 1 to 1,024 bytes (*judgment*). Same gap as a mailbox name (O-10) |

- **The vault has only an HMAC of the address, so it cannot tell a client which address this is.** The client must put the address itself inside `encLabel`. An alias whose label is `null` can be shown only as "unnamed".
- **`Alias/get`**: `ids` may be `null`. Only kind `alias` of this account. At most 256 aliases for a member (*judgment*; B0.3 has 5,000 for an install), so all fit in one call.
- **`Alias/set`**: `accountId`, `update`. Patch keys `state` and `encLabel`. Errors: `notFound`. Killing needs no signature (ADR-013, Proposed). After `notFound` for a kill the client reads `Alias/get` again, finds the alias by its label and repeats the kill, because the id changes with `dir_key`. It never shows `notFound` as killed.
- **Waits:** create and revive. ADR-013 (Proposed) wants an AIK-signed grant with each, and its bytes are not accepted (SCR-003 is not written). `create` would take `{address, encLabel, grant}`. Until then a new alias comes from an administrator. FR-8's kill switch works; "hide my email" on the member's own does not.
- `encLabel` and the address are in two databases; the `intent` of B5.5 covers that.

```json
["Alias/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null},"c0"]
```
```json
["Alias/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g","state":"active","encLabel":"AQID"}],"notFound":[]},"c0"]
```
```json
["Alias/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","update":{"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g":{"state":"killed"}}},"c1"]
```
```json
["Alias/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","updated":{"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g":null},"notUpdated":{}},"c1"]
```

## 13. KeyLookup

**`KeyLookup/query`**: `accountId`, `address` (text, 3 to 254 bytes, *judgment*). One address a call, because the vault fetches from a host that the caller names. The answer: `accountId`, `address`, `keys`: 0 to 8 OpenPGP certificates as bytes, together at most 262,144 bytes (*judgment*). Nothing found, a refused address and a host that does not answer give the same empty list, so the method is no port scanner. Too many calls: `rateLimit` at **method** level (RFC 8620 has it for a set error only); T46 fixes the number.
It is not the standard `/query`: no filter, ids or state. A key found here is not proven to be the recipient's. The vault learns whom the member looks up. V1 sends nothing that uses it except to an outside OpenPGP user, so it is built last (ruling 7). Keys of local accounts are ADR-011 (Proposed) and wait.

```json
["KeyLookup/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","address":"someone@example.org"},"c0"]
```
```json
["KeyLookup/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","address":"someone@example.org","keys":["xsBN"]},"c0"]
```

## 14. Feedback

ADR-020 (Proposed) defers it: a member's "junk" only moves the message. `Feedback/set` answers `unknownMethod`, whatever arguments pass the door, and nothing is stored or logged from it. The call and the answer look like those of `import` in 3.5. The name stays in the list of B5.6 and in `METHODS` with its row (T18, OP-15). No new error name: a client does the same for "deferred" and "unknown".

## 15. Administration, listed only

A later request gives these their shapes (B5.10, `urn:x-inkfoldmail:admin`): `Account/get`, `/query`, `/set`; `Domain/get`, `/set`; `Address/get`, `/set`; `Invite/set`; `Device/revoke` for others; `Account/offboard`; `AuditLog/query`; `OrgRecovery/get`, `/set`; `Install/get`, `/set`. `Device/revoke` is under two capabilities (AF-33), so the authorisation table is keyed on capability **and** method.

# Rulings, spec text and tests

## Rulings given by the CTO, 2026-12-29

| # | Question | Ruling | What would change it |
|---|---|---|---|
| 1 | A 24th method, `EmailSubmission/get` | Yes | Another way for a client to read the state |
| 2 | Capability of a changed standard method | `EmailSubmission` under `submission`, `PushSubscription` under core, all others under crypto. T18, OP-8, leaned the other way | A stock JMAP client |
| 3 | A sent copy until SCR-006 | B of 3.5, a copy to oneself; filed only by the sealed `auth_summary`, never by `Message-ID` | O-20 answered before T25 |
| 4 | Keywords | The closed list of five | A client that needs more; then a list of six, not free text |
| 5 | `submission` | Holds a blob id, not the sealed bytes | A measurement that shows the row is cheap |
| 6 | `deviceRevoked` | A client never deletes keys on it, 10.1 | A signed erase order |
| 7 | `KeyLookup/query` | Shape accepted, built last | The CPO's list for V1 |
| 8 | The numbers marked *judgment* | Accepted as starting values: 2,000 open submissions, and the 8,388,608 of 3.2 counted as written | Measurements in T19 |
| 9 | The roles `sent`, `drafts`, `trash`, `archive` | Yes | O-10 answered with a place for them |
| 10 | `pkesk` | Never `null` on the wire; a destroyed message is `notFound` | The cryptographer asks for a visible remnant |
| 11 | `sending` | Begins before the first `Submit`, only when a link is up, and does not go back; `failed` has a reason. After a deferral the same `Submit` goes again. After a lost answer or a restart: SCR-005 | SCR-005 |
| 12 (check, M3) | A submission of unknown outcome | No end is set here. It keeps its blob and its charge until SCR-005 gives it one, before real mail. Until then the client offers no "send again" for it (delta, D1) | SCR-005, VB-14 |
| 13 (check, S14) | `EncryptedEmail/set`, `destroy` | `forbidden` until shredding is ruled. The cost, for incoming mail and for sending, is in 3.4 (delta, D8) | That ruling |
| 14 (check, S13) | One message served twice | Shown once only if `routing` and `edgeSig` are both equal and both messages have passed stage 3 (delta, D4) | — |
| 15 (delta, D2, D6) | The end of a submission key | 21 days after issue, and its row is kept until then. A waiting row whose key is not kept is `keyExpired`. A client seals only to the newest key | SCR-005: a frame for a key destroyed early |
| 16 (delta, D3) | The transaction of a `/set` | That of the account's database; the state of an alias goes by the `intent` | — |
| 17 (delta, D5) | The id after a refused create | The same id, sealed again. A new one only after `canceled` or `failed` | — |
| 18 (delta, D7) | A message of an epoch that ended as compromised | Shown as "not verified", without `auth_summary` and without the uses that stage 1 forbids | O-24 |

## Text for the spec

> **B5.6, after "Methods":** The arguments, answers, members, limits and errors of each method are those of SCR-061, to be kept in `spec/jmap.md`. The methods also include `EmailSubmission/get`. `Feedback/set` is not in version 1 and answers `unknownMethod`. `EncryptedEmail/import` answers `unknownMethod` until mail sealed by a client can be stored. `EncryptedEmail/set` answers `forbidden` to each `destroy` until the order of shredding is decided. A `/set` is one write transaction in the account's database, with a savepoint for each entry; `oldState` and `newState` are read inside it. A download serves only a blob that a row of `email` names.
>
> **B5.6, "Example":** `"routing"` and `"sealEpoch"` are added to `properties` and to the answer. A client opens the envelope with the served routing bytes and never builds them. It checks that they name its own account. `edgeSig` covers the body; until the client has checked it, everything in the envelope is an unchecked claim, and nothing is done with it. A good seal of an epoch that ended as compromised proves nothing: the message is shown as "not verified".
>
> **B5.5, table `submission`,** replaced:
>
> ```sql
> CREATE TABLE submission(id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=16), blob_id BLOB UNIQUE, size_bytes INTEGER NOT NULL CHECK(size_bytes>=0), key_id BLOB NOT NULL CHECK(length(key_id)=32), rcpt_count INTEGER NOT NULL CHECK(rcpt_count BETWEEN 1 AND 100), hold_until INTEGER, state TEXT NOT NULL CHECK(state IN('held','queued','sending','delivered','failed','canceled')), failure TEXT CHECK(failure IN('keyExpired','refused','undelivered')), created INTEGER NOT NULL, updated INTEGER NOT NULL, CHECK((state='failed')=(failure IS NOT NULL)), CHECK((blob_id IS NULL)=(size_bytes=0)), CHECK(state NOT IN('held','queued') OR blob_id IS NOT NULL), CHECK(state NOT IN('delivered','failed','canceled') OR blob_id IS NULL));
> ```
>
> **B5.5, added to `account.db`:** `CREATE UNIQUE INDEX mailbox_role ON mailbox(role);` and `CREATE INDEX email_hour ON email(received_hour,id);` **Added to `system.db`:** `CREATE TABLE submission_key(seq INTEGER PRIMARY KEY, signed BLOB NOT NULL);` A row is removed only after the key's end, 21 days after issue.
>
> **B5.5, after "garbage collection removes after 1 hour":** Garbage collection and `fsck` treat a blob as an orphan only if no row of `email`, `upload` or `submission` names it. A submission takes over its upload's blob and charge in one transaction, and gives both back in the transaction that makes it final.
>
> **B5.4, "Submission states":** The vault sets `sending` before the first `Submit` that carries the submission. It sets it only when a link to the edge is up, and never sets it back. A submission can be cancelled before that and not after. After a deferral the vault sends the same `Submit`, with the same id, again. In the transaction that would set `sending` it first asks whether the submission's key is still kept and has not ended; if not, the submission is `failed` with `keyExpired`.
>
> **B5.7, "Devices and tokens":** A client that is told `deviceRevoked` stops and keeps its keys. It deletes them only when the person at the device confirms it.

## Tests that the build cards must carry

- **T02c.** Every example here is read and written back byte for byte after white space is removed. The example call of B5.6, with an id of SCR-053's form, is still read. For each object: an unknown member, a double key, a missing required member, `null` where none is allowed → refused. Absent and `null` stay different for `properties`, `parentId`, `threadHint`. Patch keys: each listed key; `mailboxIds`, `keywords`, `keywords/$label`, `mailboxIds/x`, `mailboxIds/m01`, the values `false`, `1` and `[true]`, a list or `null` for the patch → refused; one key twice, also when one is escaped → refused. `isAscending` absent → refused. An answer to `/get` with some `properties` has exactly those members and `id`. `routing` of 38 and 40 bytes, `edgeSig` of 63 → refused.
- **T18a2.** 256 entries pass and 257 are `requestTooLarge`, counted over create, update and destroy. The order of 1.7 with calls that are wrong in two ways, the size of the answers so far before an unknown method; 257 malformed ids are `requestTooLarge`; 129 ids, each twice in `destroy`, are too; so are 257 `ids` of `Device/revoke`. `maxChanges` 0. A deferred method answers `unknownMethod` for any arguments that pass the door. Every method in the table has one capability and one row.
- **T19.** Mailbox: a second `inbox`; a circle of one, two and three; the 257th; destroy of `inbox`, of a parent, of one with mail. Email: the last mailbox removed; update and destroy of one id: `willDestroy` and, until shredding is ruled, `forbidden`, and nothing changes; an update without effect leaves the state; two devices that set different keywords both win; `ifInState` old → nothing written. **A delivery at the same moment as a `/set` with several entries:** a client that goes on from `newState` still hears of it. One entry of three fails: the other two are done and it leaves no trace. One update with four patch keys writes one entry of type 2 and none of type 1. Keys run by number: `eV` before `e10`. `destroy`: `forbidden` for an id of the account, `notFound` for any other, and no byte changes. Once shredding is ruled: `notFound` afterwards, the download fails, `used` falls by `size_bytes`. `/get`: six messages of 1,048,576 bytes each → `requestTooLarge`, five pass, and one alone passes. `/query`: hours equal, both directions, `limit` absent, `null`, 0, 256, 257, with `limit` in the answer for the first two and the last; a negative `position`; a state that changed between pages. **The 39 bytes of `routing` come back exactly as stored**, also when they do not agree with the columns. Another account's ids look like ids that do not exist (INV-11).
- **T25.** The same create twice, before and after the end → one submission and `alreadyExists`. A hold of exactly 7 days, and one second more. The 2,001st that is `held` or `queued` is `overQuota`; rows that are `sending` do not count. Cancel in each of the six states. No link: a due submission stays `queued` and can be cancelled. The first state with a hold, without one and with one in the past. `alreadyExists` for a cancelled one, and `/get` then says `canceled`. The upload is charged once and given back at the end. A create whose blob file is gone: `blobNotFound`, and nothing is written. An expired, a foreign and a used `blobId` give the same error. *Once the key record has accepted bytes:* the older of two keys whose dates are both valid passes; one past its `not_after` is `invalidProperties`, though the vault still keeps it; at a key's end `held` and `queued` become `failed` with `keyExpired`, and `sending` does not; a waiting row whose key row is gone, after an outage of more than 21 days, becomes `keyExpired` and no `Submit` leaves. *After SCR-005:* a submission that the edge defers stays `sending` and goes again with the same id; cancel at the same moment as `Submit`, exactly one wins; `refused` and `undelivered`; a lost answer and a restart.
- **T16c.** The statements of section 6; the sweep does not delete a blob that a submission **or an upload** names, also after 61 minutes; a crash at each step of upload, create and end, and `used_bytes` equals the recount each time; an expired upload; `foreign_keys=ON`. Refused by the table: `held` without a blob; a final row with one; no blob with a size, and a blob without; a `NULL` id; an id of 1 byte; −5 recipients; `failed` without a reason. Taken: `sending` without a blob.
- **T32b.** Two rows in `submission_key`; the newest is the highest `seq`; a row is still there on the day before the key's end.
- **T20c.** A blob that only `upload` or `submission` names is `404`, as an unknown one.
- **T47.** First KeyBundle without `junk`; all three keys of one patch or none; `ifUnchanged` with an old hash, with `null` for something that is there, with a member missing or too many → nothing written; `wrappedArks` with a token from a refresh → `forbidden`; a kill with an id from before `dir_key` changed; a crash between the `intent` of a kill and its end, and the kill is done after the restart; the last device cannot be revoked; revoke twice; `handle` never in an answer or a log (T26); `Alias/set` to `active` refused.
- **Client library (a card is needed).** Section 3.1: a record that names another account, a wrong hour, a changed envelope, a changed body, an unknown epoch, a wrong `content_sha256`: each with its own result and no content shown. An epoch that ended as compromised: "not verified", no `auth_summary`, no reply address from it. A message from outside with the `Message-ID` of a sent one is not moved. Two rows with equal `routing` and `edgeSig`, both checked, are shown once; before the check, twice; with equal delivery ids and another `edgeSig`, twice. No reply address comes from an unchecked envelope. A thread hint that does not match. After `alreadyExists` the state is read; after `undelivered` only the named recipients get it again. A submission that stays `sending`: no "send again", also after `cannotUnsend`. A create refused for its `keyId`: sealed again to the newest key, under the same id. Section 10.1: after `deviceRevoked` the keys are still there.

## What this does not decide

Keys and layouts for `encName`, `encLabel` and the handle (O-10). The edge-seal bytes (O-13) and what `content_sha256` covers (O-15). A client's signature (O-20). The sealed submission (O-23). How a client gets the edge's key (O-24). The hash of `threadHint` (O-27). What shredding erases, and so when `destroy` works. "Outcome unknown" (VB-14, the CEO's) and the end of such a submission; what the vault does after a lost answer or a restart; how `OutStatus` maps to `failure`; a suspended account's queue (all SCR-005). The vault's check of the routing record at ingest (SCR-004). A web client: H40 has none in V1, so a UI that runs in a browser would reopen that decision; not settled here. The size of a request and of a whole response (T18 OP-6, SCR-060). How long an upload lives (T20, OP-12).

## Conflicts found between texts

| Texts | Conflict | Here |
|---|---|---|
| B5.6 example / B5.2, SCR-047 | The answer cannot be opened or checked | `routing`, `sealEpoch` |
| B5.5 shredding / SCR-038 | Row kept with `NULL`, or row deleted | Same result on the wire |
| B5.4 step 2 / SCR-038 decision 11 | A sent copy is asked for and cannot be stored | 3.5 |
| B5.6 methods / B5.4 states | Six states that no method can read | Ruling 1 |
| ADR-006 / RFC 8620 | `invalidArguments` for one entry of a `/set` | `invalidProperties` |
| B5.5 `submission.sealed` / the upload rule of B5.6 | The bytes would be stored twice | Ruling 5 |
| ADR-018 state table / the `CHECK` of `submission` | "Outcome unknown" has no value | VB-14 |
| B5.5 `wrapped_arks NOT NULL` / ADR-009 | An account without words yet | T47 or SCR-006 |
| B5.10 / B5.6 | `Device/revoke` twice (AF-33) | Key on capability and method |
| ADR-006, point 4 ("does not send it again") / ADR-018, point 6 (a repeated `Submit` is answered from the record) | Whether a submission without an answer goes again | SCR-005 |
| ADR-018, table and point 8 / ruling 11 | A deferred submission stays `queued` | It stays `sending` |
| ADR-018, point 3, check 7 / B5.4 `hold_until` | A hold that has not passed at the edge is refused, not deferred | SCR-005 |
| B5.5 garbage collection after 1 hour / T20, OP-12, 24 hours for an upload | A waiting upload would be deleted | The sweep asks `upload` too |
| ADR-003, point 4 ("The vault verifies the device list against `account.aik_pub`") / `xtask/layers.txt` | The vault cannot verify it: it does not link `inkfold-crypto` | O-37; it keeps the bytes |
| SCR-038, decision 9 ("The store takes the one with the lowest id") / `mailbox_role` | There can be no second one | The index; the sentence has no case left |
| B5.7 "Reuse revokes the device" / ADR-017 | An accident could cost the only keys | 10.1 |

## Effects elsewhere

- **SCR-060.** The names of section 7. Its sentence on `notFound` becomes "an id that an entry is about". `invalidPatch`, `tooLarge` and `singleton` leave its list of set errors. One unit for the 8,388,608: the length as written. A download serves only what a row of `email` names. The refresh rule in 10.1, and "a token from a login" for `wrappedArks`.
- **SCR-005**, before real mail: the end of an unknown outcome, and whether the sender may then send again; a lost answer and a restart; a deferral for a hold that has not passed; the map of `OutStatus`; a suspended account's queue. The part of T25 that submits waits for it.
- **SCR-004 and T17b.** The vault's check at ingest, with a `Nack` code. T17b does not ship without it.
- **SCR-006.** 3.5, `WrappedKey`.
- **SCR-038.** Decision 9's sentence on the lowest id is moot with `mailbox_role`. On the branch of T16b2 a test in `crates/inkfold-store/src/database/tests/insert.rs` makes a second `inbox` to prove it, and must go when the index comes.
- **T18.** `METHODS` and `TABLE` gain a row; the count covers `Device/revoke`; the `Caller` of the door says nothing yet of whether the token came from a login, and `Key/set` needs it (T18b, with T22's token). **T16c.** Section 6, the sweep and `fsck`. **T32b.** `submission_key`. **T20.** The life of an upload; the download rule.
- **T05d and O-16.** The bytes of `auth_summary`; until then a sent copy stays in the Inbox.
- **The UI document.** 3.1, 3.4, 3.5, 5, 8, 10.1.

## Checks

The examples were read by a throwaway script in Python: JSON without double keys, the forms of SCR-053, the lengths of bytes, and each member against its table and its order. The SQL of section 6 was run in SQLite 3.50.4 on top of `spec/account.sql`: eleven bad rows of `submission` are refused; a waiting, a final, a failed and a `sending` row without a blob are taken; a second `inbox` is refused and two mailboxes without a role are not.
*By the check:* the patch reader, the state model of 1.5 and the arithmetic of the charge were run in throwaway code of its own. A delta check of the corrected text accepted it with eight points (D1 to D8), and all are in.

## Not checked

- No product code was built. The patch reader that the check ran was its own.
- Everything still marked *recalled*: RFC 9425, and the names of five roles in the IANA registry.
- No number was measured: not the size of a real envelope, not the time of a query over 500,000 messages, not the 50 ms of B1.3.
- That a copy to oneself passes the edge's checks and SPF or DMARC handling for local mail (3.5, B).
- SCR-060, accepted on the same day, was read only where the two touch.
- What rests on ADR-006, 011 and 018 rests on Proposed records.

## Draft row for `docs/company/decisions.md`

| 2026-12-29 | SCR-061 accepted, both parts: the arguments and objects of the JMAP methods. `EncryptedEmail` also carries the 39 stored routing bytes and the seal epoch; until the client has checked `edgeSig` over the whole body, the envelope is an unchecked claim and nothing is done with it. A `/set` is one write transaction. A destroyed message is `notFound`, and `destroy` is `forbidden` until shredding is ruled. Five keywords, six roles, a flat filter, one sort. A submission is an uploaded blob with an id made by the client; `EmailSubmission/get` is added; `sending` begins before the first `Submit` and does not go back. `import`, drafts and stored sent copies wait for SCR-006 and SCR-007; until then a sent copy is mail to oneself, filed only by the sealed `auth_summary`. `Key/set` names what it replaces, and a new recovery wrap needs a login. On `deviceRevoked` a client keeps its keys. `Feedback/set` answers `unknownMethod`. | CTO, under the CEO's delegation | B5.6 fixes the fields of one method, so no UI and none of T02c, T18a2, T19, T25 and T47 could be built | RFC 8621 as it is: it needs the server to read mail. Free keywords: they show labels to the server. One transaction for each entry: a client can miss a message | Mailbox names have no key yet (O-10); the sealed submission has no bytes (O-23). Before real mail: SCR-005 must end a submission of unknown outcome, whose blob and charge stay and can stop incoming mail and sending, and which the client cannot send again, and shredding must be ruled, or no member can free storage. The part of T25 that submits waits for SCR-005. Numbers are starting values. Not reviewed by a cryptographer |
