# SCR-101: The wire forms of enrolment, links and recovery

- Status: **proposed.** Checked by Fable 5.2 on 2026-12-30 ("accept after changes"); the changes and the CTO's rulings on them are worked in. The CTO accepts. Not reviewed by a human
- Date: 2026-12-30
- Author: drafted by an agent (Opus 5.6) for the CTO. Points 1 to 8 are the CTO's working readings, given with the order for this request; card T02h is being built on them. Points 9 and 10, and what is marked "CTO ruling, 2026-12-30", are his rulings after the check
- Spec sections changed: none by itself. It is an addendum to SCR-070 (decisions 2, 6, 8 and 10) and SCR-071 (decisions 2, 3, 5 and 6), whose text the spec gains
- Accepted requests changed: SCR-070 and SCR-071 gain the sentences below. **One sentence of SCR-070, decision 8 (`070:131`), is withdrawn: that a new device joins over the private network "also in an install in public mode"** (point 10). SCR-060, decision 3, gains one name of a limit, `maxLinks`, and SCR-061, section 7, one more use of `overQuota`. No accepted file is edited; this one is read beside them
- Protected parts touched (B0.9): **"JSON strictness and the error model (B5.6)"**: which answers the four `/link` calls with a token give, one more name of a limit (`maxLinks`), an answer for cases that had none (points 4, 6 and 9), two more values that a closed list shows (point 8), and the members of the answers. Its rules on strict JSON stay. "Coding rules (B10)" are applied in point 7 and not changed. The hashes of point 1 are a comparison of stored bytes and no part of B6.1 to B6.8
- Invariants: INV-7 is applied in point 7. None is changed. Point 8 serves the "member-visible feed of admin actions" of B2.1, row A9
- Human review needed: none beyond the CTO. No cryptography is chosen. It is a wire format, so the review of B6.9 stays owed before real mail (`scr/README.md`). For disposable test keys only
- Sources: SCR-053, 060, 061, 069 to 073 and 082, all accepted; SCR-081 (pull request 126, not on `main`); `plan/tasks/T37.md` (card T02h); `crates/inkfold-wire/src/`
- Line numbers: `main` at `bc894d4`. `070:35` is line 35 of `scr/070-invites-and-enrolment.md`, and so on

*Ruled*: a working reading of the CTO. *Computed*: by a throwaway script in Python, not by our code. *Worked out*, *judgment* and *recalled* are what they say. **O-n** is a point that the first text left open: all are ruled, and the list is at the end.

## Summary

SCR-070 and SCR-071 name the calls and their fields. In some places they leave open how a field is written, which names it has or where its limits are. Two programs that each guess would not understand each other. This request writes the forms down. It adds no call, no field that carries new information, and no right. It also gives the calls their size limits, names the answers that were missing, and withdraws one sentence that could not work.

## The ten points

| # | Is the gap real? | In one line |
|---|---|---|
| 1 | Yes | `/recovery/wrap` answers seven members and `hashes`, an object with the same seven names |
| 2 | Yes | `/link/pending` answers `{"handover":null}`, never a bare `null` |
| 3 | Yes | `h` is 1 to 253 of `a-z 0-9 . -`, a name and no address; bytes have one spelling |
| 4 | Yes | `revoke` has 0 to 16 ids, none twice |
| 5 | Half: the upper limit is there, the lower one is not | `expiresIn` is 1 to 86,400 |
| 6 | Mixed; each row says so | Forms that follow from accepted text, and three that need a reading |
| 7 | Yes | The secret `s` never lives in a type of `inkfold-wire` |
| 8 | Small: names and numbers are there, `role` in the answer is not said | Two names more in `AuditAction` |
| 9 | Yes, found by the check | Limits of size, and the answers to a dead link and to a fifth one |
| 10 | Yes: two rules of SCR-070 exclude each other | Nobody enrols or links in an install in public mode for now |

### 1. The answer of `/recovery/wrap` (*ruled*)

- **Now** (`071:100`): "`200` with the wrapped ARK, the four wrapped keys, the signed list, the binding, and the hash of each". No name of a member, no place for the hashes, and not said what is hashed.
- **Proposed,** added to SCR-071, decision 6, under the table:

  > The answer of `/recovery/wrap` has exactly eight members: `wrappedArks`, `wrappedOpenpgp`, `wrappedMek`, `wrappedThreadHmac`, `wrappedAik`, `signedDeviceList`, `enrolmentBinding` and `hashes`. `hashes` is an object with exactly the first seven names, and each value is 32 bytes: the SHA-256 of all the bytes of that member, as they are stored and before they become text. None is ever left out or `null`.

- **Why.** The seven names are those of `/enrol/account` (`070:93`) and `Key/get` (`070:72`). `/enrol/account` requires all seven (`070:93`), so an account that can recover has them all. SCR-081, change 1 (**proposed** where it was read), has the columns `NOT NULL` too.
- **Two hashes of one list.** `hashes.signedDeviceList` covers the container **with** its signature, as `ifUnchanged` in SCR-061 does: "of the bytes that the device read" (`061:463`). The `device_list_hash` of a KeyBundle covers the signed part **without** it (`069:62`). They differ, and the first is the one for `ifUnchanged`. The client works it out from the list itself and does not copy the vault's value.
- **Cost.** 448 bytes that a client could work out by itself (*computed*; O-1, kept). The largest answer is above the 98,304 bytes that `/enrol/account` may have: point 9 has the client's limit.
- **Touches.** Tests: the example; one of the eight missing, unknown, `null`; a hash of 31 and 33 bytes. **Built by** T02h; filled by T37g; read by T51p.

### 2. The answer of `/link/pending` (*ruled*)

- **Now** (`071:47`): "`200` `{handover}`, or `null`". It can mean the body `null` or the member `null`.
- **Proposed,** in place of these words:

  > `200` `{"handover":"<1,432 bytes>"}`, or `{"handover":null}` while no hand-over has come. The member is always there. The body is never `null` alone.

- **Why.** Every body of these calls is an object, so one strict reader serves. "Is required, may be `null`" is one of the four kinds of field that `crates/inkfold-wire/src/lib.rs` has.
- **Cost.** None known.
- **Touches.** Tests: both answers; `null`, `{}` and an unknown member refused. **Built by** T02h; answered by T37f; read by T51o.

### 3. The host in the two QR texts (*ruled*)

- **Now** (`070:33`, `071:37`): "`h=<host>`". `070:35` gives rules for bytes and for the port, and none for the host. `070:40` has for the address in the descriptor "the host in small letters".
- **Proposed,** added to SCR-070, decision 2, after "the port is decimal without a leading zero". SCR-071, decision 2, has the "Same rules":

  > `h` is 1 to 253 characters of `a-z`, `0-9`, `.` and `-`. Any other character is refused, a capital letter and `%` too. The port is 1 to 65,535. The limit of 512 bytes holds for the whole text, so a long host is refused by it first. A writer makes no text that the reader would refuse.
  >
  > `h` is a name and not an address. A text with an empty part is refused (a dot first, last or doubled), and so is one whose last part is all digits, which every IPv4 address in four parts is. A name outside ASCII is written in its `xn--` form. *(CTO ruling, 2026-12-30)*
  >
  > Each base64url member of a QR text, `s` included, is read as SCR-053, decision 4, has it: with the number of characters shown, and refused if the unused last bits are not zero. So each value has one spelling. *(CTO ruling, 2026-12-30)*

- **Why.** With these rules a name needs no escape and has one spelling, and no character of it can end the member (`&`), begin a port (`:`) or a path (`/`). 253 is the usual greatest length of a name in the DNS (*recalled*). 22 characters hold 132 bits for 128, and 43 hold 258 for 256: without the rule on the last bits a 16-byte value had 16 spellings and a 32-byte value 4 (*worked out*). `10.0.0.1` and `010.0.0.1` would have been two spellings of one address.
- **Cost.**
  - **No IPv6 literal can stand in a QR text:** it needs `:` and brackets.
  - **No IPv4 literal either.** An install that is reached by its address alone needs a name before it can invite or link.
  - **A name outside ASCII** has to be turned into its `xn--` form by whoever writes the text (T44e1, T51n, T51o).
  - **A last part such as `0x7f` passes** *(CTO ruling, 2026-12-30)*. It is not all digits, and some programs read it as an address (*recalled*). The pin `spki` holds whatever the host is, and no honest name ends so.
  - **No name with `_`.** Such an install needs another name before it can invite.
  - **253 is never reached** (*computed*). The rest of an invite takes 269 characters and the port, that of a link 267 and the port:

    | Port | Longest `h` in an invite | Longest `h` in a link |
    |---|---|---|
    | 1 digit | 242 | 244 |
    | 3 digits, `443` | 240 | 242 |
    | 5 digits | 238 | 240 |

- **Touches.** Tests: each longest host above and one character more; `A`, `_`, `:`, `[`, `%`, a letter outside ASCII; empty; `.`, `.a`, `a.`, `a..b`; `10.0.0.1`, `a.1` and `1`; `xn--a.example`: taken; one last bit that is not zero in a member of 22 characters, in `s`, and in one of 43; port 0, 65,535, 65,536 and `0443`. The two examples stay at 289 and 287 characters. **Built by** T02h; the host is written by T44e1, T51n and T51o.

### 4. `revoke` in `/recovery/device` (*ruled*)

- **Now** (`071:102`): "`revoke` (ids)". No number, and nothing on an id given twice. `071:115` has only what the app puts in: "Its default is every other device".
- **Proposed,** added to `071:115`:

  > `revoke` is a list of 0 to 16 device ids and is always there. An id given twice is refused with the whole body, as a wrong shape, before anything is looked up. So is a list that holds the `deviceId` of the same body: the reader refuses it, `400` `notRequest`. *(CTO ruling, 2026-12-30)*

- **Why.** An account has at most 16 devices that are not revoked (`071:88`), and `Device/revoke` takes at most 16 (`061:493`). 0 is needed: the only entry of the list may be gone already, or the member keeps all.
- **Cost.** It differs from `/set`, where "an id twice is handled and answered once" (SCR-061, 1.5). A client that joins two lists must take out doubles first (O-4, kept: this call gives no answer for each id).
- **Touches.** Tests: 0, 1, 16 and 17 ids; one twice; the new `deviceId` in it; the member missing or `null`. **Built by** T02h; T37g acts on it; T51p sends it.

### 5. `expiresIn` in `Invite/set` (*ruled*)

- **Now** (`070:160`): "`expiresIn` (seconds, at most 86,400)". Whether 0 is allowed is open.
- **Proposed,** in place of the words in brackets:

  > (whole seconds, 1 to 86,400)

- **Why.** An invite of 0 seconds is over when it is made, but it takes the login and one of the 64 places. 86,400 is the "valid 24 hours" of B5.10 (`spec/SPEC.md:828`).
- **Cost.** None known. A client that wants to end an invite uses `destroy`.
- **Touches.** Tests: 0, 1, 86,400, 86,401, `-1`, `1.0`; missing. **Built by** T02h.

### 6. Smaller readings (*ruled*)

**6a. Forms.** Proposed as one paragraph after the table of SCR-070, decision 6, for all calls of SCR-070 and SCR-071:

> Every body and answer is one JSON object, read as B5.6 has it: each member required unless it is said otherwise, none unknown, none twice, in any order. In JSON an account id and a device id have the text forms of SCR-053, and other bytes are base64url with exactly the number of bytes given. `expires` is whole seconds since 1970. `ifUnchanged` in `/link/approve` and `/recovery/device` is one text of 32 bytes, the SHA-256 of all the bytes of the stored list, and never an object or `null`. `/link/collect` leaves out what is not there yet. `Invite/set` answers in the common form of SCR-061, 1.5; `create` and `destroy` may each be left out, and `login` has at least 1 byte. *(CTO ruling, 2026-12-30)*

| Reading | What the texts say | So |
|---|---|---|
| `accountUuid` is `"00010203-0405-…"`, `deviceId` is 32 hexadecimal digits | `070:160`: "`accountUuid` (16 bytes)". SCR-053, decision 2, has the two forms. But SCR-061, 1.1: "'Bytes *n*' is a base64url text" | **A real doubt.** The name of the kind wins over the number of bytes. **In the QR texts the same id is 22 characters of base64url** (`acc`, `070:33`): one id, two texts, one for each place |
| `expires` is seconds since 1970 | `071:45`: "`{expires}`"; `070:160`: "answers `id` … and `expires`". No unit. `070:39` has "`created` is seconds since 1970", and SCR-061 has it for `holdUntil` and `updated` | Open in words, clear by all other times |
| `ifUnchanged` is one hash | `071:72`: "the hash of the present list, as in SCR-061". There it is an object with a hash for each member (`061:463`) | **A real doubt.** One value is replaced, so one hash. It is never `null`: the list is `NOT NULL` (`070:246`) |
| `/link/collect` leaves `r` out | `071:49`: "`{state:"waiting", r}` once `r` is there". Not said what comes before | As `/web/collect` answers `{"state":"waiting"}` alone (`082:124`). Three answers and no other mixture: `waiting`; `waiting` with `r`; `approved` with `sealed`, `approval` and `signedDeviceList` and without `r` (`071:52`) |
| `mode` is `tailnet` only | `070:33` writes `mode=tailnet`; `070:131`: "Public mode is not decided here" | Follows for an install on the private network. `mode=public` is refused until its own request. **An install in public mode cannot enrol anybody meanwhile: point 10** |
| Any order in JSON | `070:35`: "Exactly these members in this order" | Said of the QR text, and holds for that alone. SCR-061 has "A reader takes any order" for a patch (`061:244`) |
| `signedDeviceList` is exactly 247 bytes in `/enrol/account`, and 1 to 16,384 elsewhere | `070:93`: "(247)". `069:35`: at most 7,846, "below the 16,384 of `signedDeviceList` in SCR-061, which stays" | Follows. 247 is a list of one device with nothing revoked |
| `Invite/set` in the common form | `070:160` names what `create` and `destroy` take and that `create` "answers `id` … and `expires`" | Follows from SCR-061, 1.5 and D1: `accountId` (`install`), `created`, `notCreated`, `destroyed`, `notDestroyed`, and no state. `update` is unknown |
| `login` has at least 1 byte; no other limit of their own for `login`, `quotaBytes` and `outboundPerDay` | `070:160` gives none | An empty login would take the name "" for good. The other two are integers from 0 to 2^53 − 1 (SCR-053, decision 5). *What bounds the login above:* only the size of the request |

**Set errors of `Invite/set`.** Proposed, added to SCR-070, decision 10:

> A login that is taken is `invalidProperties` `["login"]`. The 65th unused invite is `overQuota`. A role that the caller may not give, or an invite that the caller may not withdraw, is `forbidden`, and so is withdrawing a used invite. An id without an invite is `notFound`. A new invite is checked in this order, and the first that holds is the answer: `forbidden`, `overQuota`, `invalidProperties` `["accountUuid"]`, `invalidProperties` `["login"]`. *(CTO ruling, 2026-12-30)*

The first is in the form that `070:160` has for a taken id, the second is what SCR-061, section 7, has for a number that is full, the third is as in `Account/set` (`073:75`). Reach comes first there too.

**6b. Lengths** that `071` has only in its running text, or not at all:

| Member | Bytes | Source |
|---|---|---|
| `handover` | 1,432 | `071:46` |
| `sealed` | 1,268 | `071:64` |
| `approval` | 264 | `071:65`: "200 bytes and 64" |
| `linkKey`, `inviteKey`, `devicePublicKey`, `recoveryPublicKey` | 32 | Ed25519 public keys. `070:160` and `070:93` have the number for `inviteKey` and `recoveryPublicKey`, `070:175` for the device's key; for `linkKey` it is *worked out* |
| `r` | 32 | `071:39` |
| `registrationRequest`, `registrationResponse`, `registrationUpload` | 32, 64, 192 | `070:92` and `070:93`; for the recovery the same |

- **Cost.** **A repeat is known by the hash of the body as it came** (`070:110`, `071:107`). The order of members is free, but the same content in another order is another body: `x:inviteUsed` or `x:deviceExists`. So a client keeps the bytes that it sent and does not write them anew (`070:123` already asks for that). And a list between 7,847 and 16,384 bytes passes this reader; only clients refuse it. In `/link/approve` a list of 16,384 bytes makes a body above that call's limit (24,054 bytes, *computed*), which is refused first.
- **Touches.** Tests: each length and one byte more and less; an account id in base64url and a device id with hyphens; `ifUnchanged` as an object and as `null`; the five wrong mixtures of `/link/collect` (`r` with `approved`, `approved` without each of its three, `sealed` with `waiting`); another `state`; the members of every body in reverse order: taken; `update` in `Invite/set`: refused; `create` alone, `destroy` alone, and neither: taken; an empty `login`: refused. The set errors are T37e's. **Built by** T02h.

### 7. The secret `s` (*ruled*)

- **Now.** `070:21` has `s` as "16 bytes from the operating system's random source", and both texts end with it. B10 asks: "Every secret is Zeroizing/SecretBox" (`spec/SPEC.md:1292`). `inkfold-wire` may use `serde` and `serde_json` only (`xtask/layers.txt:15`), so it can wipe nothing, and its byte types say "Not for a secret: nothing here is wiped" (`src/bytes.rs`). Neither request says where `s` stays.
- **Proposed,** added to SCR-070, decision 2:

  > The secret `s` is in no type of `inkfold-wire`. The reader of a QR text writes its 16 bytes into a `&mut [u8; 16]` of the caller and returns everything else. The writer takes `s` as `&[u8; 16]` and appends the text to a `&mut String` of the caller. The caller holds the array, and the text on both sides, as `Zeroizing`. In between there is no copy: `s` never passes through a `String`, a `Vec` or a `Bytes` of the crate. No error and no `Debug` shows a part of the text (INV-7).
  >
  > After a refusal the caller's array is all zero. The writer reserves the room for the whole text before it writes the first character, so that a `String` that grows leaves no copy behind. *(CTO ruling, 2026-12-30)*

- **Why.** No new dependency, and one place that wipes: the caller, `inkfold-client` or `init`.
- **Cost.** The two functions look unlike every other of the crate. The present `decode` and `base64url` of `src/bytes.rs` return a `Vec` and a `String` of their own, so they cannot be used for `s` as they are. That the caller does wrap both is seen by a review and not by the compiler. **The wiping covers our own memory only:** a QR text comes to the reader from a camera or a clipboard as a text of the platform, which nobody can wipe, and `init` writes it to a terminal.
- `r` needs none of this: when it stands in a body, the vault may know it (`071:92`).
- **Touches.** INV-7. Tests: there and back; the `Debug` text of a read QR text and of every refusal holds no part of `s`; after each refusal, one behind `s` too, the array is zero; a `String` without room is given its room once. **Built by** T02h; the callers are T44e1, T51n and T51o.

### 8. Two names in `AuditAction` (*ruled*)

- **Now.** `070:160`: "two actions are added: 8 `inviteMade` (detail: the role, 1 byte) and 9 `inviteWithdrawn` (no detail); the target is the account." Accepted, and `072:116` holds the numbers. What `AuditLog/query` shows is SCR-073's: `role` and `quotaBytes` "are `null` unless the action has them" (`073:80`). The type on `main` has seven names, and says of `role`: "for `RoleChanged` only".
- **Proposed,** added to SCR-070, decision 10:

  > In `AuditLog/query` they are the values `inviteMade` and `inviteWithdrawn` of `action`. `inviteMade` has the role of the invite in `role`; `inviteWithdrawn` has `null` there. `quotaBytes` is `null` for both. `actor` is `null` for the first owner's invite.

- **Why.** The detail of the entry is the role, so the action "has" it. SCR-061, 1.3, says that a new value in a closed list "needs its own request": SCR-070 is that request for the two names, and this one for `role`.
- **Cost.** A client built before this refuses a list with such an entry. No client is built.
- **Touches.** The "member-visible feed of admin actions" (B2.1, row A9): it shows who invited whom. **A test on `main` is turned round, and the CTO allows it in words** *(CTO ruling, 2026-12-30)*: `crates/inkfold-wire/tests/json/admin.rs:313-314` asks that both names are refused, with the comment "Reserved for SCR-070, which is proposed only". SCR-070 is accepted, so the reservation is over. The test then asks that both are read, and that the next unknown name is refused; nothing is weakened. **Built by** T02h, whose "Owns" this pull request widens (O-6); the entries are written by T32c5.

### 9. Limits of size, and answers that had no name (*CTO rulings, 2026-12-30*)

- **Now.** SCR-070 has a limit for each of its three calls (`070:96`), SCR-071 for `/link/approve` (`071:76`) and `/recovery/device` (`071:113`). The other calls have none, and SCR-060, decision 6, has their names only. What a dead link answers is said for `/link/approve` alone (`071:77`), and a fifth link (`071:23`: "at most 4") has no answer.
- **Proposed,** added to SCR-071, decisions 3 and 6:

  > **Without a token** each call has a limit of its own for the request body: `/link/device` 4,096 bytes, `/link/collect` 4,096, `/recovery/wrap` 4,096, `/recovery/password/start` 4,096. More is refused as SCR-060, decision 5, has it for calls without a token. **With a token,** for `/link/create`, `/link/pending`, `/link/reveal` and `/link/approve`, rows 11 to 13 of SCR-060, decision 3, apply as they stand. `/link/approve` keeps its 16,384 bytes, which stand in place of `maxSizeRequest` in row 12; the answer is that of the row. *(CTO ruling, 2026-12-30)*
  >
  > A client takes an answer of `/recovery/wrap` of up to 131,072 bytes. *(CTO ruling, 2026-12-30)*
  >
  > `/link/pending` and `/link/reveal` for a link that is over or unknown, and `/link/reveal` before `/link/pending` has given a hand-over or a second time: `403` `x:linkUsed`. `/link/create` while the account has 4 open links: `429` `limit` in the form of SCR-060, with the name `maxLinks` and without `Retry-After`. *(CTO ruling, 2026-12-30)*

- **Why these numbers** (*computed*). Without a token: the largest valid body, rounded up to the next multiple of 4,096.

  | Call | Largest valid body | Limit |
  |---|---|---|
  | `/link/device` | 1,925 | 4,096 |
  | `/link/collect` | 2 | 4,096 |
  | `/recovery/wrap` | 2 | 4,096 |
  | `/recovery/password/start` | 69 | 4,096 |
  | *for comparison:* `/enrol/account` | 89,553 | 98,304 (`070:96`), a multiple of 4,096 too, but two steps above the next one, 90,112. It stays |

  The largest answer of `/recovery/wrap` has 99,677 bytes with a list of 7,846 bytes, the most that SCR-069 allows, and 111,061 with one of 16,384, the most that the vault takes. The next power of two is 131,072.
- **`/link/approve`:** the 16,384 are SCR-071's (`071:76`). The other three have `maxSizeRequest` itself, 1,048,576, for bodies of 57 and 107 bytes.
- **`429` with `maxLinks`,** as SCR-060 has it for the two limits on things that are open at the same time (`060:210`). No `Retry-After`, because a link ends early if it is used.
- **`/link/reveal` out of turn:** `071:48` has "Only after step 3, once", and `/link/approve` answers "not at step 6" in the same way (`071:77`).
- **Cost.** `maxLinks` is the first name of a limit that the Session object does not show, so a client has to know that it means "4 links are open, wait or use one". With `/link/approve` the name `maxSizeRequest` stands for a number that is not the one in the Session. Whoever holds a token can make the vault read up to 1,048,576 bytes for a body of 57.
- **Touches.** Tests: each limit and one byte more, declared and not declared; the largest answer of `/recovery/wrap` is read, 131,073 bytes are refused; `/link/pending` and `/link/reveal` after 15 minutes, after three wrong tries and for a key that no link has; `/link/reveal` before a hand-over was given, and twice; the fifth link, with `429`. **Built by** T02h (the name `maxLinks`, the client's limit as a constant), T37f and T37g; read by T51o and T51p.

### 10. An install in public mode (*CTO ruling, 2026-12-30*)

- **Now.** `070:131`: "Until a request of its own settles it, **a new device joins over the private network, also in an install in public mode.**" That cannot work: the descriptor of such an install says `public` (`070:39`), an invite can say `tailnet` only (`070:33`), and the app stops if the two differ in mode or address (`070:38`).
- **Proposed,** in place of that sentence, which is **withdrawn:**

  > Until a request of its own settles it, nobody enrols in an install in public mode, and no device is linked there. `init` makes no invite there and an app no link, and both say why. A recovery there waits for the same request. *(CTO ruling, 2026-12-30)*

- **Cost. No enrolment, no further device by a link and no recovery in an install in public mode until the request on public mode.** An install that began on the private network and changes its mode is hit too: a member there who loses the last device has no way back until then. The private network is the default (B5.11), so version 1 can be used without it. The text of a link has `mode=tailnet` like that of an invite (`071:37`), so it fails for the same reason.
- **Touches.** Tests: `init` in public mode makes no invite and says why; the app of an install in public mode makes no link and says why. **Built by** T44e1 and T51o; the recovery is T51p's.

## Order of refusals

For the QR texts, as SCR-053, decision 1: the text is longer than the budget, `BytesSpent`, and nothing is looked at; then everything else, more than 512 bytes first, as one error, `WrongShape`. The app reads them, so no HTTP answer belongs to them.

For a body: `inkfold_wire::read` as it stands. The errors of a body come where SCR-070, decision 6, has "the shape": after the proof and before the state. Proposed, for all calls of SCR-070 and SCR-071:

> | The body | A call without a token | A call with a token |
> |---|---|---|
> | too many bytes, items or levels | `400` `notRequest` (`060:373-374`) | `400` `limit`, `"limit":"maxSizeRequest"`, as rows 12 and 13 of SCR-060 answer too many bytes in any request with a token, and `060:244` items and levels |
> | no JSON, or a member twice | `400` `notJSON` | `400` `notJSON` |
> | another shape | `400` `notRequest` | `400` `notRequest` |
> | its header fields | `060:373` | row 11 of SCR-060: `400` `notRequest`, for another `Content-Type` too |
>
> *(CTO ruling, 2026-12-30)*, for the first line.

SCR-070, decision 6, takes the order of `060:373` over for the calls without a token, with the proof before the body. For a call with a token, rows 11 to 13 hold for every such request; row 15 points to the table of `/jmap` (`060:240-247`), and that its lines on JSON and shape hold here too is a reading of this draft. The exception of row 12 for `/auth/*` does not reach `/link/*`. `Invite/set` is a JMAP method: `invalidArguments` (SCR-061, 1.2).

## Examples (*computed*)

**`<xx*n>` stands for the base64url text of n bytes that are all `xx`.** With that every example is whole. The length and the SHA-256 are those of the JSON after each `<…>` is written out, in the order shown and without white space. The bytes are stand-ins: no key, signature or wrap here is real.

`POST /enrol/password/start` and `POST /recovery/password/start`: 69 bytes, `e5aafba4b368a5b1f957d1027c68f3b975c5db08a335706c5a15ddb01ca7d0ce`. The answer of both: 113 bytes, `e6e356e82e5df0b732e4ff5d40a56f125691f46c10f7b2161db6c444b969e90e`.

```json
{"registrationRequest":"<a3*32>"}
```
```json
{"registrationResponse":"<a4*64>"}
```

`POST /enrol/account`, 2,173 bytes, `285d829af5fba2970305438bb97a1a279a68a6d7170d9c42eb8323623c60c047`; the answer is `204`:

```json
{"deviceId":"202122232425262728292a2b2c2d2e2f","devicePublicKey":"<a1*32>","registrationUpload":"<a5*192>","recoveryPublicKey":"<a6*32>","wrappedArks":"<c1*213>","wrappedOpenpgp":"<c2*97>","wrappedMek":"<c3*126>","wrappedThreadHmac":"<c4*132>","wrappedAik":"<c5*124>","signedDeviceList":"<c6*247>","enrolmentBinding":"<c7*244>"}
```

`POST /enrol/activate`, `POST /link/collect` and `POST /recovery/wrap` have the same body, 2 bytes:

```json
{}
```

`POST /link/create` and `POST /link/pending`: 57 bytes, `96a3b94367bdac11829acc368fe6e14e2e5e10de7fdd396a6668991b0036fb55`. The answer of `/link/create`: 22 bytes, `a72e4649d8648381d632f8d3c06ce89557753682752e8bf6b963b752dcb2cc48`.

```json
{"linkKey":"<b1*32>"}
```
```json
{"expires":1798503300}
```

`POST /link/device`, and the answer of `/link/pending` once it is there: 1,925 bytes, `147465456237b67aa1b4cecdf137ce6f825433d0c124aaf0398bb651f78eb97f`. Before that: 17 bytes, `3de4b1e69cc923a0eb927f77b9da50a1db597280e83131bd9cf3724dfd8b5e10`.

```json
{"handover":"<b2*1432>"}
```
```json
{"handover":null}
```

`POST /link/reveal`, 107 bytes, `40374ea2971c4af79641809fe3b78d329c6e398f7e2a84e92a4cfb227eb0fe96`:

```json
{"linkKey":"<b1*32>","r":"<b3*32>"}
```

The three answers of `/link/collect`: 19 bytes, `a42d0ef105fc5a616f49ab0ba6cbba87c249f3e10a1438b6960b9dac668312a8`; 69 bytes, `d8c80643730f94f35d8fa39caafa73ddd8ea714c415d6f920df15180adadf6dc`; 2,602 bytes, `3151d8ca20e2990f3d351f31b47addc109e9da3068bc8f9d8f9b88316469dbd3`:

```json
{"state":"waiting"}
```
```json
{"state":"waiting","r":"<b3*32>"}
```
```json
{"state":"approved","sealed":"<b4*1268>","approval":"<b5*264>","signedDeviceList":"<b6*368>"}
```

`POST /link/approve`, 2,699 bytes, `cd1e8719bcae866d0e25908302c25942927afce43be53be2c78ae2e130247dd6`. `ifUnchanged` is the SHA-256 of `<c6*247>`, the list of the enrolment above:

```json
{"linkKey":"<b1*32>","sealed":"<b4*1268>","approval":"<b5*264>","signedDeviceList":"<b6*368>","ifUnchanged":"uufoXiQp9u0w9tLjlYxPZ0DLur7-KBvZkkvlysdJ3r8"}
```

The answer of `/recovery/wrap`, 2,165 bytes, `c847faf5c426c6671567df1b7ad1c78063026bfd6f1719ef00c822d9ca6c4af9`:

```json
{"wrappedArks":"<c1*213>","wrappedOpenpgp":"<c2*97>","wrappedMek":"<c3*126>","wrappedThreadHmac":"<c4*132>","wrappedAik":"<c5*124>","signedDeviceList":"<c6*247>","enrolmentBinding":"<c7*244>","hashes":{"wrappedArks":"XbBsMcGFwety15D2SJmyPsK2WJavbdWmMdoiG4yKc-Q","wrappedOpenpgp":"FxdzCSgtNzAMgPECY4mbosy_DQBSnk_8xDnSAedze_E","wrappedMek":"3TOqmMyIhoJgePhTelNdoStytGwnpjKgeO0ZOT7Krhw","wrappedThreadHmac":"d-w58hNYJAieeX7yuPzDQ2daXlfczDKWsthTD1V5RuM","wrappedAik":"TekBjYMTjX3wOpoUMXCBOKKuHtt46aGJG7Gmx2fnQkA","signedDeviceList":"uufoXiQp9u0w9tLjlYxPZ0DLur7-KBvZkkvlysdJ3r8","enrolmentBinding":"SldwY-YFpTgTanSO28bp-KDBNfu9Hr4rSg4J0kwYurg"}}
```

`POST /recovery/device`, 1,010 bytes, `7275e38c55b4f766db661bccbf60cd1292d00994a3a760219aa65ddc712d76fc`; the answer is `204`:

```json
{"deviceId":"303132333435363738393a3b3c3d3e3f","devicePublicKey":"<a2*32>","registrationUpload":"<a7*192>","signedDeviceList":"<b6*368>","revoke":["202122232425262728292a2b2c2d2e2f"],"ifUnchanged":"uufoXiQp9u0w9tLjlYxPZ0DLur7-KBvZkkvlysdJ3r8"}
```

`Invite/set`, one invite made and another withdrawn, at 1,798,502,400: 315 bytes, `c0f3d9ed42cb8a9c37d14aa0cc2fcbae9f99425eb9983d0c8a54936393f0a129`, and 214 bytes, `8973d61f892438ba482265fb1b2e2082b9a8f47881841e59232398a202001fd3`:

```json
["Invite/set",{"accountId":"install","create":{"k1":{"accountUuid":"10111213-1415-1617-1819-1a1b1c1d1e1f","inviteKey":"<d1*32>","login":"b","role":"member","quotaBytes":10737418240,"outboundPerDay":200,"expiresIn":86400}},"destroy":["20212223-2425-2627-2829-2a2b2c2d2e2f"]},"a0"]
```
```json
["Invite/set",{"accountId":"install","created":{"k1":{"id":"10111213-1415-1617-1819-1a1b1c1d1e1f","expires":1798588800}},"notCreated":{},"destroyed":["20212223-2425-2627-2829-2a2b2c2d2e2f"],"notDestroyed":{}},"a0"]
```

The entries of `AuditLog/query`, one of each kind; 177 bytes, `c6ecddda5b4a7b5c8f659570c3355866a2c54fb3c223c96bc3d5d068f345946d`, and 178 bytes, `bad3c17f544a92def1e77456282da3dccb8f49c68801154ab938ce246b7c3129`:

```json
{"seq":1,"at":1798502400,"actor":"00010203-0405-0607-0809-0a0b0c0d0e0f","action":"inviteMade","account":"10111213-1415-1617-1819-1a1b1c1d1e1f","role":"member","quotaBytes":null}
```
```json
{"seq":2,"at":1798502460,"actor":"00010203-0405-0607-0809-0a0b0c0d0e0f","action":"inviteWithdrawn","account":"10111213-1415-1617-1819-1a1b1c1d1e1f","role":null,"quotaBytes":null}
```

The two QR texts, made as `scr/069-device-list-bytes.py` makes them (lines 38 and 39; as it stands it prints their lengths only). An invite, 289 characters, SHA-256 `33a2a7042c852ea85c1eea1d5d49204a0c601a41d1b89b682b8621891e075b41`:

```
inkfoldmail://enrol?v=1&h=vault.example.org&port=443&mode=tailnet&spki=LXEWQrcmsEQBYnyp-6wy9chTD7GQPMTbAiWHF5IaSIE&iid=oaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaE&inst=EBESExQVFhcYGRobHB0eHw&acc=AAECAwQFBgcICQoLDA0ODw&ck=oqKioqKioqKioqKioqKioqKioqKioqKioqKioqKioqI&s=QEFCQ0RFRkdISUpLTE1OTw
```

A link, 287 characters, SHA-256 `681a3396d04fcb1cdb8142f81c7fba4eccaf33a6271dc4fbac55744f6b0143b9`:

```
inkfoldmail://link?v=1&h=vault.example.org&port=443&mode=tailnet&spki=LXEWQrcmsEQBYnyp-6wy9chTD7GQPMTbAiWHF5IaSIE&inst=EBESExQVFhcYGRobHB0eHw&acc=AAECAwQFBgcICQoLDA0ODw&aik=sbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbE&c=qT5kM0QJD0Y5XxOVfWSJVC7b8FjuMb45W7RwkEY9-JA&s=UFFSU1RVVldYWVpbXF1eXw
```

Three refusals, with the status that stands in the head too. A dead link, 56 bytes, `08248fc985d13d0a0c5f1a8fc8657a038800eba032969bbedf05e7cc1c60a4c0`; the fifth link, 75 bytes, `adc8bc68ac06b2fb08fb895464c5c18826023a282d5f324830d451790153c8e0` ; a body of `/link/approve` that is too large, 81 bytes, `6b8a688825f006c2eddbb1f207a338b124a524df2b05ecb0ce101c3f8692d9bd`:

```json
{"type":"urn:x-inkfoldmail:error:linkUsed","status":403}
```
```json
{"type":"urn:ietf:params:jmap:error:limit","status":429,"limit":"maxLinks"}
```
```json
{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxSizeRequest"}
```

## Options

| Question | Taken | Others, and what each loses |
|---|---|---|
| 1. Place of the hashes | An object `hashes` | Seven more members such as `wrappedMekHash`: seven more names. Each wrap as `{bytes, hash}`: another shape than in `Key/get` and `/enrol/account` |
| 2. No hand-over yet | `{"handover":null}` | `{}`, as `/link/collect` does it: `071:47` has the word `null`. A bare `null`: the one body that is no object |
| 3. An address in `h` | Refused | IPv4 alone: several spellings (`010.0.0.1`). IPv6: brackets, or `%3A`, a second alphabet, and several spellings |
| 4. An id twice | Refused | Taken once, as in `/set`: a fault of the client would not show |
| 6. `ifUnchanged` | One hash | `{"signedDeviceList":"…"}`, as in `Key/set`: one shape for one name, but one more level for a single value |
| 7. `s` | The caller's buffers | `zeroize` as a dependency of `inkfold-wire`: a change request for the layer, and a crate more under every program that reads JSON |

*Judgment*, high confidence for 1, 2, 5, 6 and 8, medium for 3, 4 and 7. What would change it: an install that has only an address and no name; a client platform that cannot give the caller's buffer to the reader.

## What this does not decide

The checks of signatures and of state; how many items and levels the budget of each body has (T02h works them out from the shapes); public mode, beyond point 10; how a login name is spelled; the bytes of any signed or sealed object.

## Effects elsewhere

- `plan/tasks/T37.md`, card T02h: "Owns" is widened by this pull request (O-6). Its test "in another order" is of the QR texts only.
- **T44e1:** `init` makes no invite in public mode (point 10). **T51o, T51p:** no link and no recovery there. **T37e:** the set errors and their order (point 6). **T37f:** `maxLinks` and `x:linkUsed` (point 9).
- **SCR-082,** `/web/approve` (`082:234`): it has an `ifUnchanged` too, "with the checks … that SCR-071 … has", and replaces the KeyBundle beside the list. Whether one hash is enough there is for the card that builds it. In `/web/login/finish` (`082:123`) `accountUuid` stands without a form: SCR-053's would be the same reading as here.

## Ruled by the CTO (2026-12-30)

After the Fable 5.2 check. "Changed" says that a ruling goes beyond the working readings of points 1 to 8 or narrows one.

| # | The point | The ruling | Where |
|---|---|---|---|
| O-1 | `hashes` tells the client nothing new: it has the bytes, and both come from the same vault | Kept | 1 |
| O-2 | Nothing limits the answer of `/recovery/wrap` | **Changed:** 131,072 bytes for the client | 9 |
| O-3 | `h` allowed empty parts and a dot at the end | **Changed:** refused, and so is a last part of digits; `xn--` outside ASCII | 3 |
| O-4 | An id twice in `revoke` is refused, in `/set` taken once | Kept | 4 |
| O-5 | The array after a refusal, and a `String` that grows | **Changed:** all zero; room reserved first | 7 |
| O-6 | T02h did not own files that it must change | "Owns" widened to `crates/inkfold-wire/src/jmap/admin.rs`, `crates/inkfold-wire/src/jmap/key.rs`, `crates/inkfold-wire/src/problem.rs`, `crates/inkfold-wire/src/jmap.rs`, `crates/inkfold-wire/src/lib.rs` and `crates/inkfold-wire/tests/json/admin.rs`; the assertion at lines 313 and 314 of the last one is turned round | 8, and the card |
| O-7 | `revoke` may hold the new `deviceId` | **Changed:** the reader refuses, `400` `notRequest` | 4 |
| O-8 | `Invite/set`: set errors, and what may be left out | **Changed:** `invalidProperties` `["login"]`, `overQuota`, `forbidden`; `create` and `destroy` may each be left out; `login` has at least 1 byte | 6 |
| O-9 | A dead link, and a fifth one | **Changed:** `x:linkUsed`; `limit` with `maxLinks` | 9 |
| O-10 | `accountUuid` could be read as base64url | Kept: the form of SCR-053 | 6 |
| O-11 | `mode=tailnet` alone does not fit an install in public mode | **Changed:** a sentence of `070:131` is withdrawn | 10 |
| O-12 | New members in `KeyObject`, `KeyHashes` and `KeyPatch` stop two test files from compiling, which build these types whole, and the list of all names in a third has to grow by five names and `maxLinks` | "Owns" of T02h gets `crates/inkfold-wire/tests/json/object_properties.rs`, `crates/inkfold-wire/tests/json/part_2_properties.rs` and `crates/inkfold-wire/tests/json/problem.rs` too. They only gain what the new members and names need | the card |
| O-13 | The status with `maxLinks` | `429` | 9 |
| O-14 | `/link/reveal` too early or a second time, on a link that is alive | `403` `x:linkUsed` | 9 |
| O-15 | "Rows 11 to 13 as they stand" beside the 16,384 bytes of `/link/approve` | The number stays, the answer is the row's | 9 |
| O-16 | The withdrawn sentence spoke of links and recovery too | **Changed:** no link in an install in public mode either; a recovery there waits for the request on public mode | 10 |
| O-17 | The order of the set errors of `Invite/set`, and withdrawing a used invite | `forbidden`, `overQuota`, then `invalidProperties`; a used invite is `forbidden` | 6 |
| O-18 | A last part such as `0x7f` in `h` | Left as it is | 3 |

Also ruled: the limits of the calls (9), the answers for a body that is too large (order of refusals), the last bits in a QR text (3), that `/enrol/account` keeps its 98,304 bytes (9), and B5.6 as touched (header).

No point is open.

## Draft row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| (on acceptance) | SCR-101 accepted, for test keys only: the wire forms that SCR-070 and SCR-071 left open. The names in the answer of `/recovery/wrap`; `{"handover":null}`; a host name of `a-z 0-9 . -` in the QR texts and no address; one spelling for each value there; 0 to 16 ids in `revoke`, none twice and not the new one; 4,096 bytes for the four small calls without a token and 131,072 for the answer of `/recovery/wrap`; `x:linkUsed` for a dead link and `429` `maxLinks` for a fifth; no enrolment, link or recovery in an install in public mode until its own request, which withdraws a sentence of SCR-070; `expiresIn` from 1; one hash in `ifUnchanged`; the secret of a QR text only in the caller's buffers; `inviteMade` and `inviteWithdrawn` in the audit list | CTO, under the CEO's delegation | Card T02h could not be built without guessing | A bare `null`; an object for one hash; `zeroize` in `inkfold-wire` | No address and no name with `_` in a QR text; nothing joins an install in public mode for now |

## Not checked

- No Rust was run or written. The examples were made and read back as JSON by a throwaway script, not by our code. Card T02h's code was not there to compare with.
- SCR-081 was read on the branch of pull request 126 and may change.
- That 253 is the greatest length of a DNS name, and that no real install needs `_` or an address, is *recalled* and *judgment*.
- How a name outside ASCII becomes `xn--` was not looked at; the crate for it, if one is needed, is the writer's question.
- The rulings of 2026-12-30 were worked in after the Fable 5.2 check, which has not read them.
- Not reviewed by a cryptographer or any other human.
