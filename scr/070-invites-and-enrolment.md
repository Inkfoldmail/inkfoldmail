# SCR-070: Invites, the first owner, and the call that makes an account

- Status: accepted by the CTO under the CEO's delegation on 2026-12-29, after a Fable 5.2 check and two delta reads (the last of 849fb84) and the CTO's whole read of 849fb84; for building with disposable test keys only. Not reviewed by a cryptographer. **Read with [SCR-101](101-enrolment-wire-forms.md), 2026-12-30,** which adds the wire forms and withdraws one sentence of decision 8. **Read with [SCR-105](105-amendments-from-the-store-and-member-cards.md), 2026-12-30,** which adds two answers of `vault-auth` to decision 11
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B1.2 (INV-4, one sentence), B5.5 (`system.db` version 3, `auth.db` version 1; the SQL of `account.db` is SCR-081's), B5.7 ("Invites and enrolment"), B5.10 ("Invites"), B6.2 (three labels), B6.10 (two objects); SCR-060, decision 6, and what a login answers for an account that is not active; **SCR-061, section 9** (four members more in `Key/get`, one of them in `Key/set`; `wrappedArks` closed there); SCR-064 (five frames, two limits, one code); SCR-072, accepted (two actions of the audit log)
- Protected parts touched: **INV-4** (new words; SCR-082 adds a sentence of its own to the same invariant); B0.9, B6.1 to B6.8 (labels, one derivation). INV-3, INV-11 and INV-12 are applied and not changed. **The rule of `CLAUDE.md` "no account-scoped code writes `system.db`" gets an exception by the CEO's answer of 2026-12-29 to question C of SCR-072** (decision 7)
- Human review needed: the CTO's, done (see the status). **INV-4: the exact words are below; the CTO has accepted them under the delegation, and the CEO is told, not asked. Not reviewed by a cryptographer** (B6.9 names "the trust-on-first-use step at enrolment"). For disposable test keys only
- Sources: B2, B5.5, B5.7, B5.10, B5.11; the CEO's directive of 2026-12-28 (R-06, R-36); SCR-007 part 1; SCR-045, 060 to 064; SCR-069; the CTO's rulings on the login cards and on the web app; SCR-082 (accepted by the CTO on 2026-12-29, pull request 117); SCR-072 and 073 (accepted on 2026-12-29); `spec/crypto.md`, O-07 and O-28; findings R-35 and AF-18; ADR-001, 009, 013, 014, 016 and 017 (all **proposed**)

*Quoted* is from the source named. *Run*: by `scr/069-device-list-bytes.py`, which has the examples of SCR-069 to 071. *Worked out*, *judgment*, *recalled* are what they say.

## Summary

Nothing accepted says how a member gets an account. SCR-060 names the paths and says "Not to be built from this table". This request gives the invite its key, its text and its row; the first owner a way in; and enrolment one call whose writes survive a crash and never overwrite. It is complete for the private network (`tailnet`, the default mode of B5.11). Public mode waits (decision 8).

## Decisions

### 1. The invite is a key

The inviter's client draws `s`, 16 bytes from the operating system's random source (B5.10: "128-bit secret"), and makes from it

`seed = HKDF-SHA256(ikm = s, salt = account_uuid, info = "inkfoldmail/v1/invite/sig")`, 32 bytes, an Ed25519 private key,

which is the construction of SCR-007, Change 8, with a label of its own. The vault gets the public key and never `s`. There is no `secret_hash`.

- *Why:* a stored hash means that `s` is sent to the vault when it is used, and the vault could then sign as the invited person. Finding R-35; ADR-001, point 2.
- **The inviter's client also draws the account id,** 16 random bytes, because the key above needs it before the vault has seen anything. The vault takes it with the invite and refuses one that `system.db` or a folder of an account knows. It is in the invite's text, so the app never takes it from an answer. This answers "where the first device gets `account_uuid`" (O-07).
  *What that check does not see:* an invite that ran out leaves no row (decision 4), and a broken enrolment may have left rows in `auth.db` alone, which no question of decision 11 finds by the account. If a faulty client sends that id again, the new invite is useless: `/enrol/password/start` and `Enrol` refuse, because the account has a record, and the first person's words open nothing, because `/enrol/activate` wants a used invite and a recovery an active account. *One footnote:* whoever holds both the first body and the new invite can finish with that body, because `auth.db` compares equal. That is the same party twice, and it gives nothing that a new id would not.

### 2. The text of an invite

> `inkfoldmail://enrol?v=1&h=<host>&port=<port>&mode=tailnet&spki=<43>&iid=<43>&inst=<22>&acc=<22>&ck=<43>&s=<22>`

Exactly these members in this order, each once; bytes are unpadded base64url with the number of characters shown; the port is decimal without a leading zero. A reader takes at most 512 bytes. The example has 289 (*run*). `spki` is the SHA-256 of the vault's public key (B5.10), `iid` the install's identity key, `inst` its id (decision 3), `ck` the fingerprint of the owner roster in force (ADR-014, **proposed**; SCR-007 already seals it with the ARK).

- **Never an `https` link.** B5.10 has the secret in the fragment of a page that the vault serves; that page's script could read it (R-35). This matters more now that the vault does serve pages. The address `/.well-known/inkfoldmail/enrol` stays a plain page that says "install the app, then scan the code".
- The app stops, with no way to go on, if the server's key is not `spki`, or if the descriptor is not signed by `iid` or differs from the invite in `inst`, address, mode or `ck`.
- **The descriptor** is one signed object, made by `inkfoldmail init` and served as stored bytes: label `inkfoldmail/v1/sig/install-descriptor`, then `LP` of `install_id` (16), `name` (text, 1 to 64 bytes), `base` (the base address, text), `mode` (`tailnet` or `public`), `roster_fingerprint` (32), `created` (8), then 64 bytes of signature. The fields become bytes as SCR-007, Change 2, has it: `name` is UTF-8 without control characters, `base` and `mode` are ASCII, `created` is seconds since 1970, big-endian.
  **`base` has one spelling:** `https://`, the host in small letters, and `:` with the port unless that is 443; no slash at the end (the base address of SCR-060). The app makes this text from the invite's `h` and `port` and compares the bytes. The reader takes a `Budget`, checks with `verify_strict` (SCR-049, decision 3) before it reads a field, and refuses more than 1,024 bytes (*judgment*).
  Serving it needs no private key, so it does not wait for O-31.

### 3. `install_id`

It is 16 random bytes made once by `init` and kept in `install.id` (B5.5). It is not the id that the relay gives: B5.5 has a column of its own for that, `relay_registration.install_id`. This is the "somebody" for whom SCR-049 waits.

### 4. Tables

**`system.db`, version 3** (SCR-063: other tables "come as later migrations, each by the request that places it"; version 2 is SCR-072's, which leaves `invite` to this request). `install` is B5.5 word for word. `invite` changes:

```sql
CREATE TABLE install(id BLOB PRIMARY KEY, name TEXT NOT NULL, identity_pub BLOB NOT NULL, access_mode TEXT NOT NULL CHECK(access_mode IN('tailnet','public')), created INTEGER NOT NULL);
CREATE TABLE invite(account_uuid BLOB PRIMARY KEY CHECK(length(account_uuid)=16) REFERENCES account, pubkey BLOB UNIQUE NOT NULL CHECK(length(pubkey)=32), created_by BLOB REFERENCES account, expires INTEGER NOT NULL, used_at INTEGER, used_sha256 BLOB CHECK(length(used_sha256)=32), CHECK((used_at IS NULL)=(used_sha256 IS NULL))) WITHOUT ROWID, STRICT;
```

- The `account` row is made in the same transaction as the invite, in state `invited`, with login, role and limits. So the invite does not repeat `role` and `login`, a login is reserved from the start, and B5.10's `invited → active` has a row to stand in. `created_by` is `NULL` only for the first owner.
- **An invite that ran out or was withdrawn** goes with its `account` row, if no device belongs to it. A new invite for the same login has a new account id, always. Rows that a broken enrolment left in the other two files then belong to nobody: no device of theirs is in `device_index`, so none can log in. T35b removes them. **The invite of an account that a device has joined stays,** also after it ran out, for as long as the account: `/enrol/activate` asks for `used_at`. Its key opens nothing after `expires`.

**`auth.db`, version 1, amended:**

```sql
CREATE TABLE recovery_key(pubkey BLOB PRIMARY KEY CHECK(length(pubkey)=32), account_uuid BLOB UNIQUE NOT NULL REFERENCES credential ON DELETE CASCADE, device_id BLOB CHECK(length(device_id)=16), body_sha256 BLOB CHECK(length(body_sha256)=32), CHECK((device_id IS NULL)=(body_sha256 IS NULL))) WITHOUT ROWID, STRICT;
```

- The public half of the member's `recovery/sig` key (SCR-007, Change 8). It is login material, like `device_key`. In `system.db` it would be an account field, which `CLAUDE.md` forbids; in `account.db` nobody would know which account to open.
- `device_id` and `body_sha256` belong to the account's latest recovery: the device that it added, and the SHA-256 of the body of `/recovery/device`. Both are `NULL` until there was one. Only `Recover` writes them (SCR-071, decision 6; ruled).
- **`Recover` and the password change update the row of `credential`.** They never delete it and never use `INSERT OR REPLACE`: with foreign keys on, that deletes the recovery key (*run*, in SQLite).
- *Version 1 and not 2:* SCR-062 owes a copy of the file "before migration 2", and no install exists: `vault-auth` has no real start. **Ruled:** `auth.db` stays at version 1 and is amended there, the tables of SCR-082 included. Version 2 begins with the first install.

**`account.db`, version 1; tables, `NULL` rules and store calls: SCR-081, changes 1 to 3** (**proposed**, pull request 126), the one text for `keyset`, `device` and `alias_meta`. The enrolment makes the row of `keyset`.

- SCR-061: the four wrapped keys "have no column and no member … without them a new device cannot open old mail". **`Key/get` gains `wrappedOpenpgp` (97 to 65,632 bytes), `wrappedMek` (126), `wrappedThreadHmac` (132) and `wrappedAik` (124).** The lengths are SCR-007's, Change 10. **`Key/set` gains `wrappedOpenpgp` alone,** under the same `ifUnchanged` and only with a token from a login; with another token it is `forbidden`. The other three are closed like `wrappedArks`: `forbidden`, always (ruled; SCR-081, change 1, says why). The place of a *replaced* MEK stays open (O-09).
- **This request amends SCR-061: in V1 `Key/set` refuses `wrappedArks` with `forbidden`, always.** SCR-061 allows it with a token from a login. H34 (`adr/000-decisions.md:459`): "V1 cannot replace a member's recovery words once they are lost". A new wrap under other words would no longer belong to `recovery_key`, and a thief with an open phone and the password could shut the member's words out. The wrap is written once, at enrolment.

### 5. Who is asking: a caller without a device

The calls without a device (those of decision 6, and SCR-071's `/link/device`, `/link/collect` and `/recovery/…`) carry the proof without a token of SCR-060, decision 5, signed with the key of the invite, of the link or of the recovery identity. No body names an identity. **The vault takes the public key from the proof's `jwk`, looks it up, and checks the proof with the stored key.** The kind is fixed by the path: `/enrol/password/start` and `/enrol/account` look among invites only, `/enrol/activate` and `/recovery/…` among recovery keys only, `/link/device` and `/link/collect` among open links only (SCR-071).

- *Why:* these bodies reach 96 KiB. With the key in the header, the signature is checked before a byte of the body is read, as for a request with a token. SCR-060 had the body name the identity.
- SCR-045 says that the key is never the header's. That holds: the header's key is only an index, and a key that is not stored gets no further.
- An unknown, expired or withdrawn key is answered exactly as an unknown device at a login: `401` *`invalid_dpop_proof`*, without a nonce. The nonces are the account's, and the `jti` cache is the account's one cache for callers without a device: the three kinds of this decision, not the calls before a web login (SCR-082). (Amended by [SCR-091](091-logout-and-proof-cache.md), 2026-12-30, accepted on 2026-12-31; before it: "Nonce and `jti` cache are the account's.")
- The result is a type of its own for each kind. None of them is a `Caller`, and none can be turned into one, so no JMAP method and no other prefix can be reached with it.
- **`vault-core` may make an `AuthContext` from a verified invite** (ruled by the CTO, together with SCR-081), as SCR-071, decision 6, has it for a recovery. The invite is bound to one account and the caller cannot name another. So the enrolment reaches its account through `MessageStore::account(auth)`, and there is no fifth store call without a user.
- B5.7's 30 attempts an hour for each address, which SCR-062 kept "for calls that no registered device signs (invites, links, recovery)", counts requests whose key is unknown or whose signature is wrong.

**INV-4 gets the exception that finding AF-18 asks for** (text below). It names three calls that change an account: `/enrol/account`, `/enrol/activate`, `/recovery/device`. `/link/device` changes nothing but the link itself, which lives in memory; a registered device makes the change to the account (SCR-071). It gets the wording that SCR-082 uses for the calls before a web login. The calls that prepare or ask (`/enrol/password/start`, `/recovery/password/start`, `/recovery/wrap`, `/link/collect`) change nothing but a wait, and one clause says so.

### 6. The calls

| Call | Signed by | Body | Answer |
|---|---|---|---|
| `POST /enrol/password/start` | invite | `registrationRequest` (32) | `200` `registrationResponse` (64) |
| `POST /enrol/account` | invite | `deviceId`, `devicePublicKey`, `registrationUpload` (192), `recoveryPublicKey` (32), `wrappedArks` (213), the four wrapped keys, `signedDeviceList` (247), `enrolmentBinding` (244) | `204` |
| `POST /enrol/activate` | recovery identity | empty object | `204` |

The first and the third body have at most 4,096 bytes, the second 98,304 (*worked out*: the largest OpenPGP wrap is 87,510 characters, the rest below 3,000). Order of refusals: SCR-060's for calls without a token, with the proof before the body; then the shape; then the state, in the order listed below. All checks come before the first write, under the lock for each account of SCR-071, decision 5.

- **What the app does first, and nothing leaves it before:** it draws the ARK, the account's keys, the 32 bytes behind the 24 words and the device's key and id; shows the words; has them typed in again; derives from what was typed; and opens its own wrap with it. The CEO's directive: "Verify recovery during onboarding." If the app is closed here, the invite is unused and it starts with new words.
- **The device id is 16 bytes that the device draws from the operating system's random source.** It has to exist before the list can be signed. The vault cannot see how random it is; it refuses an id that exists. A bad source harms that member only.
- **The enrolment binding**, stored as it came and later relayed to the edge: label `inkfoldmail/v1/sig/enrolment-binding`, then `LP` of `install_id`, `account_uuid`, `aik_pub`, `recovery_pub` (the public half of `recovery/reset`) and `created` (u64), then the signature by the **invite key**. 180 and 244 bytes. It must be made now, because the invite key is gone afterwards. ADR-001, point 3.
- **`/enrol/password/start` is refused once the account has a record,** also between the first and the third write: `403` `x:inviteUsed`, and the password function is not started (ruled). *Why:* the invite's key is known for up to a day and the inviter knows `s`, so each start would be a guess at the member's password. An honest repeat sends `/enrol/account` again and never this call.
- `/enrol/activate` proves that the app holds a key that only the words give. It sets `invited` to `active`. **It is refused with `403` `forbidden` unless the invite is used** (`used_at` is set), so never before the third write (ruled). A second one changes nothing and gets `204`. An account in another state: `x:accountSuspended` for `suspended`, else `forbidden`.
- **Before it no login works.** This request states the rule, because SCR-060 has it for calls with a token only (decision 3, row 9): `/auth/login/start` and `/finish` for an account that is not `active` get the same answers as there, after the proof and before the password function.
- Then the device logs in as any device, makes the mailboxes and sends its first KeyBundle with `Key/set`.

**Refused by state:** the edge's authority is not known, `503` `x:edgeUnreachable` (decision 7); the invite was used with another body, `403` `x:inviteUsed`; the device id belongs to another account, `403` `x:deviceExists`. `vault-core` asks for the id first (`device_index`, and `FindDevice` in `auth.db`). So `Refused` 7 from `Enrol` means another record, and is `x:inviteUsed`.

### 7. The writes: one arbiter, three files, and no overwriting

**First of all, a used invite.** If `invite.used_sha256` is set and equals the SHA-256 of this body, the answer is `204` at once: before the other checks of state, and before anything is compared in `auth.db` or `account.db`. The member may have changed the password, the list or a wrap since, and an honest repeat would then look different. If it is set and is not equal: `x:inviteUsed`.

No transaction spans two databases (B5.5). So the order is fixed, and each step takes a repeat of the same content as done:

1. **`auth.db`, one transaction: the login record, the recovery key and the device's key. Each is an `INSERT`. If the account has a record already, the call compares all of it: equal is "done", anything else is refused and nothing is written.** This step decides which of two bodies wins.
2. **`account.db`, two transactions:** *create* (SCR-038), if the file is missing; then *enrol*, which writes `keyset` and `device` (SCR-081, "The first write of an enrolment"). A stop between them leaves a file without a row in `keyset`, which is *not enrolled*, and the repeat goes on from there.
3. `system.db`, one transaction: `device_index`, `account.aik_pub`, `invite.used_at` and `used_sha256` (the hash of the body).

- **No `intent` is needed,** and SCR-072, change 2, has none for making an account. The app's repeated body finishes the work, and only that body can: the vault does not keep it.
- **An upgrade in the middle.** From write 2 until `/enrol/activate` an `invited` account has a file. SCR-072, change 6, step 2, copies and migrates every account whose database file exists, `invited` ones too. It leaves out an unfinished file of an `invited` account; *create* goes on with that one.
- **From the first real version 2 of `account.db` on,** whoever calls *create* brings the file to the newest version before the keyset is written, and does so again when the call is repeated (T37e).
- **Who writes `system.db` here.** The caller holds an invite, a recovery identity or, for a link, a token (SCR-071). The write is made by one named type of `inkfold-tenancy` that only `vault-core` makes, in the way of SCR-072, change 3. That a member's own actions may write there is the CEO's answer of 2026-12-29 (his words are below). That it covers a caller who is not yet a member, the used invite and `activate` is **the CTO's reading of "set up a first device"**.

- **After a crash or a lost answer the app sends the same bytes again.** That finishes the work wherever it stopped, and gets `204` until the invite runs out. The app keeps the body until then.
- Until step 3 the device is unknown to every request (a login asks both stores).
- *Rare and accepted:* the vault stops after step 1 **and** the app has lost its body. The invite can then not be used with another body; the inviter makes a new one. Nothing is overwritten to help.
- **The edge.** The CEO's directive of 2026-12-28 (`docs/company/directives/2026-12-28-architecture-decision.md`) says to suspend "device enrollment … when current authority cannot be established". ADR-016 (**proposed**) reads it as 36 hours without an answer from the edge. The vault asks one question, "is the edge's authority known?". Nothing can answer yes before the snapshot of ADR-016 is built, so the real vault answers `x:edgeUnreachable` until then, and tests use a fake. An active account also gets no mail before the edge has pinned its AIK (`451`, INV-16); those frames are SCR-004's.

### 8. The code of six digits, and public mode

- **No code for an invite in tailnet mode.** B5.10 asks for one in public mode only, and no text says who compares what. An invite that somebody else used first is noticed: the invited person gets `x:inviteUsed`, tells the inviter, and the inviter ends that account and makes a new one. *What is lost:* until they speak, mail for the new address goes to the wrong person.
- **Public mode is not decided here.** There "the vault requires a device client certificate before it reads any HTTP byte" (`spec/SPEC.md:849`), and a new device has none (E-9). Until a request of its own settles it, **a new device joins over the private network, also in an install in public mode.** The ways that request has to weigh:

| Way | What it loses |
|---|---|
| A name and a listener of its own for these signed calls, without a client certificate (the ‡ text of E-9). *Recommended to start from* | The wall before HTTP, for that name. SCR-082 gives up the same for the web name |
| The web name of SCR-082 | SCR-082, 1.2, item 5, answers `404` to `/enrol`, `/link` and `/recovery` there, so that a taken page reaches none of them. That should stay |
| A certificate from a key that the secret gives (ADR-009, **proposed**) | The CTO accepted no "P-256 key from a KDF" (`docs/company/decisions.md:65`) |

  The code for an invite is defined there too, with the construction of SCR-071, decision 3, read out to the inviter before the account is activated.

### 9. The first owner

`inkfoldmail init` makes both databases and, in them, `install`, one `account` with role `owner` in state `invited`, and its invite with `created_by` empty. It draws `s` itself, shows the invite once as text and QR code, and stores it nowhere. Then the owner enrols like anybody else.

- **If it runs out:** `init --new-owner-invite`, on the host, with the vault stopped, replaces it. **It refuses as soon as any account is not `invited`.** So it is no way back into an install that lives.
- **If somebody used the first invite and did not activate** (ruled): the command first removes that account from `system.db`, with its rows in `device_index` and `invite`, in one transaction, then its rows in `auth.db`, then makes the new invite with a new account id. It says so: "The first invite had been used by a device. That account was never activated and is now removed. If it was not you, somebody else had the invite." Afterwards the old recovery key leads to no account, so its holder can never activate a second owner. Stopped on the way, it is run again: it removes every row of `auth.db` whose account `system.db` does not know, which at this moment can only be such leftovers. A file in the account's folder is left for T35b.
- This makes the owner *account*. The owner *key* of ADR-014 (**proposed**) is another thing, is not on the vault, and is not made here.
- *Known:* root on the vault's host can read `s` from the terminal. Root can do more than that at this moment anyway (A9).

**An account begins in an installed app or in the command-line client, not in the browser** (ruled, and told to the CEO; SCR-082, 2.3, comes to the same). The page comes from the server that the member must not have to trust, and enrolment is where the ARK and the words are made. The rule holds whichever way the password question is answered. A member who has never had a native app borrows a device with one, or uses the command-line client, switches web access on there, and then lives in the browser. Web access is off when an account begins, so **nothing in this request changes between form A and form B.** **A web session may not make an invite either**: the page would see `s`, and the vault, which sends the page, could sign a binding of its own. SCR-082, 1.2, already closes the methods of administration there.

### 10. Who may do what (INV-12)

| | Owner | Admin | Never, for either |
|---|---|---|---|
| Invite | any role | members only (B5.10) | see `s` after the invite is made, or make one for an account that exists |
| See | login, role, expiry, used or not | the same | the wraps, the device list, the binding, the recovery key |
| Withdraw | an unused invite | an unused invite of a member | undo a revocation, add a device, set a password, start a recovery, approve a link |

`Invite/set` (SCR-073 answers `unknownMethod` until this request): `create` takes `accountUuid` (16 bytes), `inviteKey` (32), `login`, `role`, `quotaBytes`, `outboundPerDay` and `expiresIn` (seconds, at most 86,400) and answers `id` (the account id again) and `expires`; an id that is taken is `invalidProperties` `["accountUuid"]`; `destroy` withdraws. At most 64 unused at once (ADR-009, **proposed**). There is no other way for an administrator to any call of this request, and `xtask/layers.txt` lets only `vault-core` name the functions behind them. **In the audit log of SCR-072, change 5, two actions are added:** 8 `inviteMade` (detail: the role, 1 byte) and 9 `inviteWithdrawn` (no detail); the target is the account. The first owner's invite has no actor.

*Named:* whoever made an invite knows `s` until it is used and could use it first. They get an empty account that the real person then finds taken, and no key of anybody. **And nothing ends the key:** whoever made an invite can sign another enrolment binding with it at any time.

**What binds the member's keys is the edge's half, which is not decided here.** The device makes all keys, so a vault that was taken over cannot give it one; it can show the *edge* another AIK. The enrolment binding stops that only under two conditions, which this request puts on that half: (1) the invite's public key reaches the edge under a signature that the vault cannot make; (2) the edge takes one binding for an account and never a later one. Without (2) an inviter who also has the host could stand between a new member and their incoming mail without a trace. For the first owner it binds nothing against the host, because `init` draws `s` there. **So no real account before that half is built** (T37).

**What the vault learns:** login name, role, public keys, the five wraps and their sizes, times, addresses of connections. **What it never gets:** `s`, the words, the 32 bytes behind them, the ARK, any private key, the password, the names of devices.

### 11. Frames between `vault-core` and `vault-auth`

SCR-064 leaves `0x3b` to `0x3f`; this request and SCR-071 use all five. **Ruled:** `0x40` to `0x4f` are SCR-082's.

| `type` | Frame | Fields | `len` | Answers |
|---|---|---|---|---|
| `0x3b` | `RegisterStart` | `account` (16), `request` (32), `first` (a `bool`: an enrolment, not a recovery) | 50 | `PasswordAnswer`; `Wait`; `Refused` 4, 7 |
| `0x3c` | `Enrol` | `account`, `device` (16), `pubkey` (32), `upload` (192), `recovery` (32) | 289 | `Done`; `Refused` 4, 7 |
| `0x3d` | `AddDevice` (SCR-071) | `account`, `device`, `pubkey` | 65 | `Done`; `Refused` 7 |
| `0x3e` | `FindRecovery` | `pubkey` (32) | 33 | `Recovery`; `Refused` 1 |
| `0x3f` | `Recover` (SCR-071) | `account`, `device`, `pubkey`, `upload`, `body` (32, the SHA-256 of the body) | 289 | `Done`; `Refused` 1, 4, 7 |
| `0xb7` | `Recovery` | `account` (16), `device` (16), `body` (32): those of the latest recovery, all 48 bytes zero if there was none | 65 | |

- Code 7: something else is stored there already. For `RegisterStart` with `first`: the account has a record. It is asked before the wait and before the password function, and moves neither. The largest `len` of a request becomes 289 and its budget 293 (they were 235 and 239).
- **`RegisterStart` evaluates the password function, so it is a guess** (SCR-062, change 5: "Each such start is one guess at the password"). It counts in a wait of its own for each account, with the same steps, which `Recover` and `Enrol` set back. It never delays a login. *Cost:* whoever has taken over `vault-core` has the guesses of one device more for each account.

## Options

| Question | Taken | Others, and what each loses |
|---|---|---|
| The first owner | An invite shown by `init` | The first who connects becomes owner: a race that a stranger can win. The owner's app makes the key and the operator types 43 characters into `init`: root never sees `s`, and setup has two directions; it can be added later without a change of format |
| The account row | Made with the invite | Made at enrolment: two invites for one login, and the second fails after the member has written down 24 words |
| Where the first record and the device meet | One `INSERT`-only call in `auth.db` | Two calls (`add_device` and a record): a crash between them leaves a device without a login, and the repair has to overwrite |
| Order of the files | `auth.db` first | `system.db` first: the invite is spent before the login exists |
| The recovery key's home | `auth.db` | `system.db`: against `CLAUDE.md`. `account.db`: cannot be searched, because nobody knows yet whose file to open |

*Judgment*, high confidence for decisions 1, 5 and 7, medium for the tables, medium for leaving the code out in tailnet mode. What would change it: the cryptographer; an install whose members are not known to the inviter.

## Example (*run*; test values)

`s` = `40 … 4f`, account `00 … 0f`: seed `3d4ecffba75fb57bc6272860eee31f84d87de38a3394f7a1f025ab0e11a27b56`, public key `8f69cab4d4aca144e9431ba1109c562a83379fcceaf76ed9d562a3c394a8abc7`. The binding of install `10 … 1f`, AIK 32 times `b1`, `recovery_pub` 32 times `b2`, 1,798,502,400: SHA-256 of its 180 bytes `eb6078a27f5922ab0eee91f5fc710f3c89f527da4df56f9a4a19d3e620496371`; its signature begins `2e8647f42fd8effc` and ends `985a4c3603`.

The descriptor of install `10 … 1f`, name `Example home`, base `https://vault.example.org`, mode `tailnet`, fingerprint 32 times `a2`, 1,798,502,400, signed with the key of the seed 32 times `c2` (public key `b7282fe472f97641c17097821a537874aaaa532645ad34dbd5987331a4e73f8d`; the `iid` of the example link is another placeholder). The signed part has 185 bytes, the whole 249:

```
696e6b666f6c646d61696c2f76312f7369672f696e7374616c6c2d64657363726970746f72
0000000000000010 101112131415161718191a1b1c1d1e1f
000000000000000c 4578616d706c6520686f6d65
0000000000000019 68747470733a2f2f7661756c742e6578616d706c652e6f7267
0000000000000007 7461696c6e6574
0000000000000020 a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2
0000000000000008 000000006b32f800
```

SHA-256 `fc910c6e74c4eda36e990e490cd79c498a21154d6c60bfec0c006b829154e8b0`; signature `38552e5fe023cd74fb95383255d6e2c11cb0ab378a3c9644ea4fd771005726f09dbe690040dfffdee0ad051369506810cb070348a7a05fcf0fb16be8f86f460b`.

## Tests that the cards must carry

1. A crash at every step of decision 7, then the same body: `204`, one record, one device. Then another body: `x:inviteUsed`, nothing changed. **Enrol, activate, change the password, the list and the wrapped OpenPGP key, then send the old body again: `204`, and every byte stays.**
2. Two bodies for one invite at the same time: one wins whole. `Enrol` for an account with a record never changes it, whichever field differs.
3. An invite that is expired by one second, withdrawn, used, of another account, or whose key signs a call of another prefix: refused, each as named. The key of an invite reaches no JMAP method.
4. An unknown key and a wrong signature give the same answer as an unknown device, before the body is read.
5. A link of another host key; a descriptor with another `iid`, `inst` or `ck`: the app stops. A descriptor whose `base` differs from `h` and `port` by a final slash, a capital letter or `:443`: the app stops.
6. `Invite/set` with the id of an account that exists, is deleted or is invited: refused. A login before `/enrol/activate`: refused. `/enrol/activate` with the invite key or the `reset` key: refused. **`/enrol/activate` after the first and after the second write of decision 7, with the right key: refused, and the account stays `invited`;** after the third: `204`, also when the invite has run out meanwhile. **`/enrol/password/start` after the first write and after the third: `x:inviteUsed`, and no wait has moved.**
7. An admin who invites an admin or an owner; a member who invites; a web session that invites: `forbidden`.
8. `init --new-owner-invite` with an active account: refused. **After a stranger enrolled with the first invite and did not activate: the account, its device and its rows in `auth.db` are gone, the command says so, the stranger's `/enrol/activate` is refused, and the new invite makes the only owner.** Stopped between its steps and run again: the same end.
9. An upgrade between write 2 and `/enrol/activate`: the file is migrated too. The edge's authority unknown: `x:edgeUnreachable`, nothing written, the invite unused.
10. `Key/set` with `wrappedArks`, `wrappedMek`, `wrappedThreadHmac` or `wrappedAik`, each with a token from a login: `forbidden`. `wrappedOpenpgp` with a token from a refresh: `forbidden`; from a login: written. `RegisterStart` twice in a row waits; a login of the account's device does not.

## Text the spec gains

> **B1.2, INV-4**, added: "Three calls are made before their device is registered and are bound to another registered key instead: the making of an account, to the key of an unused invite; its activation and a recovery, to the member's recovery key. They do what B5.7 says and nothing else. A device that is being linked may hand over its public keys under the key of the link; that changes nothing but the link itself. The calls that only prepare one of these or fetch an answer change nothing but the wait before the next try."

> INV-4 as a whole then reads, with SCR-082's sentences after it: "Every state-changing call is bound to a registered, non-revoked device key. Three calls are made before their device is registered and are bound to another registered key instead: the making of an account, to the key of an unused invite; its activation and a recovery, to the member's recovery key. They do what B5.7 says and nothing else. A device that is being linked may hand over its public keys under the key of the link; that changes nothing but the link itself. The calls that only prepare one of these or fetch an answer change nothing but the wait before the next try." *Enforced by:* the present text, and "a type for each such key, which opens its own calls only". *Verified by:* the present text, and "each such key at every other call".

> **B5.10, Invites**, in place of the link and the four lines under it: decisions 1 and 2 of SCR-070. "Public mode also shows a 6-digit SAS" stays, and waits for the request on public mode. "Who serves the enrolment endpoint, and how a device reaches it before it has a certificate, is open (E-9)" gets: "On the private network `vault-core` serves it (SCR-070). In public mode it is open."

> **B5.7** gains decisions 5 to 7. **B5.5** gains the SQL of `system.db` and `auth.db`; that of `account.db` is SCR-081's. **B6.2** gains `inkfoldmail/v1/invite/sig` (HKDF `info`), `inkfoldmail/v1/sig/enrolment-binding` and `inkfoldmail/v1/sig/install-descriptor` (signed bytes). **B3.4** gains the frames.

## What this does not decide

The edge's half (the grant, the pin, the receipt: SCR-004, ADR-001 and ADR-013); the bytes of the owner roster; public mode; how a device keeps the ARK (O-08); the vault's keys at rest (O-31, O-33); a new enrolment after an install was founded again; the web login (SCR-082).

## The CTO's rulings (2026-12-29, *judgment*)

1. **INV-4** gets the words above, by this request and with its check. The CTO has accepted them under the delegation (2026-12-29). The CEO is told, not asked.
2. Frames `0x3b` to `0x3f` here, `0x40` to `0x4f` for SCR-082.
3. `wrappedArks`, `wrappedMek`, `wrappedThreadHmac` and `wrappedAik` are closed in `Key/set` for V1; `wrappedOpenpgp` needs a token from a login (with SCR-081). This request amends SCR-061.
4. The table `recovery_key` and the four wrapped keys: yes. `auth.db` and `account.db` stay at version 1. `signed_device_list` is `NOT NULL` (SCR-081, change 1).
5. One lock for each account in `vault-core` (SCR-071, decision 5). It binds T47.
6. The app's side goes into `inkfold-client` (SCR-067, accepted), as cards of T51. No new crate.
7. **An account begins in an installed app or in the command-line client.** Told to the CEO.
8. `vault-core` may make an `AuthContext` from a verified invite (decision 5; ruled with SCR-081).
9. **No real account before the recovery calls (T37g) are on `main`.**
10. A used invite starts no password function once the account has a record; `/enrol/activate` is refused unless the invite is used (decision 6).
11. `init --new-owner-invite` first removes a first owner who was never activated, and says so (decision 9).
12. The new words of INV-4 do not wait for the CEO: ruling 1.

**Worked out from these rulings and not ruled by themselves:** the field `first` of `RegisterStart`, by which `vault-auth` tells an enrolment from a recovery (decision 11); 48 zero bytes for "no recovery yet" in `Recovery`; what a login answers for an account that is not `active` (decision 6); that `Invite/set` does not ask `auth.db` for the account id, because no frame can ask it, and why that does no harm (decision 1); the 1,024 bytes of a descriptor.

Not ruled one by one, and written here as recommended: the key from the header as an index (*high*); the device id made by the device (*high*); no code for invites in tailnet mode (*medium*); `ck` required, with a fixed test value until ADR-014 has bytes (*medium*).

## The CEO's answer (2026-12-29)

Question C of SCR-072. The CTO asked: "may a member's own actions (stop an alias, block a device, set up a first device, approve another, recover) write to the server's shared database? I recommend yes." The CEO's answer, whole, to this and to a question on the web page: "stay signed in like gmail, and yes to the shared database" (its row is in `docs/company/decisions.md`).

*The CTO's reading, not the CEO's words:* the writes go through narrow, named functions that only `vault-core` makes, and only for the member's own account; and "set up a first device" covers the writes of an invited person: the first device, `aik_pub`, the used invite and `activate`. The rule in `CLAUDE.md` has the five cases.

## Not checked

No Rust was built. The new `recovery_key` was run in SQLite 3.50.4 over `spec/auth.sql`, with the rule of `Recover`; the SQL of `system.db` was run by the check of 2026-12-29 and not by the author. That 289 characters scan well as a QR code is *recalled*.

## Row for the decisions log (added on 2026-12-29)

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | SCR-070 accepted, for test keys only: an invite is an Ed25519 key made from 128 random bits that the vault never sees; the account row is made with it; enrolment is one call whose first write, in `auth.db`, inserts the login record, the recovery key and the device together and never overwrites. `init` shows the first owner's invite. Callers without a device are found by the key in their proof. Private network only | CTO, under the CEO's delegation, the new words of INV-4 included, of which the CEO is told and not asked; the writes to `system.db`: the CEO (question C of SCR-072, answered on 2026-12-29) | B5.10 had an invite whose secret the server sees, and nothing made an account | A secret in an `https` link; the first who connects becomes owner; two writes for record and device | Not reviewed by a cryptographer. No code to compare in tailnet mode. No real account before the edge's half and the roster exist |
