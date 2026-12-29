# Endpoints for a UI

What a client app needs from the vault: how it connects, signs in, reads and sends mail, and manages an install.
For developers of a UI. State of 2026-12-29.

> **No endpoint answers yet.** `vault-core` and `vault-auth` have no HTTP server. `vault-core` stops at the start with "refusing to
> start". The rules behind some calls are built and tested, but nothing listens. A UI can be built against a mock of this
> document today, and not against a running server.

Each part carries one mark:

| Mark | Meaning |
|---|---|
| **Built** | The rule is in the code with tests. It cannot be reached over the network yet |
| **Fixed** | An accepted text fixes it. Not built |
| **Proposed** | A decision record proposes it. It can change |
| **Open** | No text fixes it. Do not hard-code it. Two change requests are being drafted: SCR-060 (paths, session, statuses, login) and SCR-061 (arguments and objects of each method) |

Sources: `spec/SPEC.md` (sections named B*n*), the change requests in `scr/`, the decision records in `adr/`.

## 1. The list

| What | Endpoint | Mark |
|---|---|---|
| Session object | `GET /.well-known/jmap` (RFC 8620, 2.2) | Open: our path is not confirmed |
| All mail, key, device and admin methods | `POST` to the session's `apiUrl` | Names Fixed, those of section 6 Built. Arguments and path Open |
| Upload a blob | `POST` to the session's `uploadUrl` | Limits Built, path Open |
| Download a blob | `GET` from the session's `downloadUrl` | Rule Built, path Open |
| Live changes | WebSocket (RFC 8887) | `StateChange` Fixed. What a client may send, and the path, Open |
| Sign in with a password | OPAQUE, two round trips | Cryptography Built, paths Open |
| Refresh a token, sign out, change the password | – | Behaviour partly Fixed, paths Open |
| Enrol, link a device, recover | – | Proposed (ADR-009), paths Open |
| Page behind an invite | `GET /.well-known/inkfoldmail/enrol` | Fixed (B5.10). It says "install the app"; it is no API (ADR-009, Proposed) |
| Register for push, at the relay and not the vault | `POST /v1/handles` | Fixed (B5.8) |

Read the URLs from the session object. Do not build them in the client.

## 2. Before you start

1. **The vault cannot read mail, so the UI does the cryptography.** The server returns ciphertext. Subject, sender, text, attachment
   names and mailbox names are readable only in the client. The server cannot search them, sort by them or show a snippet.
   The server does see keywords, mailbox roles, which message is in which mailbox, the hour and the rough size. Never put private text, such
   as the name of a label, in a keyword. The edge handles ordinary mail in plaintext for a moment, so do not write "end-to-end encrypted"
   in the UI (ADR-020, Proposed).
2. **Use the shared Rust crates** and do not write this again: `inkfold-wire`, `inkfold-crypto`, `inkfold-envelope`,
   `inkfold-pgp` and `inkfold-keybundle`. They are meant to build for `wasm32-unknown-unknown` and iOS (B4). There are no
   JavaScript or Swift bindings yet. Not in them yet: reading the fields of an opened envelope (card T05d) and checking `edgeSig`. A
   decrypted body is an ordinary MIME message, and no shared crate for clients parses it.
3. **V1 has no web client** (ADR-020, Proposed). The pilot uses a command-line client. A browser UI needs a decision on who serves its
   code. B5.11 allows a web client in tailnet mode only.
4. **Nothing here has been reviewed by a cryptographer.** Do not carry real mail.

## 3. Connecting

| Mode | How the UI reaches the vault | Mark |
|---|---|---|
| Tailnet (default) | HTTPS on port 443, on the private network only. There is no public login page | Fixed (B5.11, B3.1) |
| Public (opt-in) | `mail-api.<domain>`, port 443. The edge passes the bytes on and cannot read them. The vault asks for a **device certificate before any HTTP byte** | Fixed (B5.11) |

A device certificate is ECDSA P-256, valid for 90 days, and is renewed with `Device/renewCert` from day 60. Browsers handle client
certificates badly, so public mode is for native apps.

## 4. Signing in

Every call after sign-in needs three things: a registered device key, an access token, and a fresh proof signed for that one request. The
proof of a call that has no token yet (login, refresh, enrolment, recovery) is **Open**.

### 4.1 Password (OPAQUE, RFC 9807): Built on the server side

The password never leaves the client. The suite is ristretto255-SHA512, 3DH, Argon2id (64 MiB, 3 passes, 1 lane) with the context
`inkfoldmail/opaque/v1`. **Set the Argon2id values yourself, at registration and at login:** the library silently uses weaker ones
if you do not.

| Step | Client sends | Server answers |
|---|---|---|
| Register 1 | registration request, 32 bytes | registration response, 64 bytes |
| Register 2 | record, 192 bytes | done |
| Log in 1 | KE1, 96 bytes | KE2, 320 bytes |
| Log in 2 | KE3, 64 bytes | session |

- An unknown user and a wrong password look the same. Show one message for both.
- After failures the server makes the account wait 1 s × 2ⁿ, at most 15 minutes, and allows 30 attempts an hour for each IP address
  (Fixed, B5.7).
- **The password only signs in.** It does not decrypt mail. That takes a trusted device or the 24 recovery words (Fixed, SCR-007,
  Change 6; it replaces those sentences of B5.7 and B6.1). Passkeys are out of V1 (ADR-017, ADR-020).
- An administrator cannot reset a forgotten password. Only the recovery words can (ADR-017, Proposed; B5.7
  still says that an admin can reset sign-in factors, though never read mail).

### 4.2 Tokens: Fixed (B5.7)

- The access token lives for 15 minutes. Treat it as opaque.
- The refresh token lives for 30 days and changes at each use. **Using an old one revokes the device**, so refresh from one place at
  a time and store the new token before you use it.

### 4.3 The proof on every request (DPoP, RFC 9449): Built

Headers of a call. The header names are those of RFC 9449:

```http
Authorization: DPoP <access token>
DPoP: <proof>
```

The proof is a compact JWS, signed with the device's Ed25519 key. It has exactly these members. One more, or one less, is refused.

| Part | Member | Value |
|---|---|---|
| Header | `typ` | `dpop+jwt` |
| | `alg` | `EdDSA` |
| | `jwk` | `{"kty":"OKP","crv":"Ed25519","x":"<public key>"}` |
| Claims | `jti` | a new random text for each request |
| | `htm` | the HTTP method, such as `POST` |
| | `htu` | the URL without query and fragment, exactly as the server gives it. The query is not signed, so put nothing in it that matters |
| | `iat` | whole seconds since 1970 |
| | `ath` | SHA-256 of the access token |
| | `nonce` | the newest `DPoP-Nonce` from the server |
| | `bh` | SHA-256 of the request body as sent. Without a body, the hash of no bytes |

Hashes and keys are base64url without padding.

- **A missing or old nonce is normal.** The server refuses the call and gives a new nonce. Make a new proof, with a new `jti` and `iat`,
  and send the call once more.
- **Each retry needs a new `jti`.** The same proof twice is a replay.
- **The device clock must be right.** The server has one limit for a proof that is too old and one for a time in the future. Together they
  are at most 120 seconds (Fixed). The split is Open; the starting values are 60 and 60. A new nonce does not repair a wrong clock, so do
  not try again in a loop.
- `bh` covers the whole body, so hash an upload before you send it.
- A worked example, byte by byte, is in `scr/045-dpop-proof-profile.md`.

### 4.4 Adding a device: Proposed (ADR-009)

| Way | Who | What the UI does |
|---|---|---|
| Invite | a new account | Scans the QR code or opens the `inkfoldmail://` link, makes the keys, shows 24 recovery words and has the member type them again |
| Device link | a member with a trusted device | The old device shows a QR code, valid for 15 minutes. The new device logs in with the password. The old one passes the account key on, encrypted |
| Recovery | a member without a device | The member types the 24 words, then sets a new password. The words are BIP-39 with the English list, 24 of them, with no passphrase. Refuse an unknown word, another count or a wrong checksum before anything else (Fixed, SCR-007). How typed words are cleaned up is Open |

An invite is valid for 24 hours and once (B5.10). B5.10 also shows an `https` form of the link with the secret behind `#`. ADR-009 drops
it: the secret travels only in the `inkfoldmail://` form.

**Checks that the app must make:**

- *Invite.* Connect only if the server's key matches the pin in the link and the install descriptor is signed by the install key in the
  link. On a mismatch stop, with no "continue anyway". In public mode show the 6-digit code too (Fixed, B5.10; how the code is made is
  Open).
- *Device link.* The form of the hand-over is not defined yet, and nothing may build it before it is (SCR-007, Change 6). When it is: the
  old device checks the new device's signature against the link key that it made itself. Only then does it hand over the account key or
  sign the device list (Proposed, ADR-009).
- *Recovery after a loss.* A reset follows, with new recovery words. Every other device is then linked again (Proposed, ADR-017).

## 5. The API call

### 5.1 Session object

The form is that of RFC 8620, section 2. These capabilities and limits are **Fixed** (B5.6):

| Capability | What it is for |
|---|---|
| `urn:ietf:params:jmap:core` | `maxSizeUpload` 75497472 (72 MiB), `maxConcurrentUpload` 4, `maxCallsInRequest` 16, `maxObjectsInGet` 256, `maxObjectsInSet` 256 |
| `urn:ietf:params:jmap:submission` | sending |
| `urn:ietf:params:jmap:websocket` | live changes |
| `urn:x-inkfoldmail:crypto` | encrypted mail |
| `urn:x-inkfoldmail:admin` | administration |

The maximum size of a request is **Open**, and so is which method needs which capability.

### 5.2 Request and response: Fixed

```json
{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],
 "methodCalls":[
   ["EncryptedEmail/get",
    {"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["e7Q"],
     "properties":["blobId","envelope","pkesk","mailboxIds","keywords","receivedHour","sizeBucket","edgeSig"]},
    "c0"]]}
```

The result inside `methodResponses`, with long values shortened by `…`:

```json
["EncryptedEmail/get",
 {"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","state":"s4K2",
  "list":[{"id":"e7Q","blobId":"b9f00102030405060708090a0b0c0d0e","envelope":"VkUB…","pkesk":"wcF…",
           "mailboxIds":{"m1":true},"keywords":{"$seen":true},
           "receivedHour":494112,"sizeBucket":2,"edgeSig":"…"}],
  "notFound":[]},
 "c0"]
```

- Each call names its `accountId`, and it must be the caller's own. Any other id gets one and the same refusal, whether or not the account
  exists (Built).
- The calls of one request run in order. One refused call does not stop the next (RFC 8620, 3.6.2).
- Result references (`#ids`) and `createdIds` are not planned for the first build (card T18). Send a second request instead.

### 5.3 How values are written: Built (SCR-053)

| Value | Form | Example |
|---|---|---|
| Account id | lower-case UUID with hyphens | `00010203-0405-0607-0809-0a0b0c0d0e0f` |
| Blob id, device id | 32 lower-case hexadecimal digits | `b9f00102030405060708090a0b0c0d0e` |
| Email id | `e` and a number in base 32 | `e7Q` |
| Mailbox id | `m` and a number in base 32 | `m1` |
| State | `s` and a number in base 32 | `s4K2` |
| Bytes | base64url **without** `=` | `VkUB` |
| Integer | −(2^53 − 1) to 2^53 − 1 | `10737418240` |

Treat ids and states as opaque text and send them back unchanged. Capitals matter.

**The JSON reader is strict.** It refuses an unknown member, a member given twice, an array in place of an object, and numbers written as
`1.0`, `1e2` or `-0`.

### 5.4 Errors

The names are **Built**. Which call sends which one, the HTTP statuses and further names are **Open**. The last column is advice.

| Error | Meaning | What the UI does |
|---|---|---|
| `invalidArguments` | the arguments are wrong | a bug in the client; report it |
| `tooLarge` | the object or upload is too large | say so before the upload starts |
| `overQuota` | the mailbox is full | show the quota |
| `stateMismatch` | something changed in the meantime | read the changes, then try again |
| `forbidden` | not allowed for this caller | hide the action for this role |
| `cannotCalculateChanges` | the vault cannot count from this state: it is too old (changes are kept for at least 90 days), or newer than the vault's own, for example after a restore | load everything again |
| `urn:x-inkfoldmail:error:deviceRevoked` | the server revoked this device | stop all calls and show "revoked by the server". **Do not delete the local keys on this answer alone:** it is not signed, and a refresh token used twice causes it too. If this is the only device and the recovery words are lost, deleting the keys loses the mailbox for good. The device comes back through a device link or recovery (ADR-003, ADR-017, Proposed) |

## 6. Methods of a member

The 23 names and the rule "any role, own account only" are **Built**. The arguments are **Open** except where this section
says otherwise. Until SCR-061 is accepted, expect the standard forms of RFC 8620: `/get` (5.1), `/changes` (5.2), `/set` (5.3) and
`/query` (5.5).

| Screen | Methods | What is known |
|---|---|---|
| Mailbox list | `Mailbox/get`, `/changes`, `/set` | The name is stored encrypted. A mailbox has a role, a parent and a sort order. New mail goes to the one with the role `inbox` or `junk` |
| Message list | `EncryptedEmail/query`, `/get`, `/changes` | See 6.1. What `query` can filter by is Open. It cannot be text, sender or subject |
| Move, mark, delete | `EncryptedEmail/set` | Changes `mailboxIds` and `keywords`. Deleting destroys the key of the message. Backups can hold it for up to 35 days, and the UI **must** say so (B5.5) |
| Import | `EncryptedEmail/import` | The client encrypts first, uploads, then imports. Open: it waits for the same answer as sent copies (6.2) |
| Conversation | `Thread/get` | "Client-assisted": the server only has a keyed hash of the first message id |
| Compose, undo, schedule | `EmailSubmission/set` | See 6.2 |
| Keys | `Key/get`, `/set` | The account's KeyBundle, signed device list and wrapped keys. The client signs them; the server only stores them. Before the first KeyBundle, create the mailboxes with the roles `inbox` and `junk`; the vault refuses it otherwise (SCR-038, Fixed). Sign the KeyBundle again, with a higher version, once a third of its lifetime has passed. The default lifetime is 90 days, so after 30 days. When it runs out, new mail is no longer accepted (ADR-002, Proposed) |
| Look up a recipient's key | `KeyLookup/query` | The vault asks for the client, so the UI contacts no other server |
| Devices | `Device/get`, `/set`, `/revoke`, `/renewCert` | Refuse a device list with a lower version than the last one seen (B5.7). Before a revocation, ask whether the device was stolen. If so, ask for the recovery words and make a reset in the same step. Without the words, say that the revocation depends on the server being honest (ADR-017, Proposed) |
| Aliases | `Alias/get`, `/set` | Make an alias and switch it off. The label is encrypted. In a domain that has or had a catch-all, an owner must sign (ADR-020, Proposed) |
| Storage | `Quota/get` | Limit and used bytes. Padding counts: a body just over 16 MiB is charged as 64 MiB, and the UI has to explain that (SCR-038, Fixed) |
| Notifications | `PushSubscription/get`, `/set` | See 8 |
| "This is spam" | `Feedback/set` | Deferred from V1. Move the message to the junk mailbox instead (ADR-020, Proposed) |

### 6.1 Showing a message

| Member of `EncryptedEmail` | What it is |
|---|---|
| `id`, `blobId` | the email id, and the id of the encrypted body to download |
| `envelope` | encrypted headers: from, to, cc, subject, date, a snippet of up to 200 characters, attachment names, authentication and spam results |
| `pkesk` | the encrypted key of the body. It is gone once the message is deleted |
| `mailboxIds`, `keywords` | as in ordinary JMAP, for example `$seen` |
| `receivedHour` | whole hours since 1970-01-01 UTC, set by the edge. No text gives a more exact time of arrival. The `date` in the envelope is the message's own date (its exact form is Open, card T05d). The sender writes it and it can be false, so do not show it as the time of arrival |
| `sizeBucket` | 0 to 7, for 4, 16, 64, 256 KiB and 1, 4, 16, 64 MiB. The exact size is hidden on purpose |
| `edgeSig` | the edge's signature, 64 bytes |

1. Get the list. Open each `envelope` with the account's envelope key (`inkfold-envelope`). This fills the message list, once card T05d can read
   the fields.
2. When a message is opened, download `blobId`, put `pkesk` in front of it, and decrypt it with the account's OpenPGP key
   (`inkfold-pgp`).
3. Check `edgeSig` before you trust the authentication results (B5.1). It covers the downloaded body too, so it **cannot be checked in
   the message list**. Show no "sender verified" mark there. Check with an edge key that you have pinned, never with one that the vault
   only names. How a client gets that key is Proposed (ADR-001).
4. Load no remote content: no images, styles, fonts or frames. V1 has no proxy for it, and loading it tells the sender that the mail was
   read (ADR-020, Proposed). Treat the text of a mail as hostile: run no script from it, and show HTML only in a sandbox.

> **Gap.** Opening an envelope needs the 39-byte routing record. Checking `edgeSig` needs `pkesk`, the body, the envelope, that record and
> the seal epoch. The example of B5.6 returns neither the record nor the epoch. SCR-061 has to add them. Do not build the record from
> `receivedHour` and `sizeBucket`: use the stored bytes only (SCR-047).

### 6.2 Sending

Fixed by B5.4, except the points marked Proposed (ADR-006, ADR-018).

1. Get the current submission key. It changes every week. Check its signature. How a client gets it is **Open**.
2. Build the message with exactly one `From` address and **no `Bcc` field**. Blind copies stand only in the list of recipients (Proposed,
   ADR-018).
3. Sign sender, recipients, hold time and the hash of the message with the device key (Proposed; ADR-018 lists every signed field). Then
   encrypt the signed part and the message together to the submission key. The signature goes inside, never beside it.
4. Store your own sent copy, encrypted to yourself. The server cannot make one. B5.4 asks for it, but how is **Open**: the vault stores no
   mail that a client encrypted until SCR-006 and SCR-007 are answered (SCR-038). Drafts wait for the same.
5. Call `EmailSubmission/set`. For undo or a scheduled send, set the hold time, `hold_until` in B5.4. The longest hold is 7 days (Proposed).

States to show: `held` → `queued` → `sending` → `delivered`, `failed` or `canceled`. Undo is meant for a message that is still `held`.
ADR-018 (Proposed) adds "outcome unknown", for a message that was passed on and whose result never came back. Do not offer to send that one
again without a warning.

Limits: 300 messages a day and 30 a minute for each account, 100 recipients for each message. An admin can raise the daily number to
2,000 at most.

### 6.3 Staying up to date

1. Keep the `state` of `Mailbox` and of `EncryptedEmail`.
2. Call `/changes` with it. Repeat while `hasMoreChanges` is true.
3. On `cannotCalculateChanges`, throw the local list away and load it again.

## 7. Files and live changes

**Upload and download.** Both carry ciphertext only. An upload has at most 72 MiB. Four run at once for each account, and the fifth is
refused at once and does not wait (Built). A blob of another account looks like one that does not exist (Built). There is no `Blob/copy`.

**WebSocket.** The vault sends `StateChange` and nothing else, so mail itself is always read over HTTPS. What a client may send is **Open**.
Expect the message of RFC 8887, 4.3.5.2, that turns push on. `null` for `dataTypes` asks for both types:

```json
{"@type":"WebSocketPushEnable","dataTypes":["Mailbox","EncryptedEmail"]}
```

The vault answers at once with the current states, and again after each change (SCR-053, Fixed):

```json
{"@type":"StateChange","changed":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"Mailbox":"s91","EncryptedEmail":"s4K2"}}}
```

Compare them with your own states and call `/changes` where they differ. How the socket is authenticated is **Open**.

## 8. Push notifications

For apps from the App Store (Fixed, B5.8; nothing is built):

1. The app sends `POST /v1/handles` to the project's relay with `apns_token` (encrypted to the relay) and `bundle_id`, and gets a
   `handle`.
2. It gives only the `handle` to its vault with `PushSubscription/set`.
3. In V1 a push has no content. The app shows "New message" and then fetches (ADR-020, Proposed).

If the relay fails, fall back to the WebSocket while the app is open, and show "notifications delayed".

## 9. Administration

Fixed by B5.10, and nothing is built. The capability is `urn:x-inkfoldmail:admin`, and `accountId` is `"install"`.

| Method | Owner | Admin | Member |
|---|---|---|---|
| `Account/get`, `Account/query` | yes | yes | self |
| `Account/set` (suspend, quota, role) | yes | yes, but cannot make owners or admins | no |
| `Account/offboard` | yes | yes | no |
| `Domain/get` | yes | yes | yes |
| `Domain/set` | yes | yes | no |
| `Address/get`, `Address/set` | yes | yes | own aliases |
| `Invite/set` | yes | members only | no |
| `Device/revoke` for others | yes | yes | own only |
| `AuditLog/query` | yes | yes | entries about self |
| `Install/get` | yes | yes | no |
| `Install/set` | yes | no | no |
| `OrgRecovery/get`, `/set` | out of V1 (ADR-017, Proposed) | | |

```json
["Account/set",{"accountId":"install","update":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"state":"suspended","quotaBytes":10737418240}}},"a0"]
```

- Account states: `invited` → `active` → `suspended` or `offboarding` → `deleted`. Domain states: `pending`, `active`, `disabled`.
- No admin or owner can read a member's mail. Offer no such screen.
- Some of these calls will need more than the role (ADR-013 and ADR-017, Proposed). An owner key signs a new domain, a catch-all and an
  address that moves to another account. The owners sign the final end of an account, so an admin can start `Account/offboard` and cannot
  finish it.

## 10. What to build now, and what to wait for

| A UI can start on | It has to wait for |
|---|---|
| Screens and local state, over a mock of sections 5 to 9 | the paths, the session object and the sign-in calls: SCR-060 |
| Values, strict JSON and error names (5.3, 5.4) | exact arguments and objects: SCR-061 |
| The proof on each request (4.3) | tokens and nonces: card T22b |
| Decrypting an envelope to raw bytes, and a message body, with the shared crates and test keys | the fields inside the envelope: card T05d. The check of `edgeSig`: no function yet. A server that answers: cards T18b and T20c |

When SCR-060 and SCR-061 are accepted, this document changes with them.
