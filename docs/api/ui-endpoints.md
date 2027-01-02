# Endpoints for a UI

What a client app needs from the server: how it connects, signs in, and reads and sends mail. For developers who have not read the
specification. Implementation status as of 2027-01-01. The listener first merged at `b1e6bce4`. This
guide records the disposable real-daemon login, Session and Inbox test (#449) and first-device
enrolment test (#457) through #476 and #477. Both tests passed on hosted Linux musl x86-64 and
ARM64. [Train status](../plan.md)

> **Private test-install HTTPS is available.** With `test-install` and disposable keys, `vault-core` serves the routes marked **Test HTTPS**
> below on the private network. Authenticated routes require an enrolled test device. First-device enrolment has its own prerequisites in
> [section 6.5](#65-adding-a-device). Public mode binds no client listener, and ordinary release startup
> still refuses to start. [Merged server train #431](https://github.com/Inkfoldmail/inkfoldmail/pull/431) ·
> [Startup wiring](../../crates/vault-core/src/clients.rs) · [TLS tests](../../crates/vault-core/src/start/tests/with_keys/clients.rs)

Two words: the **vault** is the server at the member's home or office. It keeps the mail and serves this API. The **edge** is the public
mail server. It receives mail, encrypts it for the member and hands it to the vault.

| Mark | Meaning |
|---|---|
| **Test HTTPS** | Wired into the private `test-install` listener |
| **Built** | The rule is in code and has tests. Check the endpoint and handler status for network availability |
| **Fixed** | Decided in an accepted change request. Check the status here for implementation |
| **Open** | Not decided, or only proposed. Do not hard-code it |

The examples describe the contract. Sections 1, 6.5 and 9 show what the test listener serves. Daily and per-minute send
limits and 35-day backup retention are specification targets. What a UI should say is advice. The two sources are [SCR-060](../../scr/060-http-binding.md) (addresses, session,
errors, sign-in, WebSocket) and [SCR-061](../../scr/061-jmap-methods.md) (methods and objects). They win where this page differs. Limits are
starting values and may change. No cryptographer has reviewed any of this, so **do not carry real mail**.

The JSON examples are copied from the two requests, and the `StateChange` from [SCR-053](../../scr/053-json-text-forms.md). The HTTP examples of login, logout, password, Session, download and WebSocket are put
together from the rules of the requests; `<…>` stands for bytes that they do not give.

**Contents:** [1 Endpoints](#1-the-endpoints) · [2 Before you start](#2-before-you-start) · [3 Connecting](#3-connecting) ·
[4 Values](#4-how-values-are-written) · [5 Proof](#5-the-proof-on-every-request) · [6 Signing in](#6-signing-in) ·
[7 Session, API, files, WebSocket](#7-session-api-files-and-websocket) · [8 Errors](#8-errors) · [9 Method rules](#9-rules-for-all-methods) ·
[10 Reading mail](#10-reading-mail) · [11 Sending](#11-sending) · [12 Other methods](#12-the-other-methods) ·
[13 Rules for the UI](#13-the-rules-a-ui-must-keep) · [14 Open](#14-what-is-open-and-what-to-do-meanwhile) ·
[15 What to build now](#15-what-to-build-now) · [16 Each platform](#16-each-platform)

## 1. The endpoints

| Method and path | What | Proof | Status in the local train |
|---|---|---|---|
| `POST /auth/login/start`, `POST /auth/login/finish` | sign in with the password | device | **Test HTTPS** |
| `POST /auth/refresh` | a new pair of tokens | device | **Test HTTPS** |
| `POST /auth/logout` | end the tokens of this device | token | **Test HTTPS** |
| `POST /auth/password/start`, `POST /auth/password/finish` | set a new password | token from a login | **Test HTTPS** |
| `GET /.well-known/jmap` | the Session object | token | **Test HTTPS** |
| `POST /jmap` | JMAP methods | token | **Test HTTPS**, see [handler list](#9-rules-for-all-methods) |
| `POST /jmap/upload/{accountId}` | store an encrypted upload | token | **Test HTTPS** |
| `GET /jmap/download/{accountId}/{blobId}/{type}/{name}` | read an encrypted stored message body | token | **Test HTTPS** |
| `GET /jmap/ws` | the WebSocket | token | Pending (T20c4). A valid authenticated request returns `404` |

The [enrolment routes](#65-adding-a-device) answer over test HTTPS with the limits described there.

*Token* means an access token and a signed proof. *Device* means a proof without a token (section 5).

## 2. Before you start

1. **The vault cannot read mail, so the UI does the cryptography.** The server returns ciphertext. Subject, sender, text, file names and
   mailbox names are readable only in the client. The server cannot search them, sort by them or show a snippet. It does see the five
   keywords, mailbox roles, which message is in which mailbox, the hour and the rough size. The edge handles ordinary mail in plaintext for a
   moment, so do not write "end-to-end encrypted" in the UI.
2. **There is no "name and password" screen for a new device.** A password signs in only on a device that the account already lists. A new
   device needs an invite, a link from another device, or the recovery words. First-device enrolment is wired for connected disposable private test installs ([6.5](#65-adding-a-device)).
   One exception is proposed: the web page has a login with name and password, and asks for a confirmation besides, the first time in each browser (16.0).
3. **Use the shared Rust crates** and do not write this again: `inkfold-wire` (values and strict JSON), `inkfold-crypto`,
   `inkfold-envelope`, `inkfold-pgp` and `inkfold-keybundle`. There are no JavaScript or Swift bindings yet. Not in them yet: making a proof
   (section 5), the client's half of OPAQUE, reading the fields of an opened envelope, checking the edge's seal, and parsing the decrypted message, which is ordinary MIME.
4. **Do not expect a stock JMAP mail library to work.** The transport is JMAP (RFC 8620), but the objects are our own.
5. **The UI is for a browser and for native apps on macOS, Windows, iOS and Android** (the CEO, 2026-12-29). Section 16 says what differs
   on each, and how they work together. The CEO's words of 2026-12-29 on the browser: "UI will be on same server" and
   "stay signed in like gmail". The CTO reads them as a web page, in a browser that stays signed in.
   How it works is only proposed ([SCR-066](../../scr/066-browser-client.md), [SCR-082](../../scr/082-web-login-and-public-access.md)) and not built. Develop its screens against a mock.

## 3. Connecting

`https://vault.example.org` stands for the **base address**. The client gets it from its invite or link. There is one for each install.

| Mode | How the client reaches the vault |
|---|---|
| Private network (default) | HTTPS on the private network in a `test-install` build. The `restored` and `routes-unconfirmed` startup marks hold the listener closed |
| Public (opt-in, planned) | `mail-api.<domain>`, port 443. The edge passes the bytes on and cannot read them. The vault asks for a **device certificate** in the TLS handshake, before any HTTP |

In the public-mode design a revoked device fails in the handshake, without a reason. Show "the server refuses this device", keep the keys, and do not
try in a loop: repeated failures ban the address for 15 minutes. A failed handshake does not prove a revocation. A certificate
lasts 90 days. **Open:** how a device whose certificate has run out signs in again.

Rules for every request:

- HTTP/1.1. Send paths exactly as they are written here: `/jmap/` is not `/jmap`. **No query:** any `?` is refused. Do not follow redirects;
  the server sends none.
- JSON is sent as exactly `Content-Type: application/json`, in lower case and without `; charset=utf-8`. Send no `Content-Encoding`. Do not
  send a body where none is listed.
- An answer is `200` with a body, `204` without one, or `101`. Everything else is a refusal (section 8).
- Every answer has `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Date`. The one exception is a request so broken that the
  HTTP library refuses it. Most examples below leave these three out, and `Host`.
- If the server closes the connection after a refusal, the refusal has `Connection: close`. Open a new one.

## 4. How values are written

The readers are **Built**, except the one for a submission id.

| Value | Form | Example |
|---|---|---|
| Account id | lower-case UUID with hyphens | `00010203-0405-0607-0809-0a0b0c0d0e0f` |
| Blob, device and submission id | 32 lower-case hexadecimal digits | `b9f00102030405060708090a0b0c0d0e` |
| Email id, mailbox id, state | `e`, `m` or `s`, and a number in base 32 | `e7Q`, `m1`, `s4K2` |
| Bytes | base64url **without** `=` | `VkUB` |
| Integer | −(2^53 − 1) to 2^53 − 1 | `5368709120` |

Treat ids and states as opaque text. Capitals matter. **The JSON reader is strict:** it refuses an unknown member, a member given twice,
an array in place of an object, and numbers written as `1.0`, `1e2` or `-0`.

In the tables below, "bytes 32" means a text that decodes to exactly 32 bytes. "Null" says whether `null` is allowed. The examples show
very short byte values, such as `AQID`: they are cut or made up and carry no meaning.

## 5. The proof on every request

```http
Authorization: DPoP <access token>
DPoP: <proof>
```

Send exactly one of each, with `DPoP` in this case and one space after it. A call with a *device* proof has **no** `Authorization` field.

The proof is a compact JWS (RFC 9449), signed with the device's Ed25519 key. It has exactly these members. Hashes and keys are
base64url without `=`.

| Part | Member | Value |
|---|---|---|
| Header | `typ`, `alg` | `dpop+jwt`, `EdDSA` |
| | `jwk` | `{"kty":"OKP","crv":"Ed25519","x":"<public key>"}` |
| Claims | `jti` | a new random text for each request |
| | `htm` | the HTTP method |
| | `htu` | the full address, exactly as sent. For the WebSocket it is the `https` form |
| | `iat` | whole seconds since 1970 |
| | `ath` | SHA-256 of the access token. **Leave it out in a device proof**: there it is refused |
| | `nonce` | the last `DPoP-Nonce` you received. Leave it out only when you have none |
| | `bh` | SHA-256 of the body as sent. Without a body, the hash of no bytes |

The check of a proof is **Built**, with a token and without one.

- **The first nonce.** Send the first request without `nonce`. You get `401` with `use_dpop_nonce` and a `DPoP-Nonce`. Send it again with a
  **new** proof. There is no endpoint for a nonce.
- **The next ones.** Most answers carry a `DPoP-Nonce`, refusals too. Keep the one you received last. One nonce serves many requests, on every
  endpoint.
- **Every retry needs a new proof** with a new `jti` and `iat`. The same proof twice is refused.
- **The clock.** A proof that is more than about 60 s off is refused. The server does not say that this was the reason: correct your clock
  offset from the `Date` of the answer (8.2).

[The proof profile](../../scr/045-dpop-proof-profile.md) has a worked proof with a token, byte by byte. A whole device proof is in 6.2.

## 6. Signing in

The access token lives 15 minutes, a refresh token 30 days from its own making. Read nothing in them. Store them safely.

### 6.1 Login

The native login, Session and Inbox test in #449 uses a provisioned disposable device and real
`vault-core` and `vault-auth` daemons. It passed on hosted Linux musl x86-64 and ARM64 in
#476 and #477. First-device enrolment is covered separately in section 6.5. [T31a4](../../plan/status/T31a4.md)

The password never leaves the client. The method is OPAQUE (RFC 9807) with ristretto255-SHA512, 3DH and Argon2id (64 MiB, 3 passes,
1 lane), the context `inkfoldmail/opaque/v1`, and no identities. **Set the Argon2id values yourself, at login and at a
new password (6.4):** the library silently uses weaker ones. The server's half of the cryptography is **Built**.

1. Make KE1 from the password. No login name is sent: the device names the account.
2. Send `start`, with a device proof:

   ```http
   POST /auth/login/start HTTP/1.1
   DPoP: <device proof>
   Content-Type: application/json

   {"deviceId":"0f0e0d0c0b0a09080706050403020100","ke1":"<96 bytes, 128 characters>"}
   ```

   ```http
   HTTP/1.1 200 OK
   Content-Type: application/json
   DPoP-Nonce: example-nonce-2

   {"ke2":"<320 bytes, 427 characters>"}
   ```

3. Read KE2. **A wrong password shows here, in the client.** Say "wrong password" and send no `finish`.
4. Send `finish` within 60 s of the start:

   ```http
   POST /auth/login/finish HTTP/1.1
   DPoP: <device proof>
   Content-Type: application/json

   {"deviceId":"0f0e0d0c0b0a09080706050403020100","ke3":"<64 bytes, 86 characters>"}
   ```

   The answer is `200` with a pair of tokens:

   ```json
   {"access_token":"example-access-token-2","token_type":"DPoP","expires_in":900,"refresh_token":"example-refresh-token-2"}
   ```

5. Replace all stored tokens. A login ends every earlier token of this device, its WebSocket and any running upload. Drop a late answer to
   an earlier refresh.

| Answer | Meaning | What the UI does |
|---|---|---|
| `403` `loginFailed` | the login did not finish: 60 s have passed, a second start replaced it, or the password was just changed | start again at step 1 |
| `401` `invalid_dpop_proof`, also after the one retry of 8.2 | the server does not accept this device. It never says here whether the device was revoked | say so, keep the keys |
| `403` `accountSuspended` or `forbidden` | the account is suspended, or not active for another reason | say so. Trying the password again does not help |
| `429` `rateLimit` | too many starts from this device. Starts of a password change (6.4) count too | show "too many attempts, try again in …" with the time from `Retry-After`, in seconds, at most 900. Do not repeat by yourself before that |
| no answer to `finish` | the login may have worked | ask for the password again. Nothing is revoked |

### 6.2 Refresh

A whole example. The key is a published test key; never use it for anything else. The proof is put together from the parts in SCR-060.

```http
POST /auth/refresh HTTP/1.1
Host: vault.example.org
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVkRFNBIiwiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiMTFxWUFZS3hDcmZWU183VHlXUUhPZzdoY3ZQYXBpTWxyd0lhYVBjSFVSbyJ9fQ.eyJqdGkiOiJBQUVDQXdRRkJnY0lDUW9MIiwiaHRtIjoiUE9TVCIsImh0dSI6Imh0dHBzOi8vdmF1bHQuZXhhbXBsZS5vcmcvYXV0aC9yZWZyZXNoIiwiaWF0IjoxNzk4NTAyNDAwLCJub25jZSI6ImV4YW1wbGUtbm9uY2UtMSIsImJoIjoiU21EdXZkU2gzMzFENXgycHdPQ2tlajNGTENRNHVaQ3ZRMzNVSTVlZHgzQSJ9.7eDwrRVwL3wTFxpKZvyr_uZddniUKr82SS6qJ8sBqJKcIUo13DBmJSukVHEaeGelEHE0OJVlrbTQsIPamRySAQ
Content-Type: application/json
Content-Length: 89

{"deviceId":"0f0e0d0c0b0a09080706050403020100","refresh_token":"example-refresh-token-1"}
```

The claims in that proof:

```json
{"jti":"AAECAwQFBgcICQoL","htm":"POST","htu":"https://vault.example.org/auth/refresh","iat":1798502400,"nonce":"example-nonce-1","bh":"SmDuvdSh331D5x2pwOCkej3FLCQ4uZCvQ33UI5edx3A"}
```

The answer is `200` with a new pair, in the form shown under Login. **Follow these steps exactly.** The server revokes the device if an old
refresh token comes more than 120 s after a token of a newer pair, **access or refresh**, was first used. It takes that as theft.

1. Run **one refresh at a time for the whole device: over all windows and processes of the app, with one shared store of tokens.** Two
   windows that refresh side by side can get this device revoked. All other calls wait for the refresh. Refresh shortly before the token
   ends, and before a large upload. The access token that you have stays good until it expires, so a running upload and the WebSocket go on.
2. Repeat it only after a timeout, a `500` or a `503`, after the wait of a `429`, after `use_dpop_nonce` with the new nonce, or once after
   `invalid_dpop_proof` with the corrected clock (8.2, 8.4). Always with the same refresh token and a new proof. A try that got
   `use_dpop_nonce` or `invalid_dpop_proof` has used no token; an earlier try without an answer may have.
3. **Only the answer to your latest refresh counts.** Drop an answer to a refresh that you gave up, or that you began before a login.
4. Store the new pair safely **before** you use it, **with the `Date` of the answer that brought it** (also after a login).
   **Keep exactly one older refresh token too: the one that you sent to get this pair.** Delete any that you kept before it.
5. Once a request with the new pair has been accepted, a refresh included, delete the older refresh token and never send it again.
6. If the new access token **and** the new refresh token both get `invalid_token`, send the kept older one. Step 2 holds for
   it too: its repeats are the same try. If it gets `invalid_token`, delete it, never send it again, and ask for the password. After no
   answer, a `500` or a `503`, do not ask for the password yet: say that the server does not answer, and repeat. If you keep no older one,
   ask for the password at once.
7. **One exception to step 6.** Compare the `Date` of the answer that refused the new refresh token with the `Date` that you stored with it. If
   30 days less 120 seconds (2,591,880 seconds) or more lie between them, **do not send the older token**. Ask for the password. The pair
   has expired, or the server's clock was wrong for a while, and then the older token could get this device revoked.

| Answer | Meaning | What the UI does |
|---|---|---|
| `401` `invalid_token` | the refresh token is unknown, expired, ended or already used up | steps 6 and 7 |
| `403` `deviceRevoked` | the device is revoked | section 13, rule 6. Keep the keys |
| `403` `accountSuspended` | the account is suspended. The tokens stay good | say so, keep the tokens, try later |
| `429` `rateLimit` | the device has 32 live access tokens, so it refreshes too often | wait as long as `Retry-After` says, and keep the refresh token. Refresh about once every 15 minutes, not at every start of the app |

### 6.3 Logout

```http
POST /auth/logout HTTP/1.1
Authorization: DPoP example-access-token-1
DPoP: <proof>
```

`204`, without a body. All tokens of this device end and its WebSocket closes. The device stays registered.

**If the access token has expired, refresh first (6.2) and then log out with the new one.** Do the same if the logout gets `401`
`invalid_token`. Otherwise the refresh token stays good on the server for up to 30 days. If the refresh ends in `invalid_token` too,
after steps 6 and 7 of 6.2, take the logout as done and do not ask for the password.

- **After `204`, or when you take the logout as done, delete every stored token,** the kept older one included.
- **`429`, `403` `accountSuspended` or `forbidden`, or `503`, to the logout or to the refresh before it: the logout has not happened. No answer
  or `500`: you cannot know.** In all these cases keep the tokens (after no answer or `500` only the newest pair), say so and try again. If the logout did happen, the new try ends in
  `invalid_token` and counts as done. If you delete the tokens here, the refresh token can stay good on the server for up to 30 days.
- **After no answer or `500`, delete the kept older token at once, and keep none until the next login** (this goes before step 4 of 6.2). Otherwise the next try can get this device revoked. Store that a logout is under way before you send it; if the app was stopped meanwhile, treat it as no answer.
- A logout that you only take as done is no proof that every token is dead: when the server's clock was wrong, or a token was stolen, one can
  live on until the next login on this device.

### 6.4 A new password

It needs an access token that came **from a login, not from a refresh**. So ask for the old password, log in (6.1), and then send:

`registrationRequest` and `registrationUpload` are the two messages of an OPAQUE registration. **Use exactly the settings of 6.1: the same
Argon2id values and no identities.** With other values the new password does not sign in.

```http
POST /auth/password/start HTTP/1.1
Authorization: DPoP example-access-token-1
DPoP: <proof>
Content-Type: application/json

{"registrationRequest":"<32 bytes, 43 characters>"}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
DPoP-Nonce: example-nonce-2

{"registrationResponse":"<64 bytes, 86 characters>"}
```

```http
POST /auth/password/finish HTTP/1.1
Authorization: DPoP example-access-token-1
DPoP: <proof>
Content-Type: application/json

{"registrationUpload":"<192 bytes, 256 characters>"}
```

`204`. The tokens stay good, but **no token made before the change counts as one from a login any more**. Logins under way on other devices
end with `loginFailed`.

| Answer | Meaning | What the UI does |
|---|---|---|
| `403` `passwordLoginNeeded` | the token did not come from a login, or the password has changed since | ask for the password, log in, repeat |
| `429` `rateLimit`, to `start` | too many starts from this device | as for a login: show the time from `Retry-After`, and keep the form open |
| no answer to `finish` | the password may have changed | say "we do not know yet whether the password changed". Log in with the **new** password, and if that is wrong, with the old one |

**`password/start` and `login/start` count in one limit of the device.** The first `password/start` after a finished login is free, so an honest
change does not wait. A second one at once gets `429`, and then a `login/start` has to wait too on this device. The member's other devices do not wait. A finished change
does not reset the count. So send `start` once, when the person confirms the new password, and not while they type.

The password only signs in. It does not decrypt mail. That takes a trusted device or the 24 recovery words.

### 6.5 Adding a device

The private test listener routes `POST /enrol/password/start`, `POST /enrol/account` and `POST /enrol/activate`.
A disposable private test install can proceed through the existing enrolment checks when its verified
configuration has exactly one edge pin and the current authenticated EVP connection has flushed a
compatible `Welcome`. A disconnect or replacement clears that authority until a qualifying connection
is ready again. If the authority check is reached while unavailable, the server returns `503`
(`urn:x-inkfoldmail:error:edgeUnreachable`). Public mode and restored or unconfirmed routes keep the
private listener closed. The root-only first-device test passed through real daemons on
disposable Linux musl x86-64 and ARM64 runners in #476 and #477.
[T37e5](../../plan/status/T37e5.md) · [SCR-195](../../scr/195-private-test-install-enrolment.md)

`GET /.well-known/inkfoldmail/enrol` returns a plain-text instruction to install the app and scan the code.
`GET /.well-known/inkfoldmail/install` returns the stored descriptor bytes when available and `404` otherwise.
The server leaves signature verification to the client.
Operators still need to supply the descriptor. T44e1a exercises first-owner founding only in a disposable fixture.
The operator founding command (T44e1), device linking and recovery remain pending. The shared HTTP response for future `/link/approve` and `/recovery/device` precondition failures is implemented
with status `409` and content type `application/problem+json`. The response body is
`{"type":"urn:ietf:params:jmap:error:stateMismatch","status":409}`. The routes remain pending,
and the JMAP method error still uses the short name `stateMismatch`. [Joining response contract](../../scr/205-joining-state-mismatch-response.md)

The listener serves [`Invite/set` and `Account/query`](#128-administration) for authorized
callers under the install scope.
[Enrolment contract](../../scr/070-invites-and-enrolment.md) · [HTTP routes and checks](../../crates/vault-core/src/http/joining.rs) ·
[Descriptor loading](../../crates/vault-core/src/callers/joining.rs) · [Enrolment HTTP tests](../../crates/vault-core/src/http/joining/tests.rs)

The screen designs:

| Way | Who | What the UI does |
|---|---|---|
| Invite | a new account | scans a QR code, makes the keys, shows 24 recovery words and has the member type them again. An invite is good for 24 hours and once |
| Device link | a member with a trusted device | the old device shows a QR code. The new one logs in with the password. The old one hands over the account key, encrypted |
| Recovery | a member without a device | the member types the 24 words and sets a new password. The words are BIP-39, English list, no passphrase. Refuse an unknown word, another count or a wrong checksum at once |

An app must connect only if the server's key matches the pin in the invite. The install descriptor must also be signed
by the install key in the invite, and public mode shows a 6-digit code to compare. On a mismatch stop, with no "continue anyway". The plan is
that an administrator cannot reset a forgotten password; only the recovery words can.

## 7. Session, API, files and WebSocket

### 7.1 The Session object

```http
GET /.well-known/jmap HTTP/1.1
Authorization: DPoP example-access-token-1
DPoP: <proof>
```

The answer is `200`. This contract example includes capabilities that the test listener omits:

```json
{"capabilities":{
   "urn:ietf:params:jmap:core":{"maxSizeUpload":75497472,"maxConcurrentUpload":4,"maxSizeRequest":1048576,"maxConcurrentRequests":4,
     "maxCallsInRequest":16,"maxObjectsInGet":256,"maxObjectsInSet":256,"collationAlgorithms":[]},
   "urn:ietf:params:jmap:submission":{},
   "urn:ietf:params:jmap:websocket":{"url":"wss://vault.example.org/jmap/ws","supportsPush":true},
   "urn:x-inkfoldmail:crypto":{},
   "urn:x-inkfoldmail:admin":{}},
 "accounts":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"name":"alice","isPersonal":true,"isReadOnly":false,
   "accountCapabilities":{"urn:ietf:params:jmap:submission":{"maxDelayedSend":604800,"submissionExtensions":{}},
     "urn:x-inkfoldmail:crypto":{}}}},
 "primaryAccounts":{"urn:ietf:params:jmap:submission":"00010203-0405-0607-0809-0a0b0c0d0e0f",
   "urn:x-inkfoldmail:crypto":"00010203-0405-0607-0809-0a0b0c0d0e0f"},
 "username":"alice",
 "apiUrl":"https://vault.example.org/jmap",
 "downloadUrl":"https://vault.example.org/jmap/download/{accountId}/{blobId}/{type}/{name}",
 "uploadUrl":"https://vault.example.org/jmap/upload/{accountId}",
 "state":"_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI"}
```

| Member | Meaning |
|---|---|
| `capabilities` | what this server advertises. The example shows all five. The private test listener advertises `core`, `submission`, `crypto` and `admin` at top level. The member account advertises `submission` and `crypto`. Use the handler list in section 9 when integrating against this version. The limits are in 9, point 6 |
| `accounts` | exactly one: the caller's own. `name` and `username` are the login name |
| `accountCapabilities` | `maxDelayedSend` is the longest hold of a message, in seconds: 7 days. `submissionExtensions` is empty |
| `primaryAccounts` | the same account again |
| `apiUrl`, `downloadUrl`, `uploadUrl`, `url` | use these, and do not build your own |
| `state` | opaque. Every API answer repeats it as `sessionState`. If it differs, read the Session again |

Ignore members that you do not know in the Session. There is no `eventSourceUrl`.

### 7.2 The API call

```http
POST /jmap HTTP/1.1
Authorization: DPoP example-access-token-1
DPoP: <proof>
Content-Type: application/json
Content-Length: 29

{"using":[],"methodCalls":[]}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
DPoP-Nonce: example-nonce-2

{"methodResponses":[],"sessionState":"_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI"}
```

The body has exactly `using` and `methodCalls`. A call is `[name, arguments, call id]`, and so is its answer. A whole request with one call:

```json
{"using":["urn:ietf:params:jmap:core","urn:x-inkfoldmail:crypto"],
 "methodCalls":[["EncryptedEmail/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["e7Q","e9"],
   "properties":["blobId","pkesk","envelope","routing","edgeSig","sealEpoch","mailboxIds","keywords","receivedHour","sizeBucket","threadHint"]},"c0"]]}
```

- `using` lists the capabilities required by the calls. `EmailSubmission/*` uses `urn:ietf:params:jmap:submission`,
  `PushSubscription/*` uses `urn:ietf:params:jmap:core`, and the other account-scoped methods use `urn:x-inkfoldmail:crypto`.
  [`Invite/set` and `Account/query`](#128-administration) are install-scoped. Send `urn:x-inkfoldmail:admin` in `using` and `accountId: "install"`
  in their arguments. A method called without its required capability returns `unknownMethod`.
- Calls run in order. **A refused call does not stop the next one.** So a request can be half done.
- `createdIds` and references to earlier results (`#ids`, `#k1`) are refused. Send a second request instead.
- When the answers so far are above 7,339,008 bytes, later calls get `requestTooLarge` and do not run. Send them in a new request. A call that gets `requestTooLarge` as the first call of its request is itself too large: make it smaller.

### 7.3 Upload

The body is ciphertext. Encrypt it into a file first and hash it, because the proof's `bh` covers the whole body.

```http
POST /jmap/upload/00010203-0405-0607-0809-0a0b0c0d0e0f HTTP/1.1
Host: vault.example.org
Authorization: DPoP example-access-token-1
DPoP: <a proof with the bh of the file>
Content-Type: application/octet-stream
Content-Length: 75497472
Expect: 100-continue
```

The answer is `200`:

```json
{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","blobId":"b9f00102030405060708090a0b0c0d0e","type":"application/octet-stream","size":75497472}
```

- **Send `Expect: 100-continue` and wait for the `100`** before the body. Without the wait you send the whole file only to hear a refusal,
  such as an old nonce. Do not wait without end: after a timeout you may send.
- **The access token must live to the last byte.** The largest upload needs about 0.67 Mbit/s for 15 minutes. Refresh just before.
- Errors: `400` `limit` `maxSizeUpload` (above 72 MiB), `429` `limit` `maxConcurrentUpload` (a fifth at once, all devices of the account
  together), `403` `overQuota`, `403` `forbidden` (not your account), `503` `serverUnavailable`. The limits are **Built**, the statuses Fixed.
- An upload counts against the quota and expires if nothing uses it. When it expires is **Open**, so use it at once. There is no way to
  read it back.
- If the answer is lost, upload again. The first copy counts against the quota until it expires.

### 7.4 Download

`{type}` is always `application%2Foctet-stream` and `{name}` always `blob`. Send `%2F` as it stands; some libraries turn it into `/`, which
is `404`.

```http
GET /jmap/download/00010203-0405-0607-0809-0a0b0c0d0e0f/b9f00102030405060708090a0b0c0d0e/application%2Foctet-stream/blob HTTP/1.1
Authorization: DPoP example-access-token-1
DPoP: <proof>
```

```http
HTTP/1.1 200 OK
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="blob"
Content-Length: <length>
DPoP-Nonce: example-nonce-2

<the encrypted body>
```

Only the body of a stored message can be downloaded. Everything else is `404` `notFound`: an unknown id, a malformed one, an upload, a
message waiting to be sent. Another account in the path is `403` `forbidden`. `Range` is ignored. Cache files yourself; HTTP caches must not.

### 7.5 The WebSocket

The contract below is pending on the test listener. Poll `Mailbox/changes` and `EncryptedEmail/changes` over `POST /jmap` for updates.

It tells the client that something changed, and nothing else. Mail is always read over HTTPS.

```http
GET /jmap/ws HTTP/1.1
Authorization: DPoP example-access-token-1
DPoP: <a proof with htu https://vault.example.org/jmap/ws>
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: <24 characters>
Sec-WebSocket-Protocol: jmap
```

```http
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: <the answer to the key>
Sec-WebSocket-Protocol: jmap
DPoP-Nonce: example-nonce-2
```

A wrong handshake is `400` `notRequest`. If the version is missing or not `13`, that answer has `Sec-WebSocket-Version: 13`.

The client may send two messages. `dataTypes` is required; `null` asks for both types. Send an enable after every connect, also after a
reconnect. Until then the vault sends nothing.

```json
{"@type":"WebSocketPushEnable","dataTypes":["Mailbox","EncryptedEmail"]}
```

```json
{"@type":"WebSocketPushDisable"}
```

The vault answers an enable at once with the current states, and sends this again after each change. Where a state differs from yours, call
`/changes` (10.5):

```json
{"@type":"StateChange","changed":{"00010203-0405-0607-0809-0a0b0c0d0e0f":{"Mailbox":"s91","EncryptedEmail":"s4K2"}}}
```

`changed` has your account and one or both of the two types. A type that is missing says nothing about it.

| Close code | Why | What the client does |
|---|---|---|
| 1008 | the access token ended (at most 15 minutes), a login or logout, a second socket of this device, the device was revoked, the account is not active | **Hold one socket for each device, shared by all windows.** If you opened a second one yourself, do not reconnect the first. Otherwise refresh if needed and connect again. The handshake then says what is wrong. If your library hides that answer, send `GET /.well-known/jmap`: it gets the same refusal |
| 1009 | a message above 4,096 bytes | a bug in the client |
| 1007 | text that is not valid UTF-8 | a bug in the client |
| 1003 | a binary message, or any other text. API calls do not go over the socket | a bug in the client |

If the connection breaks without one of these codes, connect again with a growing wait. **Open:** how often either side sends a ping. Until
then also call `/changes` when the app comes to the front and when the network returns.

## 8. Errors

There are three levels: the whole HTTP request, one method call, and one entry of a `/set`. **Treat an error name that you do not know as
`serverFail`.**

### 8.1 The body of an HTTP refusal

`Content-Type: application/problem+json`, with `type`, `status` and, for `limit` only, `limit`. A `401`, a `405` and a refusal by the HTTP
library (`400`, `431`) have **no body**.

```json
{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxCallsInRequest"}
```

In HTTP refusals the names carry a prefix. Four have `urn:x-inkfoldmail:error:`: `deviceRevoked`, `accountSuspended`, `loginFailed` and
`passwordLoginNeeded`. All others have `urn:ietf:params:jmap:error:`. This page leaves the prefix out in text. Method and set errors
have no prefix.

### 8.2 `401`: read `WWW-Authenticate`

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: DPoP error="use_dpop_nonce", algs="EdDSA"
DPoP-Nonce: example-nonce-1
Cache-Control: no-store
X-Content-Type-Options: nosniff
Date: Tue, 29 Dec 2026 00:00:00 GMT
Content-Length: 0
```

| Value | Meaning | What the client does |
|---|---|---|
| `DPoP algs="EdDSA"` | no usable `Authorization` field | sends the token |
| `DPoP error="invalid_token", algs="EdDSA"` | the token is unknown, ended or expired | refreshes once, then follows 6.2, steps 6 and 7 |
| `DPoP error="invalid_dpop_proof", algs="EdDSA"` | the proof is wrong, or the clock is | sets its clock offset from `Date`, tries **once** more with a new proof, then reports a fault. **On a repeat after a lost answer this does not show that the first request did nothing:** the same bytes carry a used proof. For `POST /jmap` follow 8.7 before you sign a new one |
| `DPoP error="use_dpop_nonce", algs="EdDSA"` | the nonce is missing or old. Normal | takes `DPoP-Nonce` and sends again with a new proof. A second one in a row: wait 5 s, then double the wait, up to 120 s |

### 8.3 `403`: tell the person

| Name | Meaning | What the UI does |
|---|---|---|
| `deviceRevoked` | the server revoked this device | section 13, rule 6. **Keep the keys** |
| `accountSuspended` | the account is suspended | say so. Keep tokens and local data; a suspension ends no token |
| `forbidden` | the account is not active for another reason, or the account in the path is not the caller's | say "this account is not active". For a wrong path: a bug in the client |
| `passwordLoginNeeded` | a new password needs a token from a login | ask for the password, log in, repeat |
| `loginFailed` | the login did not finish | 6.1 |
| `overQuota` | an upload does not fit | show the storage used |

### 8.4 The other statuses

| Status and name | Meaning | What the client does |
|---|---|---|
| `400` `notJSON`, `notRequest`, `unknownCapability` | the request has the wrong form | a bug; report it. `unknownCapability`: read the Session again |
| `400` `limit` | `limit` names it: `maxSizeRequest`, `maxCallsInRequest` or `maxSizeUpload` | send less |
| `404` `notFound` | no such path or file | for a file: it is gone; call `/changes` |
| `405`, no body, with `Allow` | wrong HTTP method, `HEAD` included | a bug |
| `429` `limit` | `maxConcurrentRequests` or `maxConcurrentUpload` | wait and try again with a growing wait. The limit counts all devices of the account |
| `429` `rateLimit` | too many starts of a login or a password change, or too many refreshes | wait as long as `Retry-After` says (6.1, 6.2, 6.4) |
| `500` `serverFail` | a fault of the server. **It does not say whether anything changed** | say so, try later. After `POST /jmap` with a `/set`: 8.7 first |
| `503` `serverUnavailable` | starting, busy or full | try again later, with a growing wait and a new proof |

### 8.5 Errors of one call

The status is `200`, and the entry in `methodResponses` is an `error`. The other calls still run.

```json
{"methodResponses":[["error",{"type":"forbidden"},"c0"]],"sessionState":"_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI"}
```

| Name | Meaning | What the client does |
|---|---|---|
| `unknownMethod` | this version does not have it, or `using` lacks its capability | hide the feature |
| `invalidArguments` | an unknown or missing member, a wrong type, a value outside its limits. **The whole call fails** | a bug; report it |
| `forbidden` | not your account, or your role is too low | hide the action |
| `requestTooLarge` | more than 256 entries, too large an answer, or too much before it in this request | halve the list, or send it alone |
| `stateMismatch` | something changed in the meantime. Nothing was written | read the changes, then decide anew |
| `cannotCalculateChanges` | the server cannot count from this state | load the list again (10.5) |
| `rateLimit` | too many key lookups | wait |
| `serverFail`, `serverUnavailable` | a fault; busy or full | try later |

### 8.6 Errors of one entry of a `/set`

They stand in `notCreated`, `notUpdated` and `notDestroyed`. One entry gets one error, the first that holds. Each method lists its own below.

| Name | Meaning |
|---|---|
| `notFound` | no such object in this account |
| `forbidden` | not allowed |
| `willDestroy` | the same call destroys it, so the update was not done |
| `invalidProperties` | `properties` names the wrong member |
| `overQuota` | too many of them |
| `alreadyExists` | the server has this id already; it stands in `existingId` |
| `mailboxHasChild`, `mailboxHasEmail`, `cannotUnsend`, `blobNotFound` | see the method |

`tooLarge` is reserved. Nobody sends it in version 1.

### 8.7 No answer, or `500`, to `POST /jmap`

**No answer means "not known", not "failed".** The same holds for a closed connection and for a `500`. The calls may have run, all or some of
them, and the first request may still be running. Read the changes first, then repeat only what is still missing. Do not let an HTTP library
repeat the request by itself.

- **Safe to repeat,** each time with a new proof:
  - a request that only reads;
  - the `create` of a submission with the same `id`;
  - `Key/set` with the same `ifUnchanged`: if the first one ran, the answer is `stateMismatch` and nothing is written. Read with `Key/get`;
  - a patch that sets a value: nothing is made twice. Without `ifInState` it can still overwrite a later change of another device.
- **Not safe:** a `create` in `Mailbox/set` without `ifInState`. It can make a second mailbox.

| Method | Why not simply repeat | What the client does |
|---|---|---|
| `Mailbox/set` | without `ifInState`, a second `create` can make a second mailbox, and a second patch can overwrite the change of another device | calls `/changes`, reads what changed, and sends only what is still missing |
| `EncryptedEmail/set` | without `ifInState`, a second patch can overwrite the change of another device | the same |
| `EmailSubmission/set` | a `create` is safe to repeat **with the same `id`**: if the first one ran, the answer is `alreadyExists`; if not, this one makes the submission. Nothing is sent twice. A new `id` is a second message. A cancel is safe to repeat too | repeats the same call, unchanged. After `alreadyExists` it reads the state with `/get` (11.2). `notFound` from `/get` is no reason for a new `id` |
| any other `/set` | it has no `state` | reads the objects with `/get`, then decides |

**Send `ifInState` with every `Mailbox/set` and `EncryptedEmail/set`,** the only two that have it. If the first try did change something, a
repeat with the same `ifInState` gets `stateMismatch` and writes nothing. So put at most one call of each of the two in a request, and take
the `newState` of its answer for the next one. New mail changes the state of `EncryptedEmail` too, so a `stateMismatch` there is normal: call
`/changes` and send again what is still wanted. `Key/set` has `ifUnchanged` for this (12.2).

## 9. Rules for all methods

1. **`/get`** takes `accountId`, `ids` (at most 256; `null` for all where the method allows it) and `properties`. It answers with `list` and
   `notFound`. **Always send `properties`,** so that a member added later never reaches an old client. `id` always comes with it. A
   member without a value is `null`.
2. **`/set`** takes `accountId` and some of `create`, `update`, `destroy`: together at most 256 entries. A key in `create` is a name of your
   own, such as `k1`: 1 to 255 of `A-Z a-z 0-9 - _`. The answer always has all its maps, empty where nothing happened. A value in `updated` is always `null`. `created` gives
   the `id` and what the server set.
3. **A patch** in `update` has a whole member (`"sort":9`) or one entry of a map (`"keywords/$seen":true`). For an entry, `true` sets
   and `null` removes. Each method lists its keys.
4. **Entries succeed or fail one by one.** Creates run first, then updates, then destroys. Always read the `not…` maps.
5. Only `Mailbox` and `EncryptedEmail` have a `state`, `ifInState` and `/changes`. With `ifInState`, nothing is written if the state is
   another one: `stateMismatch`.
6. **Limits:**

| What | Limit |
|---|---|
| A request to `/jmap` | **1,048,576 bytes**. Larger is `400` `limit`. The body of a message goes by upload and never inside JSON |
| A request to `/auth/*` | 4,096 bytes. Larger is `400` `notRequest` |
| Calls in a request; requests at once; uploads at once | 16; 4; 4 |
| Entries in a `/get` or `/set` | 256 |
| Ids in one answer of `/changes` | 4,096 |
| An upload | 75,497,472 bytes (72 MiB) |
| Mailboxes; aliases; non-revoked devices | 256; 256; 16 |
| A name or a label, encrypted | 1,024 bytes |
| Messages sent, for an account | 300 a day and 30 a minute. An administrator can raise the daily number, to 2,000 at most |
| Recipients of a message | 100. Count your own copy (11.4) |
| Messages that wait to be sent | 2,000 |

The private test listener serves these methods for the caller's own account:

- `Mailbox/get`, `Mailbox/set`, `Mailbox/changes`
- `EncryptedEmail/get`, `EncryptedEmail/set`, `EncryptedEmail/query`, `EncryptedEmail/changes`
- `Thread/get`, `Quota/get`, `EmailSubmission/get`, `EmailSubmission/set`
- `Key/get`, `Device/get` and `Device/set` with the crypto capability, on the caller's own account

For installation administration it also serves [`Invite/set` and `Account/query`](#128-administration)
with the admin capability and `accountId: "install"`. An authorized own-account call to an unserved method returns `unknownMethod`.
`Key/set` and `Device/revoke` have test-only dispatcher implementations in the local Train 30 staging.
The private TLS listener returns `unknownMethod` for an authorized own-account call to either method.
[Startup wiring](../../crates/vault-core/src/clients.rs) · [Method dispatch](../../crates/vault-core/src/methods.rs)

## 10. Reading mail

### 10.1 Mailboxes

| Member | Type | Client sets | Null | Meaning |
|---|---|---|---|---|
| `id` | mailbox id | no | no | |
| `role` | text | at create only | yes, default | `inbox`, `junk`, `sent`, `drafts`, `trash`, `archive`, each at most once |
| `encName` | bytes, 1 to 1,024 | create (required), update | no | the encrypted name. **Open: no key format yet** |
| `parentId` | mailbox id | create, update | yes, default | no circles |
| `sort` | integer, 0 to 2^31 − 1 | create, update | no, default 0 | lower comes first; equal ones by `id` |

**`Mailbox/get`**: `ids` may be `null`. All mailboxes fit in one call.

```json
["Mailbox/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["role","encName","parentId","sort"]},"c0"]
```

```json
["Mailbox/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","state":"s2","list":[
  {"id":"m1","role":"inbox","encName":"AQID","parentId":null,"sort":0},
  {"id":"m2","role":"junk","encName":"BAUG","parentId":null,"sort":1}],"notFound":[]},"c0"]
```

**`Mailbox/changes`**: `sinceState`, `maxChanges` (optional, from 1). See 10.5.

```json
["Mailbox/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","sinceState":"s0"},"c1"]
```

```json
["Mailbox/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s0","newState":"s2","hasMoreChanges":false,"created":["m1","m2"],"updated":[],"destroyed":[]},"c1"]
```

**`Mailbox/set`**: `ifInState` (optional), `create`, `update`, `destroy`. Patch keys: `encName`, `parentId`, `sort`.

```json
["Mailbox/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ifInState":"s2","create":{"k1":{"role":"sent","encName":"BwgJ","sort":2}},"update":{"m2":{"sort":9}},"destroy":["m1"]},"c2"]
```

```json
["Mailbox/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s2","newState":"s4","created":{"k1":{"id":"m3","parentId":null}},"notCreated":{},
  "updated":{"m2":null},"notUpdated":{},"destroyed":[],"notDestroyed":{"m1":{"type":"forbidden"}}},"c2"]
```

| For | Errors, in this order |
|---|---|
| create | `overQuota` (256 exist), `invalidProperties` `role` (taken), `invalidProperties` `parentId` (does not exist) |
| update | `notFound`, `willDestroy`, `invalidProperties` `parentId` (does not exist, or makes a circle) |
| destroy | `notFound`, `forbidden` (`inbox` and `junk`), `mailboxHasChild`, `mailboxHasEmail` |

- Only an empty mailbox can be deleted. Move its messages out first, 256 at a time.
- A child of a new mailbox takes two requests, because you need the parent's id.
- There are no message counts. For the unread number, ask `EncryptedEmail/query` as in 10.3.

### 10.2 Messages

| Member | Type | Client sets | Null | Meaning |
|---|---|---|---|---|
| `id` | email id | no | no | |
| `blobId` | blob id | no | no | the encrypted body, to download |
| `pkesk` | bytes | no | no | the encrypted key of the body. Put it in front of the body to decrypt it |
| `envelope` | bytes | no | no | encrypted headers: from, to, cc, subject, date, a snippet, file names, authentication and spam results. **Open:** the exact layout. With `pkesk` at most 1,048,576 bytes |
| `routing` | bytes 39 | no | no | the edge's delivery record. Needed to open the envelope. **Use these bytes as they come;** never build them yourself |
| `edgeSig` | bytes 64 | no | no | the edge's seal over all of it, the body too |
| `sealEpoch` | integer | no | no | which edge key made the seal |
| `mailboxIds` | map: mailbox id → `true` | update | no | at least one |
| `keywords` | map: keyword → `true` | update | no | only `$seen`, `$flagged`, `$answered`, `$forwarded`, `$draft`. For a label use a mailbox, whose name is encrypted |
| `receivedHour` | integer | no | no | whole **hours** since 1970, UTC. There is no more exact time of arrival |
| `sizeBucket` | integer, 0 to 7 | no | no | rough size: 4, 16, 64, 256 KiB, 1, 4, 16, 64 MiB |
| `threadHint` | bytes 32 | update | yes | groups a conversation (10.6) |

**`EncryptedEmail/get`**: `ids` is required, not `null`. The call is in 7.2. The answer (`e9` is a message that does not exist):

```json
["EncryptedEmail/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","state":"s4K2","list":[{"id":"e7Q","blobId":"b9f00102030405060708090a0b0c0d0e","pkesk":"wcFM","envelope":"VkUB",
  "routing":"AQABAgMEBQYHCAkKCwwNDg8AAAeKIALi_LSZE8oCrTOf_QyyEpri",
  "edgeSig":"GlvssnGiaIQ0aPMrDr4u7pSm_qbwuIMuHQPHhFThF2JVwpLO9kuyzHNljQobdxlQbm98BvsaAmYQE7yy-eWp9A","sealEpoch":1,
  "mailboxIds":{"m1":true},"keywords":{"$seen":true},"receivedHour":494112,"sizeBucket":2,"threadHint":null}],"notFound":["e9"]},"c0"]
```

If more than one message is asked for and the whole answer of the call would be above 8,388,608 bytes, the call is `requestTooLarge`. Halve the list.
One message always passes this limit.

### 10.3 The message list and paging

**`EncryptedEmail/query`** can filter and sort by this and nothing else. **Search by sender, subject or text happens in the client**, over
what it has opened.

| Argument | Rule |
|---|---|
| `filter` | optional. One object; all its members must hold: `inMailbox`, `hasKeyword`, `notKeyword`, `afterHour` (from this hour on), `beforeHour` (before this hour) |
| `sort` | optional. `[{"property":"receivedHour","isAscending":false}]` is the default: newest first. Both members are required. `true` is oldest first |
| `position` | optional, from 0. Where the page starts |
| `limit` | optional, at most 256, which is the default |
| `calculateTotal` | optional. With `true` the answer has `total` |

The unread number of a mailbox:

```json
["EncryptedEmail/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","filter":{"inMailbox":"m1","notKeyword":"$seen"},"limit":0,"calculateTotal":true},"c0"]
```

```json
["EncryptedEmail/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","queryState":"s4K2","canCalculateChanges":false,"position":0,"ids":[],"total":17},"c0"]
```

**Paging:** ask with `position` 0, then 256, 512 and so on, and read each page's ids with `/get`. If `queryState` differs between two pages,
start again at 0. The answer has `limit` when the server used 256 because yours was missing or larger. Within one hour the order is not the
order of arrival.

### 10.4 Move, mark, delete

**`EncryptedEmail/set`**: `ifInState` (optional), `update`, `destroy`. Patch keys: `mailboxIds/<id>`, `keywords/<keyword>`, `threadHint`. The
maps cannot be written whole, so two devices do not undo each other's flags.

```json
["EncryptedEmail/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","update":{"e7Q":{"keywords/$flagged":true,"mailboxIds/m1":null,"mailboxIds/m3":true}},"destroy":["e8","e9"]},"c0"]
```

```json
["EncryptedEmail/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s4K2","newState":"s4K3","updated":{"e7Q":null},"notUpdated":{},"destroyed":[],"notDestroyed":{"e8":{"type":"forbidden"},"e9":{"type":"notFound"}}},"c0"]
```

| For | Errors, in this order |
|---|---|
| update | `notFound`, `willDestroy`, `invalidProperties` `mailboxIds` (does not exist, or none would be left) |
| destroy | `notFound`, `forbidden` for **every** message |

**There is no permanent delete yet** (Open). Offer "Move to Trash", which is an update, and no "Delete for good".

### 10.5 Staying up to date

Keep one state for `Mailbox` and one for `EncryptedEmail`. **The first one:** for `Mailbox`, the `state` of the `Mailbox/get` that loaded the
whole list. For `EncryptedEmail`, the `queryState` of the pages that you loaded, or start `/changes` at `s0`. After that, `/changes` moves
your state. **Do not store the `state` of a later `/get` or `/query`:** another device's change may lie before it, and you would never hear of
it. Of a `/set`, take `newState` only if its `oldState` is the state that you have; otherwise call `/changes`.

```json
["EncryptedEmail/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","sinceState":"s4K0","maxChanges":100},"c0"]
```

```json
["EncryptedEmail/changes",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","oldState":"s4K0","newState":"s4K2","hasMoreChanges":false,"created":[],"updated":["e7Q"],"destroyed":["e9"]},"c0"]
```

(This shows the form. Until permanent delete exists, `destroyed` stays empty for messages.)

1. Call `/changes` with your state: at start, after each `StateChange` that differs, and after a new connection.
2. Read `created` and `updated` with `/get`, at most 256 ids at a time. Remove `destroyed`. An id that is `notFound` was destroyed later; a
   later page says so.
3. Store `newState` once you have applied the page.
4. Repeat while `hasMoreChanges` is true, **also when a page is empty**.
5. On `cannotCalculateChanges` load the list again: from `s0`, which gives everything, or with `/query`. Keep what exists only on this device:
   drafts, unsent messages and your copies of sent mail.

### 10.6 Conversations

The client works out `threadHint` from a message that it has opened, and writes it with `EncryptedEmail/set`. The vault only groups equal
hints. **How the hint is computed is not final** (Open). A message without one is a conversation of its own.

| Member | Type | Meaning |
|---|---|---|
| `id` | the `threadHint`, 43 characters | |
| `emailIds` | list of email ids | oldest first; at most the newest 1,024 |

**`Thread/get`**: `ids` is required, not `null`. It has no state: ask again when `EncryptedEmail/changes` shows something. A hint that no
message has is in `notFound`.

```json
["Thread/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g"]},"c0"]
```

```json
["Thread/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"ieN0b0QleQQv2NkzttKr_kLpO5oWaR20jDz9oNO7g5g","emailIds":["e7Q","e7S"]}],"notFound":[]},"c0"]
```

The hint is not signed. Once a message is open, compute the hint yourself, and do not show the message in a conversation whose hint does not
match.

### 10.7 What to show before a message is checked

The seal covers the whole body, so **it cannot be checked in the message list**. Until then anybody who knows the account's public key, the
vault included, could have made the envelope.

| Stage | The client does | It may show |
|---|---|---|
| 1. In the list | reads `routing` and checks that it names its own account and the same hour and size as `receivedHour` and `sizeBucket`. Opens the envelope | sender, subject, date and snippet, as claims, with a sign that the message is not checked yet. No "verified" mark and no SPF, DKIM or DMARC result |
| 2. The body is downloaded | checks `edgeSig` with the edge key that it has **pinned**, never with one that only the vault names. **Open:** how it gets that key | nothing of the body yet |
| 3. The seal is good | opens the body and compares its hash with the one in the envelope (**Open:** what exactly the hash covers) | the message, and the authentication results as the edge's statement |
| Any check fails | keeps the message. Does not delete, move or answer it by itself | "This message failed its check", and no content |

- **In stage 1 nothing is done with a field:** no reply address, no contact, no filter or automatic move, no link. Any of them may be forged.
- A spam result in an unchecked envelope may add a warning and never remove one.
- `date` is the sender's and can be false. Do not show it as the time of arrival.
- If the pinned record says that this edge key was compromised, the seal proves nothing. Show the opened message as "not verified", without
  authentication results, and keep the limits of stage 1.
- You may store the good result on the device, bound to the checked bytes, and mark the message in the list.
- Show two messages as one only if both passed stage 3 and `routing` **and** `edgeSig` are equal byte for byte.
- Load no remote content, because it tells the sender that the mail was read. Run no script from a mail, and show HTML only in a sandbox.

## 11. Sending

The test listener accepts and reads submissions. It queues or holds them in the vault. Outbound SMTP delivery from these
submissions awaits the sender startup join. [T25c4](../../plan/tasks/T25.md)

### 11.1 The steps

1. Read the submission key, just before you encrypt. Check its signature with the pinned edge key, and its dates. If it is `null` or out of
   date, keep the message on the device and say so.
   The signed record format is defined by [SCR-149](../../scr/149-the-signed-record-of-a-submission-key.md) for disposable test keys. Client edge-key provisioning remains open.

   ```json
   ["Key/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["submissionKey"]},"c0"]
   ```

   ```json
   ["Key/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"singleton","submissionKey":"AQID"}],"notFound":[]},"c0"]
   ```

2. Make a random id of 16 bytes. Build the message, sign it and encrypt it to that key. **Open: the bytes of this sealed message.** Planned:
   the signature goes inside, and the message has no `Bcc` field.
3. Upload the sealed bytes (7.3).
4. Create the submission.
5. Keep your own copy at least until the state is final.

### 11.2 The submission

| Member | Type | Client sets | Null | Meaning |
|---|---|---|---|---|
| `id` | 32 hexadecimal digits | create, required | no | **chosen by the client**; the same id stands inside the sealed message |
| `blobId` | blob id | create, required | – | the upload. Never returned |
| `keyId` | bytes 32 | create, required | – | SHA-256 of the submission public key. Never returned |
| `recipientCount` | integer, 1 to 100 | create, required | no | |
| `holdUntil` | integer, 0 or more | create | yes, default | whole seconds since 1970. A negative one is `invalidArguments`. For undo or a later send; at most 7 days ahead. `null` or a time already past means no hold. The vault's clock counts, so use the clock offset of 8.2 |
| `state` | text | update, to `canceled` only | no | see 11.3 |
| `failure` | text | no | yes | why it `failed`: `keyExpired`, `refused`, `undelivered` |
| `updated` | integer | no | no | when `state` last changed, in seconds |

**`EmailSubmission/set`**: `create` and `update`. The only patch is `{"state":"canceled"}`. There is no `destroy`.

```json
["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","create":{"k1":{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","blobId":"b9f00102030405060708090a0b0c0d0e",
  "keyId":"aHubLHClxmXOsn-yl2Hu2RaIZQhROP1uEsEzYtcR_0E","recipientCount":2,"holdUntil":1778803210}}},"c0"]
```

```json
["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","created":{"k1":{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","state":"held","failure":null,"updated":1778803200}},"notCreated":{},"updated":{},"notUpdated":{}},"c0"]
```

Undo, here too late:

```json
["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","update":{"d24d31ffb4ef5d15fba115260bc3c0e0":{"state":"canceled"}}},"c1"]
```

```json
["EmailSubmission/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","created":{},"notCreated":{},"updated":{},"notUpdated":{"d24d31ffb4ef5d15fba115260bc3c0e0":{"type":"cannotUnsend"}}},"c1"]
```

| Error, in this order | What the client does |
|---|---|
| create: `alreadyExists` | the server has this id. Read the state with `/get` and show that |
| create: `overQuota` | 2,000 messages wait already. Say so |
| create: `invalidProperties` `holdUntil` | more than 7 days ahead |
| create: `invalidProperties` `keyId` | read the key again, seal again **under the same id** |
| create: `blobNotFound` | seal and upload again, under the same id |
| update: `notFound` | no such submission |
| update: `cannotUnsend` | too late for undo. Do not send a new version in its place |

**If the answer to a create is lost,** send the same create again with the same `id`. It can never become two messages. To change anything
after a create that worked, cancel it and make a new id.

**`EmailSubmission/get`**: `ids` as a list, or `null` for the 256 that are not final and changed last. No signal comes when a state changes:
ask at start, and while a screen about sending is open.

```json
["EmailSubmission/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null,"properties":["recipientCount","holdUntil","state","failure","updated"]},"c0"]
```

```json
["EmailSubmission/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"d24d31ffb4ef5d15fba115260bc3c0e0","recipientCount":2,"holdUntil":1778803210,"state":"held","failure":null,"updated":1778803200}],"notFound":[]},"c0"]
```

### 11.3 States, and when to send again

| State | Show | Undo | Send again |
|---|---|---|---|
| `held` | waiting until `holdUntil` | yes | – |
| `queued` | waiting to go out | yes | – |
| `sending` | "being sent". If it stays: "we do not know yet whether it went out". **Never "not sent"** | no | **no** |
| `delivered` | sent | no | – |
| `failed`, `keyExpired` | not sent: it waited too long | – | yes, with a new id |
| `failed`, `refused` | not sent: the edge refused it | – | yes, with a new id |
| `failed`, `undelivered` | at least one recipient did not get it. The bounce mail says who | – | only to those recipients, with a new id, and only once the bounce passed stage 3 of 10.7 |
| `canceled` | canceled | – | yes, with a new id |

`sending` can last: the server sets it before the message leaves, and an answer from the edge can be lost. How such a message ends is
**Open**. Call the button "Undo" and promise no more than that.

### 11.4 Sent copies and drafts

The vault cannot store mail that a client encrypted yet. So:

- **Sent mail.** Add the member's own address to the recipients of the sending, not to the text of the message. The copy comes back like any
  mail. It takes one of the 100 recipients and counts against the quota. If the member is a recipient already, add nothing. If the copy
  cannot be delivered, the submission ends as `undelivered`.
- **Filing it.** Move it to `sent` and mark it read only after stage 3 of 10.7, and only if the sealed authentication result says that this
  account sent it. Never go by the `Message-ID`: every recipient knows it and could forge a "sent" mail. That result has no fixed form yet
  (**Open**), so for now the copy stays in the Inbox, unread. Bcc recipients are not in it; keep those on the device.
- **Drafts** live on this device only. Say so in the UI.
- **Import** of old mail: do not offer it. `EncryptedEmail/import` answers `unknownMethod`.

## 12. The other methods

None of these types has a `state`.

### 12.1 Quota

| Member | Type | Meaning |
|---|---|---|
| `id` | `singleton` | |
| `used`, `hardLimit` | integer | bytes charged, and the limit |

**`Quota/get`**: `ids` may be `null`.

```json
["Quota/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":null},"c0"]
```

```json
["Quota/get",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","list":[{"id":"singleton","used":67109478,"hardLimit":5368709120}],"notFound":[]},"c0"]
```

Call it "storage used". Say once that sizes are rounded up for privacy: a message just over 16 MiB counts as 64 MiB. Never show a sum of
message sizes beside it, because the two will not agree.

### 12.2 Keys

| Member | Type | Writable via `Key/set` | Null | Meaning |
|---|---|---|---|---|
| `id` | `singleton` | no | no | |
| `submissionKey` | bytes, up to 1,048,572 | no | yes | see 11.1 for the signed record defined by SCR-149 |
| `keyBundle` | bytes, 1 to 16,384 | yes | until the first | the account's public keys, signed by the client |
| `signedDeviceList` | bytes, 1 to 16,384 | yes | no | signed device list ([SCR-069](../../scr/069-device-list-bytes.md)) |
| `wrappedArks` | bytes 213 | no | no | the account recovery wrap |
| `wrappedOpenpgp` | bytes, 97 to 65,632 | yes, with a token from a login | no | the wrapped OpenPGP key |
| `wrappedMek` | bytes 126 | no | no | the wrapped metadata encryption key |
| `wrappedThreadHmac` | bytes 132 | no | no | the wrapped thread-hint key |
| `wrappedAik` | bytes 124 | no | no | the wrapped account identity key |

**`Key/get`**: `ids` may be `null`; the example is in 11.1. For enrolled accounts, each selected
wrap and `signedDeviceList` has a value. The response omits properties outside the selection.

The `Key/set` implementation is available to the test dispatcher. Private TLS still returns
`unknownMethod` for `Key/set` while T17e2 is pending.

**`Key/set` (contract example, pending listener wiring)** uses `update` with the id `singleton`, and `ifUnchanged`, which is required. The new value of a member is never
`null`. For each member that you write, and no other,
`ifUnchanged` has the SHA-256 (bytes 32) of the bytes that you read, or `null` if there were none. If another device was faster, the answer is
`stateMismatch` and nothing is written. If `ifUnchanged` does not name exactly the members that `update` sets, the whole call is refused
with `invalidArguments`, and nothing is written.

```json
["Key/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ifUnchanged":{"keyBundle":null},"update":{"singleton":{"keyBundle":"AQID"}}},"c0"]
```

```json
["Key/set",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","updated":{"singleton":null},"notUpdated":{}},"c0"]
```

Under the [SCR-081](../../scr/081-keys-devices-alias-labels.md) contract, the patch accepts
`keyBundle`, `signedDeviceList` and `wrappedOpenpgp`. Only `wrappedOpenpgp` requires a
login-origin token. A refresh-origin token gives `forbidden` for that field. Patches to `wrappedArks`,
`wrappedMek`, `wrappedThreadHmac` or `wrappedAik` always give `forbidden`, including after login.
After the `ifUnchanged` precondition, set errors are checked in order: `notFound`, `forbidden`,
then `invalidProperties` for a first `keyBundle` before the `inbox` and `junk` mailboxes exist.
The client verifies the cryptographic content. Refuse a device list with a lower version than the last one you saw. **Open:** the life of a key bundle; the plan is 90 days, and
to sign a new one, with a higher version, after 30. Until the cryptography is reviewed, sign with test keys only.

### 12.3 Devices

| Member | Type | Client sets | Null | Meaning |
|---|---|---|---|---|
| `id` | device id | no | no | |
| `encName` | bytes, 1 to 1,024 | update | yes | the encrypted name. **Open: no key format yet** |
| `created` | integer | no | no | seconds since 1970 |
| `revoked` | bool | by `Device/revoke` | no | the server's word, unsigned. Show it beside the signed device list, not in place of it |
| `cert` | bytes (DER) | no | yes | public mode only |

**`Device/get`** is implemented on the private test-install TLS listener with disposable data ([T47b4a](../../plan/status/T47b4a.md)).
Send `ids: null` for every device present in both account stores, including revoked devices. An explicit list may name up to 256 ids.
A complete method answer above 8,388,608 bytes returns `requestTooLarge` ([SCR-187](../../scr/187-device-get-test-install.md)).
Clients can request fewer properties or pass a subset of known ids.

**`Device/set`** is implemented on the private test-install TLS listener with disposable data ([T47b4b](../../plan/status/T47b4b.md)).
Send `update` with `encName` to rename a stored device. Set it to `null` to clear the name or omit it to leave the name as it is.
An id without a device row in the caller's account database returns `notFound`. The whole batch uses one transaction. After a `serverFail`, read the stored names again before retrying. [SCR-200](../../scr/200-device-set-test-install.md)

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

**`Device/revoke` (contract example, pending listener wiring)** takes `ids`, 1 to 16. Errors in `notRevoked` are `notFound` and
`forbidden` (no device would be left). The design applies the revocation immediately and then has the client sign a new device list
and send it with `Key/set`.

```json
["Device/revoke",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","ids":["dddab0c5fe1ec70989d926c1d6e988d2"]},"c2"]
```

```json
["Device/revoke",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","revoked":["dddab0c5fe1ec70989d926c1d6e988d2"],"notRevoked":{}},"c2"]
```

*Ask whether the device was stolen.* If so, a revocation is not enough, because a thief with the copied keys can sign a new list. Ask for the
recovery words and make a reset in the same step (the reset is Open). Without the words, say that the revocation depends on the server
being honest.

**`Device/renewCert`**: renews the certificate of the **calling** device for the same key. `forbidden` before day 60 and on the private network.

```json
["Device/renewCert",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f"},"c3"]
```

```json
["Device/renewCert",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","cert":"MIIB"},"c3"]
```

### 12.4 Push notifications

`PushSubscription/get` and `PushSubscription/set` have in-process handlers. The private test listener does not enable them.
[Push handler status](../../plan/status/T26c2b.md)

| Member | Type | Client sets | Meaning |
|---|---|---|---|
| `id` | device id | no | the calling device; one subscription for each |
| `handle` | bytes 32 | create, required | from the push relay. Never returned |

**`PushSubscription/set`**: `create` (one entry; it replaces the old one) and `destroy`, which may be left out;
error `notFound`. To replace, send `create` alone. **`PushSubscription/get`**: `ids` may be `null`. An empty list means "register again".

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

**The relay itself is Open.** The plan: the app gets its `handle` from a relay that the project runs, and a push only wakes the app. It says
"New message" and no more. Poll `/changes` over JMAP for test-install updates.

### 12.5 Aliases

| Member | Type | Client sets | Null | Meaning |
|---|---|---|---|---|
| `id` | bytes 32 | no | no | **changes over time.** Never store it |
| `state` | `active`, `killed` | update, to `killed` only | no | |
| `encLabel` | bytes, 1 to 1,024 | update | yes | the encrypted label. **Open: no key format yet** |

The vault cannot tell you the address of an alias. Put the address itself inside `encLabel`. An alias without a label can only be shown as
"unnamed". **`Alias/get`**: `ids` may be `null`. **`Alias/set`**: `update`; error `notFound`.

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

After `notFound` for a kill, read the list again, find the alias by its label and repeat. Never show `notFound` as switched off. Making an
alias, or switching one on again, is **Open**; until then an administrator makes them.

### 12.6 A recipient's key

**`KeyLookup/query`**: `address`, one for each call, 3 to 254 bytes. `keys` has 0 to 8 OpenPGP certificates. It will be built last. An empty
list can mean "none", "refused" or "no answer". A key found here is **not proven** to be the recipient's. The vault learns the address, so
look up only when the person asks for it. Too many calls: `rateLimit` for the call.

```json
["KeyLookup/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","address":"someone@example.org"},"c0"]
```

```json
["KeyLookup/query",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","address":"someone@example.org","keys":["xsBN"]},"c0"]
```

### 12.7 Methods that answer `unknownMethod`

`Key/set` and `Device/revoke` are unserved for authenticated own-account calls on the private test listener.
`EncryptedEmail/import` (11.4) and `Feedback/set` are also unserved. For "This is spam", move the message to the mailbox with the role `junk`.

```json
["EncryptedEmail/import",{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","emails":{}},"c0"]
```

```json
["error",{"type":"unknownMethod"},"c0"]
```

### 12.8 Administration

Private test installs serve `Invite/set` through the native authenticated JMAP listener. The Session
lists `urn:x-inkfoldmail:admin` at top level. Send that capability in `using` and the exact
`accountId: "install"`. The admin capability appears in every authenticated Session, while each
call still checks the caller’s role and device standing. Owners may invite any role and administrators
may invite members. Member callers receive `forbidden`. Send
optional `create` entries with `accountUuid`, `inviteKey`, `login`, `role`, `quotaBytes`,
`outboundPerDay` and `expiresIn` (1 to 86,400 seconds), or `destroy` with unused invite account IDs.
A created entry returns its account ID and expiry in Unix seconds. An invalid server clock gives
`serverFail`. This listener requires a native device access token and DPoP proof. A browser
cookie alone receives the HTTP 401 DPoP challenge. Issuing an invite and using it on a device are separate operations.
[Section 6.5](#65-adding-a-device) gives the live-edge requirement for the recipient.

Private test installs also serve `Account/query` with the same capability and install scope.
The optional `position` (default 0) and `limit` (1–256, default 256) page account IDs in UUID order.
The result contains `accountId`, `position`, `ids` and `total`. Owners and administrators
see the installation's account page and total. Members see their own ID at position 0 and an empty page at later
positions. Their total stays one. [T34d](../../plan/status/T34d.md)

`Account/get`, `Account/set`, `Account/offboard`, `Domain/*`, `Address/*`, `Device/revoke` for
other accounts, `AuditLog/query`, `OrgRecovery/*` and `Install/*` await their runtime joins.
The specification plans three roles:

| | Owner | Admin | Member |
|---|---|---|---|
| Accounts: suspend, quota, role, end | yes | yes, but cannot make owners or admins | sees own |
| Domains | yes | yes | sees |
| Addresses | yes | yes | own aliases |
| Invites | yes | members only | no |
| Revoke a device | yes | yes | own |
| Audit log | yes | yes | entries about self |
| Install settings | yes | sees | no |

No admin or owner can read a member's mail in the planned version 1. Offer no such screen.

## 13. The rules a UI must keep

1. **Nothing in a message list is verified.** Show it as a claim and do nothing with it (10.7), because the envelope can be forged until the
   seal is checked.
2. **A message that fails its check stays.** Do not delete, move or answer it, because the fault may be the server's.
3. **Never say "not sent" for `sending`,** and offer no "send again": it may have gone out, and the recipient would get it twice.
4. **No permanent delete.** Offer Trash, because the server refuses every destroy for now. Say what follows: deleting frees no storage, and a
   full quota stops incoming mail and sending until an administrator raises the limit.
5. When permanent delete comes, the UI must say that copies in backups last up to 35 days.
6. **On `deviceRevoked`, never delete keys.** The answer is not signed, and these may be the only keys to the mailbox:
   - Stop every call, close the WebSocket, forget the tokens. Do not try in a loop.
   - Keep the keys, local mail, drafts and unsent messages. Show "revoked by the server". Local mail stays readable, behind the device's lock.
   - Offer the ways back: a device link or recovery.
   - Delete keys only when the person at the device asks and confirms, after the warning "this may be your only copy". Never by a timer or a
     message from the server, a signed device list included: a thief with one device could otherwise wipe the others.
   - Do not promise a remote wipe. A thief keeps the device offline.
7. **Drafts are on this device only.** Say so, because losing the device loses them.
8. **A sent copy is filed only after its check** (11.4), because anybody can send mail that looks like yours.
9. **Quota:** write "storage used", rounded up for privacy (12.1), because the number is what is charged and not the size of the mail.
10. **Put no private text in the clear.** Names and labels go into `encName` and `encLabel` only, encrypted, because the server can read
    what is not.

## 14. What is open, and what to do meanwhile

| Open | What a UI can do now |
|---|---|
| Key and layout of `encName` and `encLabel` | Use any test bytes. **No real mailbox can be created before this is decided**, the Inbox included |
| The sealed message for sending; the layout of the submission key; the end of a message that stays `sending` | Build compose, undo and the state screens with bytes of no meaning. Do not send |
| Fields of the opened envelope, the form of the authentication result | Let the mock hand over plain fields. Keep "not checked" visible |
| How a client gets and pins the edge's key | Build the three stages of 10.7 against a test key |
| How `threadHint` is computed | Show each message as a conversation of its own, or use test hints |
| Permanent delete | Offer Trash |
| Stored sent copies, drafts and import | 11.4 |
| Completing enrolment, device link, recovery, reset | See 6.5 for the connected test-install enrolment path. Mock device link, recovery and reset |
| A place for the keys that open old mail on a new device | Nothing. A new device could not read old mail yet |
| The push relay | Poll `/changes` over JMAP while the app is open |
| Administration beyond `Invite/set` and `Account/query`, and making an alias | Use mocks for these screens |
| When an unused upload expires | Create the submission right after the upload |
| The largest message that can be sent, and what the client sees when the daily or minute limit is reached | Keep the size a setting. The largest encrypted message is 64 MiB, attachments included |
| How a device signs in after its certificate has run out (public mode) | Draw the screen only |
| The life of a key bundle and what the hash of the body covers | Use test bytes for these details |
| The web page: its login, session, WebSocket and certificate | Develop against a mock only (sections 2 and 16) |

## 15. What to build now

Use the private test listener for the routes and methods listed in sections 1 and 9, with an already enrolled test device.
Use mocks for the remaining flows and for screens that need unimplemented client integrations.

| Screen | Against a mock |
|---|---|
| Sign in on a known device, sign out, new password | The private test listener has these routes. The disposable real-daemon login test passed on both Linux musl architectures (6.1) |
| Token refresh and the proof, as a layer under everything | yes. Test the lost answer, the late answer and `deviceRevoked` first |
| Mailbox list, unread numbers, create, sort and delete folders | yes, with test names |
| Message list, paging, move, mark, Trash, live updates | yes |
| Reading a message, with the three stages | yes, with mocked fields and a test key |
| Conversations | yes, with test hints |
| Compose, undo, scheduled send, outbox with every state | yes, with a made-up sealed message |
| Storage used | yes |
| Devices: list, rename, revoke | Test listing with `Device/get` and renaming or clearing a name with `Device/set`. Mock revocation and recovery. |
| Aliases: list, label, switch off | yes, with test labels |
| "Revoked", "suspended", "server unavailable" and "failed its check" | yes. Build these early |
| Create or withdraw an invite | Use `Invite/set` on the test listener with an owner or administrator |
| Complete enrolment | Test only within the disposable private boundary in 6.5. The real-daemon test passed on both Linux musl architectures |
| Recovery, remaining administration, push set-up | drawings only |

Build the mock strict: it should refuse unknown members, a second use of a proof, a request above 1,048,576 bytes and more than 256 entries,
and now and then answer `use_dpop_nonce`. That shows early what the real server will refuse.

## 16. Each platform

The calls, the proof, the errors and the rules of section 13 are the same everywhere.

| | |
|---|---|
| **Decided** (the CEO, 2026-12-29) | In the CEO's words: "UI is for a browser and a native app for mac/windows/ios/android"; "no user needs to login using web app everytime the way we do for gmail or other email providers"; "UI will be on same server, however, the apps can be installed on other devices as well so not sure how that will work"; and, asked whether to stay signed in on the same browser or to log in each time: "stay signed in like gmail" |
| **The CTO's reading** of those words | The browser app is a page and not an extension. A browser on which a member has logged in stays signed in. On a shared computer the member can choose a session that forgets |
| **Proposed**, not in force | Everything else in this section about the page: [SCR-066](../../scr/066-browser-client.md) and [SCR-082](../../scr/082-web-login-and-public-access.md) |
| **Answered** by the CEO on 2026-12-29 (`docs/company/decisions.md`) | The first login on a browser takes the password and a confirmation from a trusted device; the password alone is not enough. *The CTO's reading of the CEO's first and third answers together:* for a member who has no such device, the twelve web words on paper take the place of that confirmation (16.0, "A member who has only a browser"). The first real install does not wait for the web page. Whether it waits for any of the native apps was not said |
| **Current server** | Private test-install HTTPS. Web, CLI and native client availability is outside this server status |

### 16.0 One server, a web page and installed apps

There is one server, the **vault**, at the member's home or office. It keeps the encrypted mail. The page and the apps are two ways to the same
mail, over the same calls. What one changes, the others see.

**An installed app** is on a phone or computer of the member. It keeps the member's key there, so it opens without a password each time. The server never has
that key. **The web page** comes from the vault at each visit. The first time in a browser something has to give it keys, and a little less than an app has:
it can read and send, and cannot manage devices or keys. After that the browser stays signed in, as one of the member's devices: it keeps those keys encrypted, and the server keeps a half
without which they do not open. On a shared computer the member chooses that nothing is kept.

| Step | What happens | State |
|---|---|---|
| **The first device** | The owner makes an invite. The member scans it in an app (or uses the command-line client). The app makes the account key and shows 24 recovery words. This cannot be done on the page | The app flow is planned. The private test listener requires a live single-edge connection. Disposable real-daemon enrolment passed on both Linux musl architectures (6.5) |
| **Another app** | An app that is already in shows a QR code. The new one scans it, the member types the password, and the first hands over the account key, encrypted. The server passes it on and cannot open it | **Open** (6.5) |
| **Signing in on an app again** | The password, on a device that the account lists | Server calls available over **Test HTTPS** (6.1) |
| **Switching the page on** | Off at first. The member switches it on in an app, after reading what it costs | **Proposed** |
| **A web login** | The first time in a browser: login name and password on the page. The page shows a picture. The member opens an app, chooses "Log in on the web" and scans it (on a computer: copies the text beside it into the app). The app hands the page its keys, and the mail opens | **Proposed.** That a confirmation is needed is answered (the CEO, 2026-12-29); password alone is not built |
| **The next visits** | The browser stays signed in, across reloads, tabs and restarts. A new login after a logout, after 30 days without a visit, after a new password or new reading keys (once a year), when an app device was revoked, or when the browser threw the data away | **Proposed** |
| **A shared computer** | At the first login the page asks: "Stay signed in on this browser" or "Shared or public computer: forget me". With the second nothing is kept: closing, logging out, a reload or 12 hours ends it | **Proposed** |
| **A lost computer with a signed-in browser** | In any app: Devices, revoke that browser. What is stored in it can then no longer be opened. Say the same for a computer that is sold or given away: logging out is not enough there | **Proposed** |
| **A lost phone or computer** | On another app: Devices, revoke. It works at once. If it was **stolen**, the member also needs the 24 words and gets new keys, and links the other apps again. If it was the only device: an app, the 24 words and a new password | Revoking: **Fixed** in the contract and pending on the listener (12.3). That it also revokes every browser, so that each has to be confirmed once more, and makes the web words void: **Proposed**. New keys and recovery: **Open** |
| **A page left open on a shared computer** | It logs itself out after 15 minutes without a key or mouse (a bad computer can stop that timer). If the page was closed, the server ends the session after 30 minutes, and in any case after 12 hours. Any app, and the page itself, shows the open sessions and can end them | **Proposed** |
| **A lost password** | An app and the 24 words. No administrator and no web page can set a new one | the rule: planned (6.5); the calls **Open** |
| **A member who has only a browser** | Makes the account once on a borrowed device with the app. There the member can make **twelve web words** on paper. The first login in a browser is then the password and those words. The borrowed device is needed again for a recovery and once a year for new keys | **Proposed** |

**Say it plainly in the UI:** an app keeps stored mail secret even from the person who runs the server. The page cannot: whoever controls the server can change
it and read the mail of a member who logs in with it, and in a browser that stays signed in each time the page is opened. The text to show is in SCR-082, part 5.

| | Browser | macOS | Windows | iOS | Android |
|---|---|---|---|---|---|
| Form | a page, from the vault, in a browser that stays signed in | app | app | app | app |
| Shared Rust crates | compiled, never run | compiled and tested on a development machine | **no build yet** | compiled, never run | **no build yet** |
| Access mode (section 3) | the public Internet, on a name of its own, without a device certificate | both planned | private network; public mode not studied | both planned | private network; public mode not studied |
| How it checks the server | a certificate for the name, from a public authority | the pin in the invite | the pin | the pin | the pin |
| First device, recovery words, reset | **no,** never | yes | yes | yes | yes |
| WebSocket | token and proof as subprotocols | header fields | header fields | header fields | header fields |
| Push while closed | later | relay, planned | **no plan yet** | relay, planned | **no plan yet** |

**On every app:** where the account key lies at rest is not decided, so use test keys only. The proof is signed in software: do not
promise hardware protection. The first thing to try with the platform's HTTP library: it sets `Authorization` and `DPoP` on the WebSocket too,
keeps `%2F` in a download address, shows `WWW-Authenticate`, and does **not** repeat a `POST` by itself (8.7).

### 16.1 The web page (proposed, not built)

Build the screens against the mock. SCR-066 and SCR-082 were accepted on 2026-12-29, but no card is released by that: do not build the login into anything real before its card is.

- **One origin.** The page and its calls are at one address, for example `https://mail.example.org`, and `htu` begins with it. There is no CORS and no cookie.
  The setup proposes `mail.<domain>`; the operator may choose another, so never write the name into the code. Until the server has its first certificate this
  address answers no browser at all: the connection just closes.
  Send `credentials: "omit"` and `redirect: "error"`. Load nothing from another host: no fonts, no scripts, no analytics.
- **Five files:** `/`, `/app.js`, `/app.css`, `/app.wasm` and `/icon.png`. No address has a `?`. No inline script and no `eval`: the content security policy forbids both.
- **The login: accepted as a design, not built.** The CEO answered on 2026-12-29 that the first time takes the password and a confirmation from a trusted device. *The CTO's reading of the CEO's first and third answers together:* for a member who has no such device, the twelve web words on paper take the place of that confirmation. Keep the picture in the mock only. `POST /web/login/start` with the login name, then `/web/login/finish`, then ask `/web/collect` every 2 s until the member has confirmed
  in the app. The answer that brings the tokens also has `deviceId`, the id of this browser or session: send it with each `/auth/refresh` (6.2), and keep it where the tokens
  are. Show the picture, the text to copy, and what to do with them. Keep the step that brings the keys apart from the rest of the login: another way may be added.
  Ask at each first login, with two buttons of the same size: "Stay signed in on this browser" (with "not in a private window" beside it) and "Shared or public computer: forget me". Try first whether the browser's
  store can be written; if not, offer only the second.
  `403` `loginFailed` never says why: write "The name or password is wrong, or web access is switched off". For `429` show the wait; a stranger can cause it, so add "The app still works".
- **No "forgot password?"** Say: "Use the app and your 24 recovery words". **Never ask for the 24 words on the page,** and write that under the login.
- **Two forms.** "Stay signed in" makes the browser one of the member's 16 devices; "forget me" makes a session. The rules are in SCR-082, 1.10, and SCR-066, point d.

  | | A remembered browser | A session that forgets |
  |---|---|---|
  | Stored | in IndexedDB: two keys that no script can read, the keys to the mail **encrypted**, the tokens, `deviceId`. **Never mail, subjects or a search index** | nothing at all |
  | When the page is opened | refresh; the answer also has `part`, the server's half; open the keys in memory. **Never store `part`** | the whole login |
  | Tabs | one login for all. Refresh and store the new pair under `navigator.locks`. A new tab asks the open ones for `part` first. One tab holds the WebSocket and tells the others | each tab logs in for itself, at most 4 |
  | Ends | **and its entry among the devices rests, for the next confirmed login:** logout, "end", 30 days without a visit, a new password, a suspension, a restore of the server. **And it is revoked:** a revocation in an app, an old refresh token that comes back, and all browsers at once when an app device is revoked, on a recovery or a reset, and when web access is switched off. Apps show resting entries apart, with the day last used | the same causes; 30 minutes without a refresh, 12 hours in all |
  | 15 minutes without a key or mouse | nothing | log out |
  | Before a reload | warn if something is unsaved | **always** ask |

- **The key of the proof** is a new Ed25519 key for each login, but a remembered browser keeps its key and its `deviceId` also after a logout and names the id
  as `browser` in the next `/web/login/finish`. If the answer has another `deviceId`, throw the key away and begin again with a new one. Not extractable (Chrome and Edge 137, Firefox 129, Safari 17 or later). No `localStorage`,
  `sessionStorage`, cookie, cache or service worker in either form. Open messages and drafts inside the page.
- **When a remembered browser is signed out,** a call gives `invalid_token` also after a refresh. Delete the keys to the mail and the tokens, tell the other tabs, and show "You were
  signed out in this browser" with the reasons that there can be. **When the store is simply gone** (Safari deletes it after seven days of use without a visit,
  a private window was closed, the member cleared it; it will happen) show the login and one line on why that happens.
- **Where am I signed in?** `GET /web/sessions` and `POST /web/end`, in the apps and on the page.
- **The end.** "Log out" in every view; delete the keys to the mail and the tokens, then load the page anew. In a session that forgets drop the keys on `pagehide` too. On a `pageshow`
  from the browser's cache load anew.
- **A lost answer means "not known"** (8.7). Chromium repeats a `POST` by itself after a dropped connection (seen in version 160); then
  `invalid_dpop_proof` does not show that the first one did nothing.
- **The WebSocket.** `new WebSocket(url, ["jmap", "dpop." + proof, "at." + token])`. Until it is built, ask `/changes` once a minute.
- **Uploads.** A browser cannot send `Expect`. Refresh the token and call `GET /.well-known/jmap` just before a large upload, so that the nonce is
  fresh. Give the whole body as a `Blob`.
- **Mail is hostile.** Show HTML only in an `<iframe sandbox="">`, without `allow-scripts` and `allow-same-origin`, with nothing loaded from outside.
  **Save an attachment, never open it in a tab:** a `blob:` address has the rights of the page. Say that a saved file stays on that computer.
- **Leave out** what the page may not do: devices, keys, aliases, a new password and administration. Point to the app.
- Search covers only the mail that the page has loaded since it was opened.

### 16.2 macOS

- Builds with today's tools. Public mode needs a P-256 key and a device certificate; its storage in the Secure Enclave or Keychain is a study that is not done.
- Register `inkfoldmail://`, and offer a field to paste the link, for a computer without a camera.

### 16.3 Windows

- **Missing:** a build of the shared crates, a choice of key store, any way to push. Nothing in the calls stands in the way.
- For test-install updates use `/changes` over JMAP. The WebSocket is planned. Register `inkfoldmail://` and offer a field to paste the link.

### 16.4 iOS

- The shared crates compile and have never run on a device. The key of the proof is Ed25519, which the Secure Enclave cannot hold.
- The app does not run in the background for long: call `/changes` whenever it comes to the front. The relay for push is Open (12.4).
- One store of tokens for the app and any extension of it: they are one device (6.2, step 1).

### 16.5 Android

- **Missing:** a build of the shared crates, a choice of key store, any way to push: the relay's planned request takes an Apple token only.
- As on iOS: `/changes` when the app comes to the front, and one store of tokens for all its processes.
