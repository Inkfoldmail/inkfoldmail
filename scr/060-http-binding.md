# SCR-060: The HTTP binding of the client API

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29**; checked by Opus 5.6 agents under the CEO's interim rule (decisions row of 2026-12-29), the Fable 5.2 read is owed; not reviewed by a cryptographer.
  `spec/SPEC.md` is not edited here. **Corrected on 2026-12-29, accepted by the CTO under the CEO's delegation,** after the reviews of cards T22b3 and T22d1: the texts of decision 5 that are marked *Corrected*, with their lines in decision 4, in the text for B5.7 and in the tests.
  **Corrected again on the same day, accepted by the CTO in the same way,** with card T18a2 (pull request 98): the name of a type in test 2 of T18b, and the place of the two refusals of the device in decision 3; and, found while SCR-065 was written, when a client may repeat a refresh (decision 5, "The client's half").
  **Corrected once more on the same day, accepted by the CTO in the same way,** after the check of pull request 101: the full list of when a refresh may be repeated, and the repeat of the kept token (decision 5); the names in the table "The request", a deferred method with a `#` argument (pull request 98) and `Transfer-Encoding` (row 11, pull request 99) in decision 3.
  **And after the review of pull request 99, accepted by the CTO in the same way:** the connection that is closed without an answer in row 16 (decision 3)
  **Corrected on 2026-12-30, accepted by the CTO under the CEO's delegation, 2026-12-30; not reviewed by a human cryptographer,** with card T18b2c (O-8): the place of the second look at the device in the order of the errors of one call (decision 3).
  **Amended by SCR-143** (the bound on the answers of a request: 7,339,008), accepted by the CTO under the CEO's delegation, 2026-12-31.
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO
- Spec sections changed: B4 (the row of `inkfold-jmap`) and Appendix B (the row HTTP); B5.6 ("Capabilities", "Errors", "Endpoints": added text; one phrase corrected); B5.7 ("OPAQUE", "Devices and tokens": added text);
  Appendix A (what of 8620, 8887 and 9449 is left out)
- Protected parts touched (B0.9): "JSON strictness and the error model (B5.6)", because decision 3 adds error names and gives each its level, and
  decision 9 closes a socket where RFC 8887 has an error object
- Invariants: none is changed. INV-4 holds for every endpoint of the table in decision 1: login and refresh are signed by the registered device key.
  The words "before routing" in the second column of INV-4 do not hold for login and refresh: the path is looked at, and the body read, before the proof.
  INV-5 is touched: at login and refresh a sender without a key reaches a JSON reader, within 4,096 bytes (decision 5).
  The calls of decision 6 need the exception that ADR-009 (proposed) asks for
- Human review needed: none beyond the CTO, under the CEO's delegation (`CLAUDE.md`, the SCR rule). Decision 5 extends the DPoP profile, which B6.9
  lists, so that review stays owed before real mail. **Not reviewed by a cryptographer**
- Sources: SCR-007 (part 1), 016, 027, 045, 048 and 053, all accepted; SCR-061 where the two touch; ADR-009, 017 and 020, all **proposed**; cards T18, T20, T21 and T22 with their
  handoffs; `door.rs`, `ports.rs`, `upload.rs`, `dpop.rs`, `opaque.rs`, `json.rs` and `error_name.rs` on `main` at `990460b`; RFC 6455, 6749, 7807, 8620, 8621, 8887 and 9110 in
  `vectors/third-party/jmap/`, of which the files are named here as `rfc9110.txt` and so on, with the line; RFC 9449 in `vectors/third-party/dpop/`

*Observed*: read in the named file. *Worked out*: a sum or a step of logic. *Computed*: by a throwaway Python script, not by our code. *Judgment*: an
opinion. *Recalled*: from memory, no text of it is in the repository.

## Summary

No text gives the vault's HTTP endpoints, and cards T18b, T20c, T22b to T22d and any client need them. This request removes that reason; T22b, T22d and T20c keep the open points named under "What still blocks the cards". This request fixes, for version 1: eleven
endpoints, the Session object, one order of refusals with an answer for each, the headers, the login calls with their proof, the life of the WebSocket,
and the hash of an upload. The arguments and results of the JMAP methods are SCR-061's.

**What a client author must know first.** Version 1 has no "name and password" screen for a new device. A password logs in only from a device that
the account already lists (ADR-017, point 2, proposed: "a password alone opens nothing", `adr/017`, line 44). A new device comes in by an invite, by a device link or by the
recovery words, and those endpoints are only named here (decision 6).

## The rulings of the CTO (2026-12-29)

Every option marked *(ruled)* below is accepted as it was recommended. These points were changed or added by the CTO after the independent check:

| Point | Ruling | Where |
|---|---|---|
| A late copy of an honest refresh | 120 s without a revocation, and the client keeps the older refresh token. A theft inside the 120 s is not reported: accepted | 5 |
| Access tokens at a login | A login ends every earlier one of the device | 5 |
| `maxSizeRequest` | 1,048,576 bytes, not the RFC's suggested 10,000,000 | 2 |
| Memory | One ceiling for the install, in two shares: twice the body before it is read, the answer's right before the work. One answer's share for each account | 2 |
| A new password while the last login's token lives | Stands in the text; no shorter time now | 5 |
| Order of the errors of one call | Size, door, number, arguments, state, handler | 3 |
| A *spent* token of an account that is not active | The device is revoked first; the account's state is answered only after that. A suspension ends no token | 5 |
| A finished password change | Ends every open login of the account, one that crosses it too; the tokens stay, but none made before it counts as one from a login any more | 5 |
| Late answers to a refresh | The client drops them: only the answer to its latest refresh counts | 5 |
| What the HTTP library answers itself, the version and `Host` | Rows 1a and 1b | 3 |
| `#` in a target; names of header fields | The library drops the `#`: accepted. Names compare without case, their order is free | rules 1 and 7 |
| Listeners | One, and so one base address, in version 1 | the rules |
| The HTTP server | `hyper` alone, in `vault-core`, for every path; `axum` leaves B4 | the spec text |
| 30 attempts an hour for each address | Not used for login and refresh, in either mode. SCR-062 carries the change of B5.7 | 5 |
| The 30 days of a refresh token | Count from its own making | 5 |
| Two client messages on the socket | Accepted | 9 |
| Names of set errors | SCR-061's, section 7. `tooLarge` is reserved and given by nobody in version 1 | 3 |

## The rules that hold everywhere

`https://vault.example.org` stands for the **base address**: the configured address of the listener in the form of SCR-045 (lower-case scheme and host,
no default port). Version 1 has one listener and so one base address. A client gets it from its invite or link, before it has a Session.

1. HTTP/1.1 over TLS (*judgment*, as T20 has it). Paths are compared byte for byte: `/jmap/` is not `/jmap`. The library drops a `#` and what follows it before the vault sees the target, so `/jmap#x` is `/jmap`. That is accepted: it has no effect, and SCR-045 cuts `htu` there too. **A target with a scheme or an authority, and `*`, are unknown paths (row 3).** For `/jmap/ws` this departs from RFC 6455, 4.2.1 (`rfc6455.txt:1143-1146`), which allows an absolute address in the handshake. Our client sends a path. The server never redirects, and a client follows no redirect.
2. A request with a `?` is refused. **The written list of SCR-045 (ruling 2) is empty.**
3. JSON goes in and out as `application/json`, under the strict rules of B5.6. The request's field value is exactly that text, without parameters.
4. An answer is `200` with a body (an upload too: RFC 8620, 6.1, names no status, so this is *judgment*), `204` without one, or `101`. Every other status is a refusal (decision 3).
5. Every answer that the vault itself writes carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Date`; row 1a of decision 3 is the library's. No answer is compressed.
6. No path, header field or body is logged. A refusal carries no text from the input (INV-7).
7. Names of header fields compare without case, and the order of fields is free, in requests and in answers. The status, the values of fields and the bodies are exact, as they are given here. The exceptions: `Upgrade` and `Connection` (decision 7), and `Expect`, whose value the library compares without case, as RFC 9110, 10.1.1, has it. That `Authorization` and `Content-Type` are compared exactly departs from RFC 9110, 11.1 and 8.3.1 (`rfc9110.txt:4865-4868`, `2984-2991`).

## The decisions

### 1. The endpoints

| Method and path | Purpose | Proof | Card |
|---|---|---|---|
| `GET /.well-known/jmap` | the Session object | token | T18b |
| `POST /jmap` | API requests | token | T18b |
| `POST /jmap/upload/{accountId}` | store a blob | token | T20c |
| `GET /jmap/download/{accountId}/{blobId}/{type}/{name}` | read a blob | token | T20c |
| `GET /jmap/ws` | the WebSocket | token | T20c |
| `POST /auth/login/start`, `POST /auth/login/finish` | OPAQUE login | device | T22d |
| `POST /auth/refresh` | a new pair of tokens | device | T22b |
| `POST /auth/logout` | end the tokens of this device | token | T22b |
| `POST /auth/password/start`, `POST /auth/password/finish` | a new password | token from a login | T22d |

*Token* means an access token and a proof as SCR-045 has it. *Device* means a proof without a token (decision 5).

- *Observed.* RFC 8620, 2.2, fixes `/.well-known/jmap`. SCR-045's example signs `https://vault.example.org/jmap`. The other paths are *judgment*.
- **Download.** RFC 8620, 2 (lines 682-686): the template "MUST contain variables called "accountId", "blobId", "type", and "name"", and "it is RECOMMENDED to put the "type"
  variable in the query section". We keep the four variables and leave the recommendation. `type` and `name` have **one allowed value each**:
  `application/octet-stream`, which the template writes as `application%2Foctet-stream`, and `blob`. The path as received must have these bytes; anything else
  is an unknown path. **The comparison is on the raw path**, before any decoding, or `/` and `%2F` look alike. So everything in the URL is signed, no header is built from input, and no real file name reaches the vault in the clear.
- **Upload.** The body is the blob. `Content-Type` is exactly `application/octet-stream`. The answer has the four members of RFC 8620, 6.1.
- An account id and a blob id in a path are the texts of SCR-053. A malformed one is refused exactly as an unknown one is.
  In the paths of upload and download any segment of one or more bytes other than `/` stands for an id. An empty one, or another number of segments, is an unknown path (row 3). A `%` in an id makes it malformed.
- **What can be downloaded:** a blob that a row of `email` names, and no other. An upload or the blob of a submission is `404`, as one that does not exist (SCR-061).

| Option for the download | For | Against |
|---|---|---|
| **(a) Four path segments, two of them constant (ruled)** | No query; all of it signed | A proxy or library that rewrites `%2F` breaks every download |
| (b) `…/{blobId}?type={type}&name={name}`, on the written list | The RFC's advice | The first entry on a list that is empty; an unsigned part, though without effect |
| (c) `…/{accountId}/{blobId}` only | The smallest | Breaks a MUST; a stock library cannot fill it |

*Judgment*, high confidence for the paths, medium for (a). What would change it: a client platform that cannot send `%2F` unchanged. Then (b).

### 2. The Session object

Shown with line breaks. On the wire it has none and no spaces, and its members stand in this order.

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

| Member | Rule |
|---|---|
| `capabilities` | The five names of B5.6, each **only when this version serves a method or endpoint of it**. `using` may name exactly the keys that stand here |
| `maxSizeUpload`, `maxConcurrentUpload`, `maxCallsInRequest`, `maxObjectsInGet`, `maxObjectsInSet` | B5.6. 72 MiB is 75,497,472 bytes |
| `maxSizeRequest` | B5.6 has none, and the RFC says MUST. **1,048,576, a starting value (*judgment*).** It departs from the RFC's "Suggested minimum" of 10,000,000 (line 531). No method of version 1 takes large values: `import` waits, and bodies of mail go by upload. The largest full call found, 256 mailboxes with names of 1,024 bytes (SCR-061), has about 350,000 bytes of names (*worked out*). The request that brings `import` may raise it |
| `maxConcurrentRequests` | B5.6 has none, and the RFC says MUST. **4, the RFC's "Suggested minimum", as a starting value.** Counted for each account, as uploads are (T20, OP-3), and for `/jmap` only |
| `collationAlgorithms` | Empty: the vault sorts no text |
| the values `{}` | A later card may add members. A client ignores members that it does not know (RFC 8620, 2) |
| `accounts` | Exactly one: the caller's own (INV-11). `name` and `username` are `account.login` |
| `accountCapabilities`, `primaryAccounts` | Submission and crypto. Not the admin one: its methods use `"install"`, which is no account |
| `state` | Unpadded base64url of the SHA-256 of the object's own bytes, written with `"state":""` (*computed* for the example, over 1,063 bytes). No stored value, no secret. Every API answer has it as `sessionState` |

- **Which method needs which capability** (T18, OP-8): `EmailSubmission/*` the submission one; `PushSubscription/*` core, as in RFC 8620, 7.2; every other method
  of B5.6 `urn:x-inkfoldmail:crypto`; the methods of B5.10 `urn:x-inkfoldmail:admin`. A method whose capability is not in `using` gives `unknownMethod`, since the server
  must "behave as though it does not implement anything else" (RFC 8620, 1.8).
- **`maxConcurrentRequests` has an "s".** The RFC's definition has it, and its example in 2.1 does not. The definition counts.
- **No `eventSourceUrl`.** The RFC lists it. B5.6 has the WebSocket and no event source, and a URL that leads nowhere would be untrue.
- *The size of a request, inside.* Items at most 65,536 and depth at most 16, as starting values (*judgment*). *Worked out:* 16 calls of 256 objects leave 16 items and 256 bytes for
  each object, and `mailboxIds` in an update stands 7 levels deep.
- *The size of an answer.* SCR-061 caps the whole answer of one `EncryptedEmail/get` for several messages at 8,388,608 bytes as written and leaves the sum over a request to this one. **When the answers so far in a request are above 7,339,008 bytes, counted as written with their names, call ids and commas, each later call is answered `requestTooLarge` and is not run.** 7,339,008 is the share of an answer, 16,777,216, less the largest answer of one call (8,388,608), less the largest request (1,048,576, which holds the name and the call id of every call), less 1,024 for the refused entries and the two ends of the body (SCR-143). **This keeps the body within the share only while no answer of one call passes 8,388,608 bytes.** SCR-061, 3.2, says that for an `EncryptedEmail/get` with several ids; for every other method its card states the bound and tests it, and a call with one id rests on the limit of SCR-054. An answer above the share is still `500` `serverFail`, after its calls have run. The first call always runs, so a client that sends the refused calls again always gets on. Without it, 16 calls could be 128 MiB (*worked out*).
- *Memory* (*worked out*; estimates, not measured; T20c measures a body with 65,536 items). One account at its limits:

  | What | Bytes, about |
  |---|---|
  | 4 bodies of 1,048,576 | 4,194,304 |
  | the values read from them (`inkfold_wire::read` reads the bytes and then builds the type) | as much again |
  | one answer of up to 16,777,216 bytes as written, at a time: up to 7,339,008 of entries, then one more call of up to 8,388,608, and the call ids and framing (SCR-143). **This counts the body as written, not the memory that writing it takes** (SCR-143, section 5) | 16,777,216 |
  | **Sum** | 25,165,824, **25.2 MB** |

  B1.3 allows the whole vault 120 + 1.5 = 121.5 MB with one open account. So T20c needs **a ceiling for the install**, over the bytes of all request bodies, of the values read from them and of all answers not yet sent. A `/jmap` request takes **two shares**:

  - *for the body*, before row 13: twice the declared length, or twice the largest body allowed if none is declared. None free: `503` at once (row 12). The calls under `/auth` that have a body take this share only.
  - *for the answer*, 16,777,216 bytes, after row 15 and right before the work (row 15a). It waits at most 5 s, then `503`. After a wait the token's end, the device's standing and the account's state are looked up once more (rows 6, 8 and 9).

  **An account holds at most one answer's share at a time.** Its other requests wait for that one, not in the line of the install. When the answer is written, the share falls to its real length. It ends with the last byte sent, or when a deadline for the whole answer has passed: 300 s to start with (*judgment*), and then the
  connection is closed. A body's share is never refused because an answer is waiting. *Worked out:* 300 s for the largest answer are 55,924 bytes a second, about 0.45 Mbit/s. A slower client asks for less in one request.

  So one account holds at most 8,388,608 + 16,777,216 = 25,165,824 bytes (without the small bodies of the `/auth` calls, up to 4,096 bytes each, which take a share of twice their length), a third of a ceiling of 75,497,472 (the starting value of card T20c2; *judgment*). Three accounts together can still fill it, until the deadline. At 250 open accounts B1.3 leaves 5 MB (500 − 495), less than one answer's share, so T20c must measure what is
  really used, or write the answers out in pieces.
- *The submission capability* (*observed*, RFC 8621, 1.3.2, `rfc8621.txt:352-371`): in `capabilities` the value is `{}`; in `accountCapabilities` it MUST have `maxDelayedSend` and `submissionExtensions`. 604,800 s are the 7 days of SCR-061, and there are no extensions. Until T25 a server does not name this capability.

| Option | For | Against |
|---|---|---|
| **(a) The RFC's object without `eventSourceUrl` (ruled)** | Says only what is true | A stock library may want the member |
| (b) With an `eventSourceUrl` that answers `404` | The type of the RFC | A client that prefers it fails |
| (c) The RFC's 10,000,000 for `maxSizeRequest` | Has a source | 4 bodies and their values are 80 MB for one account, and no method of version 1 needs it |

*Judgment*, high confidence for the members, low for the starting values. What would change them: the memory measured in T20c, or a stock library in the client.

### 3. The order of refusals, and the answer for each

**The body of a refusal** is `Content-Type: application/problem+json` (*observed*, RFC 7807, `rfc7807.txt:134-136`) and exactly `{"type":…,"status":…}`, with
`"limit"` added for the type `limit`. There is no `detail`. `title` and `instance` are left out too. RFC 7807, 4 (`rfc7807.txt:354-360`), asks a new type to document a title. They are, for documentation only: `deviceRevoked` "Device revoked", `accountSuspended` "Account suspended", `loginFailed` "Login failed",
`passwordLoginNeeded` "Password login needed". **Four refusals have no body:** `401`, whose reason is in `WWW-Authenticate` only; `405`; the answers of row 1a; and a connection that is closed (rows 1, 1a and 13).

In the tables, a type without a colon has `urn:ietf:params:jmap:error:` in front of it on the wire (RFC 8620, 9.5, lines 4451-4453: in a problem details object the prefix
"is always included"; in JMAP objects it "is always omitted"). `x:` stands for `urn:x-inkfoldmail:error:`, which is written out in both.

**A request with a token.** The first row that holds gives the answer.

| # | Check | Refused when | Answer |
|---|---|---|---|
| 1 | TLS | public mode: no accepted client certificate | the handshake fails; no HTTP (B5.11) |
| 1a | the head, by the HTTP library | it is no HTTP/1.1 head, is above the library's limits, or is late | `400`, `431` or a closed connection, **without a body**; rule 5 does not hold here |
| 1b | the version and `Host` | the version is not HTTP/1.1; there is not exactly one `Host` | `400` `notRequest` |
| 2 | the vault | it serves no account now: starting, migrating, restricted after a restore | `503` `serverUnavailable` |
| 3 | the path, then the method | not in the table of decision 1 | `404` `notFound`; for a known path `405` with `Allow` |
| 4 | the query | there is a `?` | `400` `notRequest` |
| 5 | `Authorization` | missing, there twice, or not `DPoP`, one space and a token | `401`, *no credentials* |
| 6 | the token | unknown, ended, expired, or a refresh token | `401`, *`invalid_token`* |
| 7 | `DPoP` | missing or there twice | `401`, *`invalid_dpop_proof`* |
| 8 | the proof, step 1 (SCR-045, lines 1 to 23) | see "The proof" below | see there |
| 9 | the account's state; for `/auth/password/*` then the token | the account is not `active`; the token came from a refresh (decision 5) | `403` `x:accountSuspended` for `suspended`, `403` `forbidden` for every other state; `403` `x:passwordLoginNeeded` |
| 10 | the account in the path | not the caller's: another member's, nobody's, malformed, `install` | `403` `forbidden` |
| 11 | the header fields of the body | another `Content-Type`: for `/jmap` / elsewhere. Any `Content-Encoding`. A body where none belongs (`Content-Length: 0` is no body). For the WebSocket: decision 7 | `400` `notJSON` / `400` `notRequest`. The others: `400` `notRequest` |
| 12 | the declared length, then a place | above `maxSizeRequest` or `maxSizeUpload` (for `/auth/password/*`: above 4,096 bytes); no place free for this account (`/jmap` and upload only); no share free for the body (decision 2) | `400` `limit`, with the name (`/auth/*`: `400` `notRequest`); `429` `limit` with `maxConcurrentRequests` or `maxConcurrentUpload`; `503` `serverUnavailable` |
| 13 | the body, while it is read | it grows past the limit of row 12; the connection breaks, a deadline passes, or it is not as long as declared | as row 12; the connection is closed without an answer |
| 14 | after its last byte | the token has expired or ended; the proof, step 2 (lines 24 to 26); the account is not `active` now | rows 6, 8 and 9 |
| 15 | the JSON | see "The request" below | see there |
| 15a | a share for the answer (`/jmap` only) | none free within 5 s; after a wait: the token has ended, the device or the account is no longer in order | `503` `serverUnavailable`; rows 6, 8 and 9 |
| 16 | the work | see "The API", "Upload and download" and decision 5; the work panics or passes its deadline (*corrected*, new) | see there; the connection is closed without an answer |

- *Two rules behind the order.* No byte of a body is read before row 13 (decision 5 has the three calls without a token), and nothing takes effect before row 14 has passed.
- *Row 1b* is ours, so it has a body and the fields of rule 5. The value of `Host` is not compared and not used. RFC 9110, 7.4 (`rfc9110.txt:2501-2519`), wants a request for another host refused (`421`); here the proof does that, because `htu` holds the base address. For the three calls without a token the same holds.
- *`Transfer-Encoding`, in row 11* (*corrected*, new; card T20c2): where a body belongs, the field may be left out, or be there exactly once with exactly `chunked`. Anything else is `400` `notRequest`: another coding in the list, `Chunked`, or `chunked` sent twice. Where no body belongs, `chunked` is `notRequest` too. What the HTTP library itself does not take, such as `gzip` alone, is row 1a. For the three calls without a token the same rule holds, at the place of their `Content-Encoding`.
- *Rows 1 to 7 tell a stranger nothing* about accounts or devices. Row 9 comes after the signature, so only the device itself hears it. A device that is revoked and
  whose account is suspended hears the first.
- **A revocation does not make the device's tokens unknown.** Until they expire they lead to row 8 and `deviceRevoked`, so the app can say what happened. A logout does make
  them unknown. **A suspension ends no token.**
- **In public mode a new connection of a revoked device fails in row 1, without a reason** (B5.11: the vault checks `device_index` at the handshake). The client then shows "the server refuses this device" and keeps its keys, as for `deviceRevoked`; it must not take a failed handshake for a
  revocation. It does not try again in a loop: "Repeated failed handshakes ban the address for 15 minutes" (B5.11).
- After a refusal in rows 1b to 13 the server may close the connection rather than read the rest. **Every refusal after which the server closes has `Connection: close`** (RFC 9110, 10.1.1, SHOULD, `rfc9110.txt:4494-4497`).
- *Closed without an answer* (*corrected*, new; card T20c2): besides rows 1, 1a and 13, only row 16. **When the work panics or passes its deadline, the vault closes the connection without an answer, because it cannot say whether anything changed.** Work that has begun may still end after that. Work that had not begun when the connection closed never begins. A panic or a late end while the vault reads the JSON of a whole body (row 15), before the work, is `500` `serverFail`: there nothing has changed. A client cannot tell this `500` from one that comes after the work, such as `Json(Unwritable)` below, so no `500` tells it that nothing changed.

**The proof.** All 24 names of `dpop::Refusal` and the one other error. Three classes, as SCR-045 has them, and no more:

| `dpop::Refusal` | Answer |
|---|---|
| `RevokedDevice` | `403` `x:deviceRevoked` |
| `FreshNonce`, `CacheFull` | `401`, *`use_dpop_nonce`*, with a `DPoP-Nonce` |
| `UnknownDevice`, `TooLarge`, `CompactForm`, `HeaderJson`, `HeaderShape`, `Type`, `Algorithm`, `KeyForm`, `OtherKey`, `TokenKey`, `Signature`, `ClaimsJson`, `ClaimsShape`, `Method`, `Url`, `TokenHash`, `TooOld`, `TooFarAhead`, `Jti`, `Replay`, `Body` | `401`, *`invalid_dpop_proof`* |
| `Error::UnusableStoredKey`, which is no refusal | `500` `serverFail` |

**The request** (`POST /jmap`). The object has exactly `using` and `methodCalls`. `createdIds` and any other member are refused, as T18 (deliverable 7) has it.

| Case | In code (`door::RequestRefusal`) | Answer |
|---|---|---|
| the device is revoked; the device is not proven (*corrected*: they stood in the table of the errors of one call) | `RevokedDevice`; `UnprovenDevice` | as row 8: `403` `x:deviceRevoked`; `401` *`invalid_dpop_proof`* |
| not one JSON value, or a key twice | `Json(Malformed)`, `Json(DuplicateKey)` | `400` `notJSON` |
| too many bytes, items or levels | `Json(BytesSpent)`, `Json(ItemsSpent)`, `Json(DepthSpent)` | `400` `limit`, `"limit":"maxSizeRequest"` |
| not the object above | `Json(WrongShape)` | `400` `notRequest` |
| more than 16 calls | `TooManyCalls` | `400` `limit`, `"limit":"maxCallsInRequest"` |
| a name in `using` that the Session does not have | `UnknownCapability` | `400` `unknownCapability` |
| the server cannot write its own answer | `Json(Unwritable)` | `500` `serverFail` |

**The API: errors of one call.** The order is: the size of the answers so far; `door::Refusal` in its own order (method, row, role, account); the number of objects; a deferred method; the second look at the device (*corrected*, new); the arguments; the state; the handler. The status is `200`, and the entry is `["error",{"type":"…"},"<call id>"]` with no other member. The other calls run (RFC 8620, 3.6.2).

| Case | In code (`door::Refusal`) | `type` |
|---|---|---|
| the answers before this call are above 7,339,008 bytes (decision 2) | T18a2 | `requestTooLarge` |
| no such method, or its capability is not in `using` | `UnknownMethod` | `unknownMethod` |
| the method has no row: a fault of ours | `NoRow` | `serverFail` |
| the role is too low | `RoleTooLow` | `forbidden` |
| no `accountId`, or it is no string | `NoAccount` | `invalidArguments` |
| **any account but the caller's: another's, nobody's, malformed, `install`** | `NotOwnAccount` | `forbidden` |
| more than 256 objects | T18a2 | `requestTooLarge` |
| a deferred method (`EncryptedEmail/import`, `Feedback/set`), whatever arguments pass the rows above, a name with `#` in front included (*corrected*, new) | T18a2 | `unknownMethod` |
| **the second look** (*corrected*, new; O-8 of T18): before the arguments of a call that changes state are read, the vault looks the device up again. It is no longer registered for this account, or it is revoked; it cannot be looked up | T18b2c | `forbidden`; `serverFail` |
| arguments of the wrong type; a name with `#` in front | T18a2 | `invalidArguments` |
| `ifInState` does not fit; a state that is not kept | the handlers | `stateMismatch`; `cannotCalculateChanges` |
| too many calls of a method that has a limit of its own (`KeyLookup/query`: SCR-061) | the handler | `rateLimit` |
| our store fails; it is busy or full | the handlers | `serverFail`; `serverUnavailable` |

**Set errors.** `notCreated`, `notUpdated` and `notDestroyed` hold `{"type":"…"}`, and `invalidProperties` has `properties` too. `alreadyExists` has `existingId` too. The names, and which method gives which, are those of SCR-061, section 7, and no others.
**An id that an entry is about and that is not in the caller's own account is `notFound`, whether it exists or not.** One that is no id at all makes the call `invalidArguments`.

**Upload and download** (`ports::Refusal`):

| `ports::Refusal` | Answer |
|---|---|
| `NoDevice` | row 8, *`invalid_dpop_proof`*. It cannot occur once rows 5 to 8 stand in front |
| `NotYourAccount` | row 10, `403` `forbidden` |
| `TooLarge` | `400` `limit`, `"limit":"maxSizeUpload"` |
| `TooManyUploads` | `429` `limit`, `"limit":"maxConcurrentUpload"` |
| `OverQuota` | `403` `overQuota` |
| `NoSpace` | `503` `serverUnavailable` |
| **`NoSuchBlob`: unknown, another account's, or a malformed id, or a blob that no row of `email` names** | `404` `notFound` |
| `BodyFailed` | the reason for which the body's reader failed: row 13 or 14. The reader keeps it, because the store does not know it |
| `StoreFailed` | `500` `serverFail` |

**OPAQUE** (`opaque::Error`):

| `opaque::Error` | Answer |
|---|---|
| `InvalidMessage` | `400` `notRequest`, as for a text of the wrong length |
| `InvalidStoredData` from the **record** | never told. The vault counts it, calls `login_start` again without a record and answers like for a wrong password |
| `InvalidStoredData` from the **setup** (the second call fails too), `Internal` | `500` `serverFail` |
| `LoginFailed`; also a finish without an open login | `403` `x:loginFailed` |

- **Names.** B5.6 keeps its seven; `tooLarge` is reserved and nobody gives it in version 1. From RFC 8620 (its registry, and 3.6.1 for `limit`) come `unknownCapability`, `notJSON`, `notRequest`, `limit`, `unknownMethod`, `requestTooLarge`, `serverFail`,
  `serverUnavailable`, `notFound` and `rateLimit`. RFC 8620, 3.6.1, defines only the first four of them for a problem details object; that `notFound`, `forbidden`, `overQuota`, `rateLimit`, `serverFail` and `serverUnavailable` stand there too is our use. **New are three: `x:accountSuspended`, `x:loginFailed` and
  `x:passwordLoginNeeded`** (decision 5). SCR-061 (its section 7) adds the names of set errors; it changes none of these.
- `forbidden` and not `accountNotFound`: B5.6 has the first, the RFC the second (3.6.2, line 1202). Both hide equally well when one stands for all (T18, OP-5).
- *A client treats a type it does not know as `serverFail`* (RFC 8620, 3.6.2).

| Option for `401` | For | Against |
|---|---|---|
| **(a) The header only (ruled)** | One place, the RFC's; no new names | Departs from a SHOULD of RFC 8620, 3.6.1; a client reads two forms |
| (b) A body as well | One form for a client | Three more names; two places that can disagree |

*Judgment*, high confidence for the order, medium for the statuses. What would change it: a client platform that hides `WWW-Authenticate`. Then (b).

### 4. The headers of a request with a token

```http
POST /jmap HTTP/1.1
Host: vault.example.org
Authorization: DPoP example-access-token-1
DPoP: <the proof of SCR-045's worked example>
Content-Type: application/json
Content-Length: 29

{"using":[],"methodCalls":[]}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store
X-Content-Type-Options: nosniff
Date: Tue, 29 Dec 2026 00:00:00 GMT
DPoP-Nonce: example-nonce-2

{"methodResponses":[],"sessionState":"_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI"}
```

**The four values of `WWW-Authenticate`**, byte for byte:

| Name in decision 3 | Field value | What the client does |
|---|---|---|
| *no credentials* | `DPoP algs="EdDSA"` | sends the token |
| *`invalid_token`* | `DPoP error="invalid_token", algs="EdDSA"` | refreshes once, then does as "The client's half" in decision 5 says |
| *`invalid_dpop_proof`* | `DPoP error="invalid_dpop_proof", algs="EdDSA"` | sets its clock offset from `Date` and tries once more with a new proof. Then it reports a fault |
| *`use_dpop_nonce`* | `DPoP error="use_dpop_nonce", algs="EdDSA"` | takes `DPoP-Nonce` and sends the request again with a new proof (new `jti`, `iat` and `nonce`) |

- **The first nonce.** A client without one signs a proof **without** the member `nonce`. Everything else in it must hold, because `FreshNonce` comes after the signature (SCR-045, line 21).
  It gets the last form with a nonce, and sends the request again. There is no endpoint for a nonce.
- **The next ones.** Every answer to a request whose proof passed step 1, `101` and later refusals included, has one `DPoP-Nonce`. So has *`use_dpop_nonce`*. No other answer
  has one. A client keeps the one it received last. A nonce serves for many requests and for every endpoint of the base address, those under `/auth` too.
- **A second `use_dpop_nonce` in a row** means a full cache. The client waits 5 s, then doubles the wait up to 120 s. The 120 is the life of an entry (B5.7); the 5 is
  *judgment*. The server sends no `Retry-After` here, because that would make a fourth class.
- **The clock.** SCR-045 refuses a proof that is 60 s off (its starting value) and does not say that this was the reason. `Date`, which comes over TLS, is how a client with a wrong clock helps itself. It also tells a client when it must not send a kept refresh token (*corrected*, "The client's half" in decision 5).
- **Tokens are opaque.** A client stores and sends the text and reads nothing in it. The text is a `token68` (RFC 9449, 7.1).
- *Observed.* RFC 9449, 7.1 (lines 917-934), has the `algs` parameter and the values `use_dpop_nonce` and `invalid_dpop_proof`; its figure 16 has `invalid_token`. Its section 9 (line 1211) has `401` for the nonce of a
  resource server, and its section 8 (line 1092) `400` with a JSON body for an authorization server. We use the first for both, `/auth` included.

| Option for caching | For | Against |
|---|---|---|
| **(a) `no-store` on everything (ruled)** | One rule. RFC 9449, 8.2, wants answers with a nonce uncacheable. Nothing stays in a cache after a mail is shredded | A client keeps downloaded blobs itself |
| (b) `private, immutable` for downloads | RFC 8620, 6.2, recommends it | A second rule, and an old nonce in a cache |

*Judgment*, high confidence.

### 5. Login, refresh, logout and the password

**The proof without a token.** It is SCR-045's proof with two differences, and nothing else changes:

1. The claims are exactly `jti`, `htm`, `htu`, `iat`, `nonce` and `bh`. **`ath` is refused**, as any unknown claim is (`ClaimsShape`). Lines 11 (`TokenKey`) and 17 (`TokenHash`) do not apply.
2. The key is the one registered for the device that the **body** names. So the body, at most 4,096 bytes, is read first, and then steps 1 and 2 follow each other.

- *It is what RFC 9449 has.* Section 5 (line 530) asks for a proof at the token endpoint, "applicable for all access token requests". Section 4.2 (line 432) wants `ath` only when a proof comes with an access token.
- *The two kinds cannot change places* (*worked out*): with a token `ath` is required, without one it is refused. `htu` and `bh` bind the proof to the endpoint and to the refresh token in the body.
- *Nonces and cache* are those of the device's account, the same as for its other requests. A stranger cannot fill the cache or use up a member's login attempts, because nothing is counted before the signature holds.
  The cache of the named device's account is locked for the check, also for a sender without the key.
- **What it opens:** a sender without the key reaches the JSON reader, with at most 4,096 bytes. For a request with a token SCR-045 has the signature first. The reader is the strict one, with a `Budget` of 4,096 bytes, 8 items and depth 1
  (*judgment*; a body of these calls has 2 items), and it is fuzzed (`strict_json`), as INV-5 asks. These bodies count in the install's ceiling (row 12), and T20c gives them a deadline of their own. **T22b is not reachable from a network before it has one.**
- *The budget of this proof:* 12 items and depth 2 (*worked out*: SCR-045's 13 items less `ath`).
- *In code:* a second entry of `inkfold-authsvc::dpop`, not an option of `check`. SCR-045 asks for that (decision 2, option (a)).

**The order for the three calls without a token:** rows 1 to 4; an `Authorization` field, a `Content-Type` other than JSON, a `Content-Encoding` or more than 4,096 bytes: `400` `notRequest`; no share free for the body: `503` `serverUnavailable`; the JSON: `400` `notJSON`
or `notRequest` (too many items or levels included); for a refresh, the refresh token (below); row 7; the proof; for a refresh, a *spent* token; row 9; the rate limit; the work. **At a login `RevokedDevice` is answered as *`invalid_dpop_proof`***: the sender
has shown no token, and SCR-045 never tells such a sender that a device is revoked. **`UnusableStoredKey` is answered as *`invalid_dpop_proof`* there too**, and counted: otherwise a damaged key would tell a stranger that the device exists.

**Login.** Bytes are unpadded base64url (SCR-053). The lengths are those of `opaque.rs`; the characters are *computed*.

| Call | Request | Answer |
|---|---|---|
| `POST /auth/login/start` | `{"deviceId":"<32 hex digits>","ke1":"<96 bytes, 128 characters>"}` | `200` `{"ke2":"<320 bytes, 427 characters>"}` |
| `POST /auth/login/finish` | `{"deviceId":"<32 hex digits>","ke3":"<64 bytes, 86 characters>"}` | `200` and a pair of tokens |

- **No login name is sent.** The device names the account. So no answer can tell whether a name exists. The library's dummy answer (B5.7, "Unknown users") serves an account without a record and one with a
  damaged record. The OPAQUE user id stays inside the vault (O-34 in `spec/crypto.md`, open).
- **One open login for each device.** A second start replaces the first. It ends after one finish, right or wrong, and after 60 s (*judgment*). It needs no id on the wire.
- **A wrong password shows on the client**, when it reads KE2, and the client then sends no finish (T21's handoff). The client passes the context and the Argon2id settings of B5.7 and no identities.
- **The rate limit** of B5.7 counts starts. Over it: `429` `rateLimit` with `Retry-After` in whole seconds, at most 900 (B5.7: "capped at 15 minutes"). What it counts exactly is T22, OP-12. **A `/auth/password/start` counts as a start too** (below). **The count is for each device, not for each account as B5.7 has it:** a start needs a registered device's key, so a thief with one device has no more guesses, and cannot make the member's other devices wait. SCR-062 carries that change too.
  **The other limit of B5.7, 30 attempts an hour for each address, is not used for the login and refresh calls, in either mode.** In public mode the vault sees the edge's address for every client (T22, OP-12), so one member could stop every login. SCR-062 carries the change of B5.7.

**The pair of tokens**, with the members of RFC 9449, figure 6 (line 576). A `token_type` of `DPoP` "MUST be included" there (line 566). So `refresh_token` keeps the RFC's spelling in the request of a refresh too, beside our `deviceId` (*judgment*):

```json
{"access_token":"example-access-token-2","token_type":"DPoP","expires_in":900,"refresh_token":"example-refresh-token-2"}
```

`expires_in` is whole seconds; 900 is B5.7's 15 minutes. An access token that is replaced by a refresh lives until it expires, so that a running upload is not cut off. **A login ends every earlier access token of the device**, and with it a running upload and the WebSocket.

**Refresh.** `POST /auth/refresh` with `{"deviceId":"…","refresh_token":"…"}`. The answer is a new pair. **While the device has 32 live access tokens** (SCR-062, change 5), the answer is `429` `rateLimit` with `Retry-After`, the seconds until the first of them expires, at most 900. The refresh token that was sent stays good, and the client keeps it and sends it again after the wait.

| Order | Case | Answer |
|---|---|---|
| 1 | the refresh token is unknown, expired, *ended*, or another device's | `401`, *`invalid_token`* |
| 2 | the proof | as "The proof" in decision 3, `RevokedDevice` included: the token is known |
| 3 | the token is *spent* | within 120 s after it became spent: `401`, *`invalid_token`*, and nothing changes. Later: the device is revoked (B5.7), then `403` `x:deviceRevoked` |
| 4 | the account is not `active` | row 9 |

**A reuse is acted on whatever the account's state is**: row 3 stands before row 4. The state of the token is read again, and changed, in one transaction with the making of the new pair. If it is another one by then, the row for the new state holds. The same transaction covers a login, a logout and a first use.

**Which refresh tokens are live.** A device has one *newest pair*. A token of a pair is **used** when a request with it has passed both steps of the proof (row 14); that counts for the access token and for the refresh token. The vault stores this, with the time, before the request has any other effect. So an upload counts at its last byte, and a request that is refused because the account is not `active` does not count. A `503` in row 15a comes after row 14, so the token counts as used. Nothing else has happened, and the client sends the request again with a new proof.

| Event | The newest pair | The refresh token that was sent | Every other refresh token of the device |
|---|---|---|---|
| a login finishes | the new one | none was sent | ended, and every earlier access token too |
| a refresh with the token of the newest pair | the new one | *replaced*: still accepted | *spent*, the one *replaced* before it included |
| a refresh with the *replaced* token | a new one; both tokens of the pair that nobody used are ended | stays *replaced* | stays *spent* |
| the newest pair is used for the first time | stays | none was sent | the *replaced* one becomes *spent* |
| a logout | none | none was sent | ended |

An *ended* token is unknown: row 1. **A *spent* one that is sent again more than 120 s after it became spent is the reuse of B5.7: row 3.** Before that it may be a late copy of an honest request: a proof whose time was within the limits when it was signed, before the token became spent, is too old
120 s later (SCR-045, decision 6). The 120 s are measured with the same `now` as the proof, and a stored time that lies ahead of `now`, after a restart, counts as inside the 120 s. The vault remembers a spent token until its own end or that of the token that replaced it, whichever is earlier, and **the 30 days of a refresh token count from its own making.** (*Corrected:* it was "until its 30 days are over". After a clock was set back the older token can have the later end. A phone that slept until the newer one had expired would then send the older one and be revoked.) How it remembers them is T22b's: a row for each, or a mark of the login that every token
of it carries. A client that refreshes every 15 minutes leaves 2,880 in 30 days (*worked out*).

- *Why.* B5.7 (`spec/SPEC.md:729`): "Reuse revokes the device." Read by the letter, a phone that loses one answer is locked out and must be linked again (T22, OP-7).
- *What it costs* (*worked out*): a thief who has the device key **and** the refresh token can refresh in place of the device. Whoever then sends the *spent* token after more than 120 s sets off the revocation. **Inside the 120 s the theft is not reported.** Two cases:
  the thief sends a token that the device's newer pair made spent less than 120 s ago, and gets nothing; or the thief comes between the device's refresh and the first use, uses the new pair, and the device sends its kept token within 120 s. Then the member is asked for the password, and the login ends all that
  the thief has. The letter of B5.7 would have revoked in both.
- *Corner left open* (*worked out*): a device whose clock is ahead by more than the limit can sign a proof that is refused now and accepted later, so its late copy could still revoke it.
- *Checked with a model:* a throwaway search over this table, with a clock, retries, lost and late answers and a thief with the key, up to 11 steps (7 with the thief), and a second one by the check, with suspension, a login during a refresh, clock jumps and a restart, up to 9 steps; run once more with the rule on late answers below, up to 10 steps. **If the client drops late answers**, they find no order in which an honest device is revoked or asked for the password. Without the 120 s, without the kept token, or if the client takes a late answer, they find one.
- *Why the proof comes first:* a stolen refresh token without the device key must not be enough to revoke a device.
- *The client's half:* **one refresh at a time for the device, over all windows and processes, with one shared store of tokens,** and a retry only after a timeout, `500` or `503`, after the wait of a `429`, after *`use_dpop_nonce`* with the new nonce, or once after *`invalid_dpop_proof`* with the corrected clock; always with the same refresh token and a new proof. The new pair is stored safely before it is used, **and exactly one older refresh token is kept, the one that was sent to get this pair, until a request with the new pair has been accepted,** a refresh included. Any kept before it is deleted. If both tokens of the new pair get *`invalid_token`*, the client sends the kept one. The rule for a retry above holds for it too, and its retries are the same try. Only when it gets *`invalid_token`* does the client delete it and ask for the password. **Only the answer to its latest refresh counts.** The client drops an answer to a refresh that it gave up, or that it began before a login.
  *Worked out* by the check of pull request 101, and *run* there in a throwaway model, 400,000 random histories for each rule (the kept token sent once, and with retries): no honest device revoked. Wrong clocks were not in the model.
  *Corrected again:* it said "a retry only after a timeout", so it forbade the repeats that decision 4, the wait of a `429` above and the other statuses ask for. A try that got *`use_dpop_nonce`* or *`invalid_dpop_proof`* used no token: what is looked up before the proof changes nothing, and a token is used only after both steps of the proof. An earlier try without an answer may have used it.
  *Corrected:* it said "one refresh at a time" without "for the device", and "the refresh token before it". *Worked out* by the check of this correction: two windows both send R1, one gets pair 2 and the other pair 3, and pair 3 is used. The window with pair 2 gets *`invalid_token`* for both tokens and sends R1, and after 120 s that revokes the device. A client that keeps two older tokens and sends the oldest is revoked in the same way.
- *The client's half, one exception* (*corrected*, new): the client stores with each pair the `Date` of the answer that brought it. If the refresh token of that pair gets *`invalid_token`*, and the `Date` of that answer is 30 days less 120 s (2,592,000 − 120 = 2,591,880 s) or more after the stored one, **the client does not send the kept token** and asks for the password.
  *Why:* a token that has expired is refused before the proof is looked at. If the vault's clock was weeks ahead for a while, both tokens of a pair in use look expired; when the clock is right again the kept token is a reuse, and an honest device would be revoked. A search in a throwaway model by the review of T22b3, 8,000 histories aimed at this: 22 revoked without the rule, none with it.
  *What it costs:* in some cases the member types the password where the kept token would have worked. *What it does not cure:* a vault whose clock was behind and is set right, with a late copy under way. 3 of 6,000 short histories still revoked (*run* by the same review).
- *A lost answer to a login* costs the member the password once more: the older refresh tokens have ended and the open login is used up. Nothing is revoked.

**Logout.** `POST /auth/logout`, no body. `204`. All tokens of this device end, and its WebSocket closes. The device stays registered.
*Corrected:* **with an expired access token the client refreshes first and then logs out with the new one.** The same if a logout gets *`invalid_token`*, because that answer does not tell an expired token from one that has ended. If the refresh, done as "The client's half" says, ends in *`invalid_token`* too, with the kept token and the exception above, the client takes the logout as done.
**After `204`, or when the logout is taken as done, the client deletes every stored token,** the kept one included. **With `429`, `403` `x:accountSuspended` or `forbidden`, or `503`, to the logout or to the refresh before it, the logout has not happened. With no answer or `500` it is not known** (SCR-064, decision 4: `500` also when the question was sent and no good answer came). In all these cases the client keeps the tokens, says so and tries again; a logout that did happen then ends in *`invalid_token`* and counts as done. If the client deleted them, the refresh token could live on for up to 30 days.
*Known limit* (*worked out* by the check): a logout that is taken as done is no proof that no token lives. If the vault's clock is weeks ahead, both tokens look expired and the kept one is not sent; when the clock is right again the refresh token lives. The same within the 120 s after a theft. The next login of the device ends all of it.
(It was: "A client that gets *`invalid_token`* to a logout takes it as done." After 15 idle minutes the refresh token would then live on, for up to 30 days.)

**A new password.** It needs the old one: the access token must come **from a login, not from a refresh**. Otherwise `403` `x:passwordLoginNeeded`, in row 9. So the client logs in first and
then sends, with a token:

| Call | Request | Answer |
|---|---|---|
| `POST /auth/password/start` | `{"registrationRequest":"<32 bytes, 43 characters>"}` | `200` `{"registrationResponse":"<64 bytes, 86 characters>"}`; `429` `rateLimit` with `Retry-After`, as for a login |
| `POST /auth/password/finish` | `{"registrationUpload":"<192 bytes, 256 characters>"}` | `204`. The record is replaced, and **every open login of the account ends**; the tokens stay, but no access token made before the change counts as one from a login any more |

- *Why the old one.* Without it, an unlocked device in the wrong hands could set a password, and with it link another device (ADR-017, points 2 and 5, proposed). **This holds once the access token of the last login has expired, at most 15 minutes after the login.** Until then, whoever holds the unlocked
  device can set a password without the old one. The same holds for a new recovery wrap: `wrappedArks` in `Key/set` asks for a token from a login too (SCR-061), and refuses another with `forbidden`.
- *Why the open logins end.* One that began with the old record would still succeed with the old password. Its `finish` gets `403` `x:loginFailed`, as without an open login.
  `/auth/login/finish` succeeds only if the stored record is still the one that its `start` used, checked in the transaction that makes the tokens. So a start that crosses the change fails too.
- *Why the mark "from a login" ends.* Another device that logged in with the old password up to 15 minutes before could otherwise set a password again, or write `wrappedArks`, without the new one.
  So a client that changes the password and the recovery wrap with one login writes the wrap first, or logs in again.
- *Why a start of a password change counts in the limit of the login.* RFC 9807 (5.2.2 and 6.3.2.2) derives one key for each account, and a registration uses it as a login does. So each start answers for one password of the caller's choice, and whoever holds an unlocked device with a fresh token could try guesses for up to 15 minutes. The first start after a finished login of the device is free, so an honest change does not wait. A finished change does not reset the count.
- `/auth/password/finish` does not need a `start` that the server remembers: the code keeps no state for it (`opaque.rs`).
- *No key is wrapped again.* B5.7 (`spec/SPEC.md:719`) has "plus an ARK re-wrap". The CEO's directive of 2026-12-28 (R-06) separates login from decryption, and ADR-017, point 2 (proposed), has the words for B5.7. **This rests on both.**

| Option | For | Against |
|---|---|---|
| **(a) Login and refresh with a proof without a token; the rest with a token (ruled)** | The RFC's form for a refresh; one new entry in code | A body of 4 KiB is read before the signature |
| (b) The device id in the path, `/auth/login/{deviceId}/start`, signed by `htu` | SCR-045's order stays: step 1 before any byte of the body | An id in a path, which proxies log; a refresh token must still be looked up in the body, before or after |
| (c) The refresh token in `Authorization`, with `ath` | SCR-045 as it is; only login is left without a token | Two kinds of token in one field; login needs the new entry anyway |
| (d) A login name in the login | What people expect | Names can be probed, and it opens nothing without a device |

| Option for reuse | For | Against |
|---|---|---|
| **(a) After a later pair was used, and 120 s more (ruled)** | A lost or late answer is harmless; the 120 is SCR-045's | One more state and a time to store; a theft inside the 120 s is not reported |
| (b) A repeat within some seconds | Common (*recalled*) | A number without a source |
| (c) By the letter of B5.7 | Nothing to add | Locks out honest devices |

*Judgment*, high confidence for the proof and the missing login name, medium for reuse. What would change it: the cryptographer of B6.9; a client on devices that the vault does not know.

### 6. Enrolment, device link and recovery: names only

Rests on ADR-009 (**proposed**). **Not to be built from this table.** Each prefix belongs to one identity of its point 2, so that "may reach only" is a check of the prefix. The proof is that of decision 5, with the signing key of the
invite, the link or the recovery identity (its point 3); the body names that identity and not a device.

| Path | Called by | Purpose |
|---|---|---|
| `GET /.well-known/inkfoldmail/enrol` | anybody | the plain page "install the app, then scan the code" (point 5) |
| `GET /.well-known/inkfoldmail/install` | an invited or recovering app | the signed install descriptor (point 5) |
| `POST /enrol/password/start` | invite | the first OPAQUE registration, first message |
| `POST /enrol/account` | invite | the binding, the device, the wrap and the OPAQUE record, in one call; it uses the invite |
| `POST /enrol/activate` | recovery identity | makes the account active (point 4) |
| `POST /link/create` | a registered device, with a token | makes a link |
| `POST /link/pending`, `POST /link/approve` | the same | reads the new device's signed keys; sends the sealed account key and the new device list |
| `POST /link/login/start`, `/link/login/finish` | link | the password login that the link needs (point 8). It gives no tokens |
| `POST /link/device`, `POST /link/collect` | link | sends the new device's signed keys; fetches what the trusted device sealed |
| `POST /recovery/wrap` | recovery identity | fetches the wrapped account key (point 9) |
| `POST /recovery/device` | recovery identity | adds the new device |
| `POST /recovery/password/start`, `/recovery/password/finish` | recovery identity | the new password |

**What blocks the bodies:** `spec/invite.md` is not written; how a wrap is tied to its reset (ADR-009, request 5); the bytes and the signer of the device list (T22, OP-10); the exception to INV-4; the edge's 36 hours (point 2). A reset and
a re-anchor have no path here, because ADR-009 marks parts of both as not settled.

*Judgment*, medium confidence for the names. What would change them: ADR-009 as accepted.

### 7. The WebSocket

**The handshake** is a request with a token, and rows 1 to 10 hold. The proof has `htm` = `GET`, **`htu` = the `https` form, `https://vault.example.org/jmap/ws`** and not the `wss` one, and the `bh` of no body. Steps 1 and 2 follow each other.
`Upgrade` and `Connection` are compared without case, and each may list more values, such as `keep-alive, Upgrade`.
Row 11 then asks for these: `Upgrade` has `websocket` among its values, `Connection` has `Upgrade` among its values, `Sec-WebSocket-Version` is `13`, there is a `Sec-WebSocket-Key`, and `Sec-WebSocket-Protocol` has `jmap` among its values. **A `Sec-WebSocket-Version` that is missing or not `13`: `400` `notRequest` with the field
`Sec-WebSocket-Version: 13`** (RFC 6455, 4.2.2, `rfc6455.txt:1240-1248`). The answer is `101` with `Sec-WebSocket-Protocol: jmap` and
no extension, so nothing is compressed.

- *Why `https`.* RFC 9449, 4.2, has `htu` as "The HTTP target URI", and the listener has one configured address. *Judgment*, high confidence.

**The end.** The vault closes the socket with code **1008** and no reason text (RFC 8887, 4.2, line 187, has it for expired credentials; its use for the other cases is ours):

- when the access token of the handshake expires or ends, so **after at most 15 minutes**; a new login of the device ends it at once;
- at once, when the device is revoked, the account is no longer `active`, the device logs out, or the same device opens another socket.

The standing and the account's state are also looked up before each `StateChange` goes out, so a signal that got lost inside the vault never lets a revoked device hear of new mail. After a 1008 the client refreshes if it must and
connects again. The handshake then tells it why, if something is wrong (in public mode row 1 may refuse without a reason, decision 3). A client that cannot read the refusal sends `GET /.well-known/jmap`: it gets the same refusal, or a nonce that serves for the socket too. What it missed comes with the first `StateChange` (SCR-053, decision 6).

| Option for the end | For | Against |
|---|---|---|
| **(a) When the token expires or ends, and at once for the other events (ruled)** | The right ends when its token does; T22, OP-15, and T20, OP-9, recommend it | A new handshake every 15 minutes or less |
| (b) Only at a revocation | Fewer handshakes | A token without an end; a lost signal is never repaired |
| (c) A new token sent over the socket | No new handshake | A second place that checks proofs |

*Judgment*, high confidence. What would change it: battery use measured on phones. Ping, deadlines and the number of sockets in all stay T20, OP-10.

### 8. `bh` for an upload of 72 MiB

**The client knows the whole body before it sends the first byte.** It seals the blob into a file, hashes it on the way, signs the proof and then sends the file. The vault checks step 1 before it reads a byte and hashes what it stores. After the last byte it does step 2.
Only then may the store commit. If step 2 fails, the reader of the body fails, and the store keeps nothing (T20a, deliverable 5).

```http
POST /jmap/upload/00010203-0405-0607-0809-0a0b0c0d0e0f HTTP/1.1
Host: vault.example.org
Authorization: DPoP example-access-token-1
DPoP: <a proof with the bh of the file>
Content-Type: application/octet-stream
Content-Length: 75497472
Expect: 100-continue
```

```json
{"accountId":"00010203-0405-0607-0809-0a0b0c0d0e0f","blobId":"b9f00102030405060708090a0b0c0d0e","type":"application/octet-stream","size":75497472}
```

- **`Expect: 100-continue`** (*observed*, RFC 9110, 10.1.1, `rfc9110.txt:4499-4512`): the vault sends `100` only when rows 1 to 12 have passed. So no code may read the body before that. A client that uses it and waits for the answer does not send 72 MiB for an old nonce. It may stop waiting and send (`rfc9110.txt:4468-4473`), so the vault must bear a body that comes after a refusal. A client may leave it out.
- **The token must live to the last byte** (SCR-045, "What the caller must do"). *Computed:* 75,497,472 bytes in 900 s are 83,886 bytes a second, about 0.67 Mbit/s. **On a slower line the largest upload cannot finish.** The client refreshes just before a large upload. That is
  the whole remedy in version 1.
- *No* `Content-Encoding`: `bh` is over the bytes as sent (SCR-045, decision 1), and the vault decodes nothing.
- A download has `Content-Type: application/octet-stream`, `Content-Disposition: attachment; filename="blob"` and a `Content-Length`. `Range` is ignored. `Store::open` gives no length today; T20c adds it.

| Option | For | Against |
|---|---|---|
| **(a) One hash of the whole, checked at the end (ruled)** | SCR-045 as accepted | A bad upload is noticed after 72 MiB |
| (b) Uploads without `bh` | One pass on the client | Changes B5.7 and SCR-045 |
| (c) Uploads in parts | Slow lines work | A protocol of our own, with its own table |

*Judgment*, high confidence. What would change it: members on lines slower than the figure above. Then (c), as a request of its own.

### 9. What a client may send over the WebSocket

SCR-053 left this open and T20 (OP-7) waits for it. The CTO has accepted it.

A client sends text messages of at most 4,096 bytes (T20, OP-10, recommends the number) that are exactly one of

```json
{"@type":"WebSocketPushEnable","dataTypes":["Mailbox","EncryptedEmail"]}
```

```json
{"@type":"WebSocketPushDisable"}
```

`dataTypes` must be there. It is `null` or a list of strings, and a name that the vault does not know is passed over (SCR-053: "If it asked for none of the two types, nothing is sent"). `pushState` is refused, because the vault never gives one.
**Anything else closes the socket: a binary message and every other valid text, an API request included, with 1003, a message above 4,096 bytes, counted after its fragments are joined, with 1009 (RFC 6455, 7.4.1, `rfc6455.txt:2561-2565`), a text that is not valid UTF-8 with 1007 (`rfc6455.txt:2546-2551`).** Ping, pong and close are not messages. RFC 8887 (lines 207-210) has 1003 for a binary frame; its use for
bad text is ours. The budget of the reader: 4,096 bytes, 2,048 items, depth 2 (*judgment*: more items do not fit in the bytes). T20c limits how many enable messages it takes (SCR-053), since each costs two reads.

| Option | For | Against |
|---|---|---|
| **(a) Two messages; anything else closes (ruled)** | One way for API requests, so one door and one place for proofs. B5.6: "carries `StateChange` only" (`spec/SPEC.md:712`) | RFC 8887, 4.3.1 (line 219), wants a problem details object for a bad request; a stock library that sends requests here fails |
| (b) Two messages; anything else gets a problem details object | Closer to the RFC | A second kind of message from the vault, against B5.6 |
| (c) API requests too | The whole RFC | The door, the limits and a proof for each request a second time |

*Judgment*, medium confidence. What would change it: a stock JMAP library in the client.

## A worked refresh

The key is the published one of RFC 8037, A.1, the nonce and the tokens are made up. *Computed:* the same script gives SCR-045's signing input and the signature in `crates/inkfold-authsvc/src/dpop/tests/published.rs`.

1. The client has no nonce. It sends the call with a proof that lacks `nonce` and gets:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: DPoP error="use_dpop_nonce", algs="EdDSA"
DPoP-Nonce: example-nonce-1
Cache-Control: no-store
X-Content-Type-Options: nosniff
Date: Tue, 29 Dec 2026 00:00:00 GMT
Content-Length: 0
```

2. It sends the call again. The body has 89 bytes:

```json
{"deviceId":"0f0e0d0c0b0a09080706050403020100","refresh_token":"example-refresh-token-1"}
```

| What | Value |
|---|---|
| Header of the proof | the 118 bytes of SCR-045's example |
| Claims, 180 bytes | `{"jti":"AAECAwQFBgcICQoL","htm":"POST","htu":"https://vault.example.org/auth/refresh","iat":1798502400,"nonce":"example-nonce-1","bh":"SmDuvdSh331D5x2pwOCkej3FLCQ4uZCvQ33UI5edx3A"}` |
| SHA-256 of the signing input | `cec768a046835afb463c02a7b9337499f647e9ab65933a61bddfc85425058494` |
| Signature | `7eDwrRVwL3wTFxpKZvyr_uZddniUKr82SS6qJ8sBqJKcIUo13DBmJSukVHEaeGelEHE0OJVlrbTQsIPamRySAQ` |
| The whole proof | 486 characters |

3. The answer is the pair of tokens of decision 5.

A refused API request, and one call refused among others:

```json
{"type":"urn:ietf:params:jmap:error:limit","status":400,"limit":"maxCallsInRequest"}
```

```json
{"methodResponses":[["error",{"type":"forbidden"},"c0"]],"sessionState":"_fIkOUlFz8r8WM1WTbcDiGmVLKBZys_zOCwEDRbU0FI"}
```

## The text the spec gains

**B4**, the row of `inkfold-jmap`: `axum` is removed (`spec/SPEC.md:358`). The HTTP server is `hyper` alone, in `vault-core`, for every path.

**Appendix B** (`spec/SPEC.md:1432`), the row HTTP: "axum and hyper" becomes "hyper".

**B5.6, "Capabilities"**, in the first point, "checked before body parsing" becomes "checked before any call runs" (T18, OP-6: the counts stand in the body). Added to it: "`maxSizeRequest` 1,048,576 and `maxConcurrentRequests` 4, for the API endpoint only (starting values). When the answers of a request are above 7,339,008 bytes, its later calls are not run and get `requestTooLarge`".

**B5.6, "Errors"**, added:

> The names, their levels and the HTTP status of each refusal are those of SCR-060, decision 3. In a problem details object a registered JMAP name has the prefix `urn:ietf:params:jmap:error:`. An account that is not the caller's gives `forbidden`. An id that an entry or a
> download is about gives `notFound` if it is not in the caller's account, whether it exists or not. `tooLarge` is reserved.

**B5.6, "Endpoints"**, added:

> The Session object is at `/.well-known/jmap`, the API at `/jmap`, upload at `/jmap/upload/{accountId}`, download at `/jmap/download/{accountId}/{blobId}/{type}/{name}` and the WebSocket at `/jmap/ws`. `type` is `application/octet-stream` and `name` is `blob`, always. No endpoint takes a query. The
> Session names one account, the caller's. A download serves a blob that a row of `email` names, and no other. Every answer has `Cache-Control: no-store`. The order in which a request is checked is that of SCR-060. For a request with an access token no byte of the body is read before the proof's first step has passed.
>
> A WebSocket is opened with an access token and a proof whose `htu` is the `https` address. The vault closes it when that token expires or ends, and at once when the device is revoked, logs out or opens another, or the account is no longer active. A client may send `WebSocketPushEnable` and
> `WebSocketPushDisable`; anything else closes it.
>
> The bytes of request bodies, of the values read from them and of unsent answers have one ceiling for the install, taken in the two shares of SCR-060, decision 2. An account holds at most one answer's share at a time.

**B5.7, "OPAQUE"**, added:

> Login is `/auth/login/start` and `/auth/login/finish`. It names a registered device and no login name. A password change is `/auth/password/start` and `/auth/password/finish`, with an access token that came from a login. It ends every open login of the account and no token, but no access token made before it counts as one
> from a login any more. A login finishes only if the stored record is still the one with which it started.

**B5.7, "Devices and tokens"**, added after the block of SCR-045:

> **A proof without a token** is used by login and by `/auth/refresh`. It has the claims of the proof above without `ath`, and one with `ath` is refused. Its key is that of the registered device that the body names, so the body, at most 4,096 bytes, is read before the proof is checked. A login never tells that a device is revoked, and it ends every earlier access and refresh token of the device. A refresh token counts as reused when it is sent,
> with a proof that holds, more than 120 s after a token of the pair that replaced it was first used. Within the 120 s it is refused and nothing is revoked. Before that first use the vault answers it with another pair, and the unused pair ends. A client takes only the answer to its latest refresh. A reuse revokes the device whatever the state of the
> account is. The 30 days of a refresh token count from its own making, and the vault remembers a spent one until its own end or that of the token that replaced it, whichever is earlier. A client whose newest refresh token is refused 30 days less 120 s or more after it got it, by the `Date` of the two answers, does not send an older one. A client runs one refresh at a time for the whole device, and keeps one older refresh token, the one that it sent to get its newest pair. A client whose access token has expired refreshes before it logs out, and it deletes its tokens only after the logout is done. A suspension ends no token.

**Appendix A**, added to the JMAP and authentication lines:

> Left out of 8620: `eventSourceUrl` and the event source, `createdIds`, result references, `Core/echo`, unknown members of a request (refused, not ignored), `title`, `instance`, `detail` and `description`, a body for `401` and `405`, long cache times, redirects, `accountNotFound` (`forbidden` stands for it), the suggested minimum of `maxSizeRequest`. Left out of 8887: requests, responses and request errors over
> the socket, `pushState`, compression. Of 9449: one form of refusal, that of section 9, for every endpoint; a refresh is a JSON object and not a form; one space after the scheme, and the scheme compared with case. Of 6749: the error object and `invalid_grant` (a bad refresh token is `401` `invalid_token`), the form
> with `grant_type`, and `Pragma`. Of 9110: `HEAD`, `501`, `421`, and a media type in another case or with parameters. Of 6455: an absolute address in the handshake. Of 8621: `Identity`, and all of `EmailSubmission` but `/get` and `/set`.

## Tests that the build cards must carry

Names carry the ids of the invariants. *Each side* means just below and just above a limit.

**T18b**
1. Each row of "A request with a token" by itself, with its exact status, header fields and body; and each neighbouring pair of rows that can occur together gives the earlier one. HTTP/1.0; no `Host`, two; a head too large, too late, and no HTTP: status, no body, or closed. `/jmap#x` is `/jmap`; `GET http://other/jmap` and `*` are unknown paths. Names of fields compare without case, in any order. `HEAD` on each path: `405`. A refusal after which the server closes has `Connection: close`, one after which it does not has none. Row 9 with each of the four account states that are not `active`. The order of the errors of one call, with calls that are wrong in two ways.
2. A match over all variants of `door::RequestRefusal` (*corrected*: it said `door::Refusal`), `dpop::Refusal`, `dpop::Error` and `inkfold_wire::Error`, without a wildcard arm, so that a new variant does not compile until it has an answer.
3. `inv_11_…`: another member's id, an unknown one, a malformed one and `install` give **equal bytes** but for `DPoP-Nonce` and `Date`, for each method of the table.
4. `inv_4_…`: each endpoint of decision 1 with a revoked, an unknown and a suspended caller; nothing behind row 14 has run. In public mode the revoked one fails at the handshake.
5. The Session: the writer, given all five names, gives the example byte for byte. The running server names only what it serves. `state` changes when the login name changes and not otherwise; a capability without a method is not there, and `using` with it is refused.
6. Requests: `createdIds`, an unknown member, an array for the object, 16 and 17 calls, 1,048,576 and 1,048,577 bytes declared and not declared, items and depth on each side; three calls with a bad one in the middle; answers on each side of 7,339,008 bytes, where the refused `/set` has changed nothing.
7. `inv_7_…`: a marker in the path, the query, each header field and the body is in no answer and no log line.
8. `Authorization` twice, with `Bearer`, with `dpop` in lower case (*no credentials*), with two spaces; `Application/JSON` and `; charset=utf-8`; `DPoP` twice; a refresh token as an access token.

**T20c**

9. Every variant of `ports::Refusal` over a real connection. An unknown blob, another account's and a malformed id, an upload and the blob of a submission: equal bytes. An id with `%`, an empty segment, one segment too many. Another `type` or `name`, and `/` for `%2F`: `404`.
10. Upload: one byte changed; a token that expires, a logout, a login, a device revoked and an account suspended while the body arrives. Each leaves no row, no charge and no file. The body is not read before row 13: a client that sends only header fields gets its refusal.
11. `Expect: 100-continue`: no `100` before row 12 has passed. A client that does not wait and sends the body after a refusal harms nothing.
12. WebSocket: `htu` with `wss` is refused; no `jmap`, no version; closed with 1008 at `exp`, at a revocation, a suspension, a logout, a login and a second socket; `connection: keep-alive, upgrade` and `upgrade: websocket, x` are taken; without a version, or with another than 13, the `400` has `Sec-WebSocket-Version: 13`; with the signal of a revocation dropped, no `StateChange` goes out.
13. Client messages: both forms; `null`, an empty list and unknown names; no `dataTypes`, `pushState`, an API request, a binary message, 4,096 and 4,097 bytes (1009), whole and in fragments; a text that is not UTF-8 (1007); a ping in between.
13a. Four answers of one account read a few bytes at a time: another account is served. The share shrinks to the real length, and ends at the deadline. A device revoked during the 5 s: `x:deviceRevoked`, and nothing has run. A body is taken while an answer waits.

**T22b**

14. The worked refresh, byte for byte. A proof with `ath` without a token, and one without `ath` with a token: refused. The body changed; the proof of `/auth/refresh` sent to `/auth/login/start`.
15. First nonce: no `nonce` gives a nonce only if the signature holds. Every answer after step 1 has exactly one `DPoP-Nonce`; the other refusals of rows 1 to 8 have none.
16. Refresh: every row of the table of live tokens. The answer lost once and twice; then the newest access token used, or in a second run the newest refresh token, and the old token sent 120 s later (refused, nothing revoked) and 121 s later (revoked). The same with a proof that does not hold: not revoked, and a pair
    "used" with a proof or a body that does not hold does not count as used. A token of an ended pair: *`invalid_token`*. Another device's token. After a logout and after a login: *`invalid_token`* and no revocation; after a login the older access token too.
    A refresh sent twice, the first copy handled after the second's pair was used: not revoked. Two refreshes at once with one token: one live pair. A reuse on a suspended account: revoked, `x:deviceRevoked`; an honest refresh there: `x:accountSuspended`, and the same token works when the account is `active` again. A token 30 days after its own making.
    *Corrected, new:* a spent token whose own end is later than that of the token that replaced it, sent after the end of the newer one: *`invalid_token`*, not revoked. With the test client: the vault's clock jumps 35 days ahead after a lost answer and is then set right: the kept token is not sent, and nothing is revoked. A logout with an expired access token: *`invalid_token`*; after a refresh the logout is `204`, and then no refresh token of the device works.
17. After a restart no old nonce is accepted (SCR-045).

**T22d**

18. A login end to end, with T21's client. A wrong password, an account without a record and one with a damaged record: `login/start` answers with the same status, header fields and length, and the same `429` at the same count. More than 30 logins and refreshes in an hour from one address: no `429` for the address. A refresh with 32 live access tokens: `429` `rateLimit` with the seconds; after them the same refresh token gives a pair. After a finished login the first `password/start` passes, a second at once is `429`, and so is a `login/start` of that device then, while another device of the account does not wait.
19. A finish without a start, twice, after 60 s, and after a second start. A revoked device at a login gets the bytes that a wrong signature gets, and so does one whose stored key is damaged.
20. A new password with a token from a refresh: refused. After a change the old password fails and the new one works, and the tokens still hold. After the change a token of an earlier login gets `x:passwordLoginNeeded`. A `login/start` that read the record before the change and stored its open login after it: `x:loginFailed`. A login of another device, started before the change and finished after it: `x:loginFailed`. A password `finish` without a `start` works.

**The client library (it needs a card)**

21. The answer to a refresh that was given up, or that began before a login, arrives late: it is dropped. Both tokens of the new pair get *`invalid_token`*: the kept one is sent, with the retries of decision 5, and the password is asked for only when it gets *`invalid_token`*, unless the `Date` rule of decision 5 holds: then the kept one is not sent (*corrected*). Two processes of one client that want to refresh together send one refresh. After a refresh with the token of the newest pair only that token is kept. A logout that gets no answer, `429`, `403`, `500` or `503`: the tokens are still stored; after `204` none is, the kept one included.

## What this does not decide

- The format, storage and key of tokens; how nonces are made, how long they live; the size of the cache (T22, OP-4, OP-7, O-35).
- What the rate limits count (T22, OP-12), which process checks what (T22, OP-6), the OPAQUE user id (O-34), and what unlocks `ServerSetup` (O-33).
- The other deadlines, the number of the install's ceiling, ping and the size of header fields (T20, OP-10).
- The arguments and results of the methods (SCR-061), and how admin methods pass the door (T18, OP-11).
- `min_client_version` (B5.12). A member of `urn:x-inkfoldmail:crypto` can carry it later.
- **A client in a browser.** ADR-020 (proposed) and B5.11 leave it out. No answer has a CORS field, and a page cannot set `Authorization` or `DPoP` on a WebSocket (*recalled*).
- Anything of decision 6 but the names.

## What still blocks the cards

| Card | Waits for |
|---|---|
| T18b | where a caller's `account.login` and role come from (T32; T18, OP-13) |
| T20c | deadlines and ceilings (T20, OP-10). The library is `hyper` 1.13.1 (G3, CTO, 2026-12-29); `allow inkfold-jmap … axum` leaves `xtask/layers.txt` with T18b, and `vault-core` gains its lines with T20c1 |
| T22b | who keeps *newest*, *replaced*, *used* and *spent*, and how a first use in `vault-core` reaches `vault-auth` in one transaction (T22, OP-6 and OP-8); O-35 |
| T22d | O-33, and **O-34 before the first registration**: the OPAQUE user id goes into every login, and a later change makes every record useless. What the rate limit counts (T22, OP-12) |

## Conflicts between texts

| # | Texts | Here |
|---|---|---|
| 1 | RFC 8620, 3.3 (line 942): a server "MUST ignore" unknown members of a request. B5.6: `deny_unknown_fields` | B5.6 |
| 2 | RFC 8620, 2, has `eventSourceUrl` and two limits. B5.6 has none of them | No event source. `maxConcurrentRequests` as suggested, `maxSizeRequest` smaller than the "Suggested minimum" (line 531) |
| 3 | B5.6 checks counts "before body parsing". They stand in the body | Corrected |
| 4 | B5.6 has `tooLarge`, the RFC `requestTooLarge` for a call and `limit` for a request | The RFC's for both; `tooLarge` is reserved |
| 5 | `door.rs` judges a device for each call; a revoked device has no business with any call | An answer for the whole request |
| 6 | RFC 8887, 4.3 and 4.3.1. B5.6: "`StateChange` only" | B5.6 |
| 7 | B5.7: "Reuse revokes the device." An answer can be lost or late | *Reused* is defined, with 120 s |
| 8 | B5.7: a password change has an ARK re-wrap. The CEO's directive on R-06; ADR-017 (proposed) | No re-wrap |
| 9 | **ADR-009, point 7** (proposed): an expired certificate reaches `Device/renewCert` only. That method needs an access token, and after 90 days offline the refresh token of 30 days has expired too, so the device must log in first | **Not solved.** Point 7 would have to allow `/auth/login/*` and `/auth/refresh` as well. Public mode only |
| 10 | ADR-009, point 8, and ADR-017, point 8 (proposed): a call on "the same connection" as a password login. HTTP clients share and reopen connections as they like | Here "a token from a login". For a link and a release it stays open |
| 11 | RFC 8620, 1.8: a vendor's capability "MUST be a URL". B5.6 has `urn:x-inkfoldmail:…` | B5.6 |
| 12 | RFC 9449, 5 and 8: a token endpoint answers a bad proof or nonce with `400` and a JSON body. Its section 9 has `401` and header fields | Section 9 for every endpoint |
| 13 | "A person will build a UI" (the task of this request). ADR-020 (proposed): "The web client" is deferred and "the pilot uses the command-line client"; B5.11: a web client is tailnet-only | An app outside the browser can be built on this. A page in a browser cannot, see above |
| 14 | RFC 8620, 6: an upload over the quota makes the server delete old unused uploads first. B5.6: `overQuota` | B5.6; T16c may do the RFC's part inside |
| 15 | RFC 9449, figure 7 (lines 604-606): a refresh is a form with `grant_type` and `client_id` | JSON with `deviceId` |
| 16 | RFC 6749, 5.2 (`rfc6749.txt:2500-2505`): a bad refresh token is `invalid_grant` | *`invalid_token`*, as for an access token |
| 17 | RFC 8620, 2.2 (lines 830-831): the Session is found "following any redirects" | No redirect: the proof signs the address |
| 18 | RFC 9449, 7.1 (line 843): `"DPoP" 1*SP token68`; the scheme is without case (RFC 9110, 11.1, `rfc9110.txt:4865-4868`) | `DPoP` in exactly this case, and exactly one space |
| 19 | RFC 8620, 3.6.1 (line 1082): an error answer SHOULD have a body | None for `401` and `405` |
| 20 | RFC 9110, 8.3.1 (`rfc9110.txt:2984-2991`): type and subtype are without case, and parameters may follow. `application/json; charset=utf-8` is common (*recalled*) | Refused: the exact text only, in lower case |
| 21 | B1.2, INV-4: the check stands "before routing" | Not at login and refresh, see the head of this request. The rule itself holds |
| 22 | B5.7: "30 attempts per hour per IP address" | Not used for login and refresh; SCR-062 carries it |
| 23 | B4 and Appendix B have `axum`; the CTO's G3 ruling of 2026-12-29 has `hyper` alone | `hyper`; both rows change with this request |
| 24 | RFC 9110, 9.1 (`rfc9110.txt:3794-3804`): GET and HEAD are a MUST for a general-purpose server, and an unknown method SHOULD be `501` | `405` with `Allow` for every method but the one of the path, HEAD included |
| 25 | RFC 6749, 5.1 (`rfc6749.txt:2433-2437`): an answer with tokens MUST have `Pragma: no-cache` beside `no-store` | `no-store` only; it does the work |
| 26 | RFC 8621, 1.3.2 (`rfc8621.txt:350-354`): `urn:ietf:params:jmap:submission` stands for `Identity` and `EmailSubmission` with their methods | `EmailSubmission/get` and `/set` only, with members of our own. A stock library that sees the name will call methods that answer `unknownMethod` |
| 27 | RFC 9110, 7.4 (`rfc9110.txt:2501-2519`): a request for another host is refused, `421` | `Host` is not compared; the proof binds the address |
| 28 | RFC 6455, 4.2.1 (`rfc6455.txt:1143-1146`): the handshake may name an absolute address | An unknown path |

## Effects elsewhere

- **SCR-045**: its text stands. "A proof without one is not defined here" gets its definition here. **SCR-053**: "Left out" is answered in decision 9. **SCR-061**: its 1.7 follows the order of decision 3, and its 10.1, point 6, "The client's half" of decision 5. **SCR-062**: the limit for each address.
- **T18**: OP-5, OP-6, OP-8 (all but the key of the table, AF-33) and OP-10 are answered; OP-7 for the request object. **T20**: OP-5, OP-7, OP-9 and OP-11. **T22**: OP-9 for login and refresh, OP-15, and the reuse part of OP-7. **AF-18** for everything but decision 6.
- `inkfold-wire` gains the names of decision 3, the problem details object, the Session, the Request and Response objects and the bodies of decision 5 (T02c and T02d). `vault-core`'s `Store::open` gains a length.
- **The access mode:** a change of it changes the base address, and a client learns the new one only by an invite or a link.

## Not checked

- Nothing was built and no server was run. No `cargo` command was run. The memory and its two shares were worked out, not simulated and not measured.
- SCR-062 was not read; only its subject was given.
- RFC 6455, 6749, 7807, 8621 and 9110 are pinned with this request in `vectors/third-party/jmap/`, and what rests on them was compared with their text on 2026-12-29. **Still *recalled*, because the text is not in the repository:** the statuses `429` and `431` (RFC 6585), how a template writes `/` (RFC 6570), the `400` for a missing or double `Host` and a target with a scheme (RFC 9112), `no-store` as such (RFC 9111), `Content-Disposition` (RFC 6266), `X-Content-Type-Options` (the Fetch standard).
- *Read in the source of released versions, not run:* `hyper` 1.11 to 1.13 sends `100` by itself when the body is first read. G3 has chosen `hyper` 1.13.1. What the library answers itself (row 1a), that it drops a `#`, and that it lets HTTP/1.0 and a missing `Host` through was measured for the server cards, not for this request.
- Whether each client platform keeps `%2F` in a path, and lets an app read `WWW-Authenticate` and set `DPoP` on a WebSocket.
- The time between KE2 and KE3 on a slow phone, against the 60 s.

## Draft row for `docs/company/decisions.md`

| 2026-12-29 | SCR-060 accepted: the HTTP binding of the client API. Eleven endpoints under `/.well-known/jmap`, `/jmap` and `/auth`, none with a query; a Session with one account and no event source; one order of refusals, with the RFC's names and three new ones; `401` speaks through `WWW-Authenticate` only. A login names a registered device and no login name. Login and refresh have a proof without `ath`. A refresh token counts as reused only 120 s after a token of a later pair was first used; a theft inside the 120 s is not reported. A reuse revokes the device before the account's state is answered. A login ends every earlier token of the device; a password change ends the account's open logins and no token, but no token made before it counts as one from a login. One listener and one base address; `hyper` alone, `axum` leaves B4 and Appendix B; the memory ceiling in two shares, one answer's share for each account. A WebSocket ends with its token, and at a revocation; a client may send two messages on it. The endpoints of enrolment, link and recovery are named and not specified. | CTO, under the CEO's delegation | No text gave the endpoints, so T18b, T20c, T22b to T22d and a client could not be built. | A query on the download; a login name in the login; a body for `401`; the letter of "Reuse revokes the device"; a socket that outlives its token; the RFC's 10,000,000 bytes for a request. | `maxSizeRequest` 1,048,576 is a judgment, below the RFC's suggested minimum. The vault needs one ceiling for bodies and answers (T20c); at 250 open accounts the budget of B1.3 leaves 5 MB for them. Three accounts together can fill the ceiling until the deadline of 300 s. For 15 minutes after a login the unlocked device can set a new password without the old one. The Fable 5.2 read is owed. An upload of 72 MiB needs about 0.67 Mbit/s. A device with an expired certificate cannot log in (ADR-009, point 7). Protected part (B5.6). Not reviewed by a cryptographer. |
