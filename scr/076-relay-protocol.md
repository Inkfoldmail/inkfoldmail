# SCR-076: The protocol of the push relay, for more than Apple

- Status: **proposed.** Not in force. The CTO read it on 2026-12-29 and accepts it only after a Fable 5.2 check of it. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. No independent check yet
- Spec sections changed: B5.8 ("Protocol", "Payload size", "Relay behaviour", "Web Push", "Fallbacks"); B2.3 (the row "Push handles"); B1.1 (FR-7)
- Protected parts touched (B0.9): none by name. The signature follows B6.5 and the rule of ADR-003, point 2 (**proposed**). B6.9 lists "the relay protocol"
- Invariants: INV-14 keeps its words. Decision 2 makes them literally true, which B5.8 today does not
- Human review needed: B6.9 before real mail. The CEO: H11 (how an install signs up), every provider account, and the relay's host (questions at the end)
- Sources: B5.8, B2.3, INV-14; O-32 (`spec/crypto.md:1071`); H11 and finding R-31 (`adr/000-decisions.md:246`); R-32; ADR-005, 010 and 020 (**proposed**); SCR-053, 061; SCR-066, points h and i (amended in pull request 117, **proposed**); the providers' pages, read 2026-12-29 and listed at the end

*Observed*: read in the named text or page. *Computed*: by [`076-relay-protocol.py`](076-relay-protocol.py), beside this file. It is not under `vectors/`, because a file there is a frozen contract with a line in `contracts.lock`; whoever accepts this request decides whether it moves there. *Worked out*, *judgment*, *recalled*: as in the other requests.
This takes the relay's protocol out of SCR-008, which is not written. The feature table stays there. It stands in for `spec/relay.md` (B11.3) until that is written.

## Summary

B5.8 names three calls, one provider and no bytes. The CEO wants apps on Mac, Windows, iOS and Android. This request gives a device registration that names its service, one signed request with exact bytes, one order of refusals, and the rule that ties a handle to an install. A push carries nothing: only padding of the fixed size. **A new platform changes the registration and the relay, and never the vault.**

## What each platform needs

| Platform | App open | App closed, **no provider** | App closed, with a provider | Provider account |
|---|---|---|---|---|
| Web page | socket, or a timer (`/changes`) | nothing. **By the CEO's choice of a page a closed page gets nothing**, and there is no Web Push in V1 | – | none |
| macOS | socket | an app that stays in the menu bar keeps its socket (*judgment*) | APNs, the same request as iOS | Apple |
| Windows | socket | an app that stays in the tray keeps its socket (*judgment*). Microsoft itself names "polling or your own custom socket implementation" as the way where push is not supported (*observed*, W1) | WNS | Azure, Entra app |
| Android | socket | a timer of 15 minutes or more, delayed while the phone sleeps; or a service that always runs, with a permanent notice and a cost in battery (*recalled*) | FCM. Needs Google's services on the phone (*recalled*) | Firebase |
| iOS | socket | only a refresh when the system chooses (*recalled*) | APNs | Apple |

So **iOS is the only platform where nothing dependable exists without a provider.** Android is second. Windows and macOS can ship without one.

What the providers ask of the relay (*observed* unless marked):

| | APNs (A1 to A3) | FCM (F1 to F6) | WNS (W1 to W3) |
|---|---|---|---|
| Address of a device | a token: "Don't make assumptions about device token size" | a registration token | a **URL**, new after 30 days; the app asks for one at each start |
| Our credential | ES256 key; a JWT, renewed between 20 and 60 minutes | service account; a JWT signed with **RS256**, traded for a token of at most 1 hour | client secret, traded for a token (86,399 s in the example) |
| Transport | **HTTP/2 only** | HTTPS; HTTP/1.1 is enough (*recalled*) | HTTP/1.1; no chunked body |
| Largest payload | 4,096 bytes | 4,096 bytes | 5,000 bytes |
| Longest storage | `apns-expiration` | 0 to 28 days | `X-WNS-TTL`; one toast is kept for a device that is offline by one paragraph, and "dropped if the device is offline" by another. **The page contradicts itself** |
| "This device is gone" | `410`; also `400 BadDeviceToken` and `DeviceTokenNotForTopic` | `404 UNREGISTERED`. `403 SENDER_ID_MISMATCH` too, but it can also be our own wrong credential, so the relay treats it as busy and raises an alert (card T40e) | `404`, `410` |
| Trap | a key serves the sandbox or production, not both | high priority is lowered if messages show no notice to the person | the relay must check that the host is under `notify.windows.com`, or it posts its token to a stranger. An app without package identity gets no push in the background. A packaged app must first be mapped by a request to Microsoft, handled weekly |

Not taken: **UnifiedPush** (Android without Google). The address is a URL that the app gives, and the message is Web Push (*observed*, U1), so it has the unguarded request of R-32 and RFC 8291 and 8292. Later, with Web Push.

## Decisions

### 1. Three calls

`https://relay.example.org` stands for the relay's **base address**: lower-case, no default port, no `/` at the end. HTTP/1.1 over TLS, and the relay ends TLS itself. JSON is read by `inkfold_wire::read`. Paths are compared byte for byte, and there is no query.

| Call | Who | Body | Answer |
|---|---|---|---|
| `POST /v1/installs` | the vault, once | `{"installPub":<32 bytes>,"hour":n,"counter":n}` | `200 {"installId":<16 bytes>}` |
| `POST /v1/handles` | the app | `{"service":s,"app":a,"token":t,"hour":n,"counter":n}` | `200 {"handle":<32 bytes>}` |
| `POST /v1/push` | the vault | `{"handle":<32 bytes>,"ct":c,"prio":"high","ttl":n}` | `204` |

Bytes are unpadded base64url (SCR-053). Bodies: at most 4,096 bytes each (*judgment*; a push has 3,162, *computed*).

- **`service`** is a closed list: `apns`, `apns-sandbox`, `fcm`, `wns`. A service that this relay has no credential for is refused with `serviceNotOffered`. So a relay without any account runs, and the app then uses its socket.
- **`app`**: 1 to 255 of `A-Z a-z 0-9 . -`, and it must be in the relay's own list for that service. This is B5.8's `bundle_id`.
- **`token`**: 1 to 2,048 visible ASCII characters (*judgment*). For `apns` and `apns-sandbox` only `0-9 a-f`, because it goes into a path. For `wns`: `https://`, a host that ends in `.notify.windows.com`, no user, no port, no `#`. Checked again right before each send. No redirect is followed.
- **`installId` is the relay's own random id.** It is not the `install_id` of SCR-049 and ADR-003, and not the `iid` of an invite: the relay must not learn which public install it serves. The same `installPub` gets the same id again, so a lost answer costs nothing.
- **B5.8's "sealed to the relay" is dropped.** The app speaks to the relay itself, over TLS that ends there. A seal inside adds a key, a label and a suite (half of O-32) and protects only against a host in front of the relay, which there is not. *Judgment*, medium confidence. What would change it: a relay behind somebody else's proxy, or option (b) of decision 3.

### 2. What a push says (INV-14)

INV-14: the relay "receives only `{handle, ct, prio, ttl}`". B5.8 puts `install_id` into the same object. **The body is now exactly the four.** Who sends stands in three header fields:

`Inkfold-Install` (22 characters), `Inkfold-Time` (seconds since 1970, decimal), `Inkfold-Signature` (86 characters).

- **`ct` is exactly 3,072 times the letter `A`**, which is 2,304 zero bytes. ADR-005 says "empty" and ADR-020 "keeps its fixed size and carries padding only"; both are proposed, and INV-14 is absolute, so the size wins. **The type can hold nothing else, and the relay refuses every other text.** Previews, if they return, change this line first.
- **`prio` is `high`** and nothing else in V1. **`ttl`** is 1 to 86,400 seconds: what is left of B5.8's 24 hours.
- **The relay does not pass `ct` on.** B5.8 wraps it as `"p"`. Nothing reads it, so the message to the provider is a constant (decision 6). *Judgment*, high confidence.

### 3. A handle belongs to one install

The CTO ruled that the relay binds a handle to an install, and R-31 asks for an expiry. Not ruled: how.

| Option | For | Against |
|---|---|---|
| **(a) The first valid push binds it (recommended).** The vault pushes once as soon as the app has given it the handle | Nothing new in the API: SCR-061 and the merged type stay. The first push also shows the member that it works | Until that push, whoever has the handle could take it. Only the app and its vault have it |
| (b) The vault registers for the app, signed | Bound from birth; the phone's address never reaches the relay; no open call, no second puzzle | `create` of `PushSubscription/set` changes; the token must then be sealed from the vault: O-32 returns |
| (c) The app names its install | – | No text gives the app the relay's id, and the relay cannot check the claim |

*Judgment*, medium confidence. What would change it: a cryptographer's review that wants the seal anyway; then (b).

- Handle: 32 random bytes. **The relay stores its SHA-256 only**, as SCR-062 does with tokens.
- A handle that no push has bound **ends after 24 hours**. A bound one ends **90 days after its last push** (*judgment*). A provider's "gone" ends it at once.
- Unknown, ended, and another install's: the same bytes, `410 gone`. The vault then drops it, and the app registers again when `PushSubscription/get` is empty (SCR-061, section 11).
- **The app** asks its provider for the token at each start. If it differs from the one it registered, or `get` is empty, it registers again.

The row: `handle_hash, service, app, token, install_id or nothing, created, last_used`, the times in whole **days**. B5.8's list, plus `service` and the install.

### 4. The puzzle

B5.8: "The proof of work takes about 30 s." The input was not given.

`SHA-256(label ‖ LP(base) ‖ LP(subject) ‖ LP(hour) ‖ LP(counter))` must begin with *n* zero bits. The label is `inkfoldmail/v1/relay-work`; `LP` is the length as a big-endian `u64` and then the bytes; `hour` (Unix time divided by 3,600) and `counter` are big-endian `u64`.

- `subject` for an install: `install` and then `LP(installPub)`. For a handle: `handle`, `LP(service)`, `LP(app)`, `LP(token)`.
- *n*: **26 for an install, 20 for a handle** (*judgment*, not measured). Card T40a measures both on the vault's smallest platform and says what "about 30 s" needs. A phone should take a second.
- `hour` is the relay's own, or one beside it. **One solution makes one handle:** its hash is unique in the table until its hour has passed. Without that one puzzle could fill the table.
- This is H11's default. **H11 is the CEO's and open.** If he wants another way to sign up, this decision falls and nothing else.

### 5. The signature

Ed25519 by the install key (K-46), over

`inkfoldmail/v1/sig/relay-push ‖ LP(installId) ‖ LP(base) ‖ LP(time) ‖ LP(body)`

with `time` as a big-endian `u64` and the body as sent. Checked strictly. The time may differ by 300 s. **No list of seen requests:** a repeat inside 300 s makes one more "New message" at most, under the limit for each handle. `base` stops one relay from using a request at another.

**Worked example** (*computed*; the seed is public and disposable, SHA-256 of `inkfoldmail public test seed relay 1`):

| | |
|---|---|
| `installPub` | `5V8-Gfws8x9GGu_--8IL1AFvcMRI4M-FmB7QMU2cCDQ` |
| `installId`, bytes `00` to `0f` | `AAECAwQFBgcICQoLDA0ODw` |
| base, time | `https://relay.example.org`, `1798545600` |
| body | `{"handle":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","ct":"AAA…A","prio":"high","ttl":86400}`: 3,162 bytes, SHA-256 `7e9c533eb1d52eec619e195ef7d7b97215d88e0d6997b57d005ee99103421f3a` |
| signed bytes | 3,272 bytes, SHA-256 `b029254de8e30b5918b8536294ea71bb05c451704682011085af0268e89e6c72` |
| `Inkfold-Signature` | `NfjDqgWaM9gWyJZREZDj_Ztotactimwc2dPgk-tlfBn8jBQfjAhRRiKc8mJay6tqbpXRLX8x87qMrW9wnGT8Cg` |
| puzzle of the install, 16 bits for the test, hour 499596 | counter `29020`, hash `00003d0cf80201e19f4037e2135b459c1ba1c5a86d49160a9f8d32e8954f8519` |
| puzzle of a handle (`apns`, `org.example.mail`, 64 zeros) | counter `23014`, hash `0000f182fcf776b353360d7194246f50accf09939dd7f3a3b62834d4ae93b8f1` |

### 6. What goes to the provider

Constants. The only parts that change are the address of the device, the topic and the end of the storage time.

| Service | Body | Fields |
|---|---|---|
| APNs | `{"aps":{"alert":{"title":"New message"},"mutable-content":1}}` | `apns-topic` = `app`, `apns-push-type: alert`, `apns-priority: 10`, `apns-expiration` = now + `ttl`, `apns-collapse-id: new-mail` |
| FCM (field names *recalled*) | `{"message":{"token":…,"notification":{"title":"New message"},"android":{"priority":"HIGH","ttl":"…s","collapse_key":"new-mail"}}}` | – |
| WNS | `<toast><visual><binding template="ToastGeneric"><text>New message</text></binding></visual></toast>` | `X-WNS-Type: wns/toast`, `X-WNS-TTL` = `ttl` |

A visible notice each time, not a silent one: FCM lowers senders whose messages show nothing. With `mutable-content` the app's own extension can fetch the message and show its sender: the client's choice, and no provider sees it. English only for now; the app's own text replaces it where its extension runs.

### 7. The order of refusals

Body `{"error":"<name>"}`; `Cache-Control: no-store`; nothing of the input in it.

| # | Checked | Answer |
|---|---|---|
| 1 | path; method | `404`; `405` with `Allow` |
| 2 | `Content-Type`, length | `400 badRequest` |
| 3 | push only: the three fields, once each, in form | `400 badRequest` |
| 4 | push: the install is known | `401 unknownInstall` |
| 5 | push: the time | `401 clock`, with `Date` |
| 6 | push: the signature | `401 badSignature` |
| 7 | the body as JSON of the exact type | `400 badRequest` |
| 8 | installs and handles: the address's limit; the service; the app; the puzzle | `429 tooMany`; `403 serviceNotOffered`; `403 unknownApp`; `403 badWork` |
| 9 | push: the limit of the install | `429 tooMany` with `Retry-After` |
| 10 | push: the handle | `410 gone` |
| 11 | push: the limit of the handle | `429 tooMany` with `Retry-After` |
| 12 | the provider | accepted: `204`. Gone: the row is deleted, `410 gone`. Busy, failed, or our credential refused: `503 later` with `Retry-After` |

The relay waits for the provider's answer and keeps no push. **The queue is the vault's.** Every other fault: `500 fault`.

### 8. Limits

- For each install: B5.8 has `1,000 + 20 × accounts`, at most 10,000. **The relay does not know the number of accounts**, and nothing should tell it. So one number for all: **6,000 a day**, B5.8's formula at the tested 250 accounts (*worked out*). Burst 10 a second and 1 a second for each handle, as B5.8.
- For each network address (a whole `/64` for IPv6): 30 registrations an hour (*judgment*), in memory only. No address is stored or logged.
- Rows in all: a setting. When it is reached, new registrations get `503 later` and pushes go on.

## Tests that the build cards must carry

1. The worked example byte for byte, both ways. Swapped label, base, time, install, one byte of the body: `badSignature`.
2. `inv_14_…`: the body has exactly four members, each missing, doubled or added one is refused; `ct` of 3,071 and 3,073, and 3,072 with one other letter, are refused; no public function makes another `ct`.
3. Each neighbouring pair of rows of decision 7 that can occur together gives the earlier one.
4. A handle: bound by the first push; the same bytes for unknown, ended and another install's; not bound by a push whose signature fails. 24 hours, 90 days, each side.
5. A puzzle used twice; of the wrong subject; hour two off; one bit short.
6. A `wns` token whose host is `notify.windows.com.example.org`, `examplenotify.windows.com`, has a user, a port or another scheme: refused at registration, and again when the stored row was changed. An `apns` token with `/` or `..`: refused.
7. A provider that redirects, never answers, answers without end, says gone, says busy. A redirect is not followed and the credential goes nowhere else.
8. `inv_7_…`: a marker in the token, the handle and each field is in no answer and no log line.
9. Two pushes for different mail give the provider equal bytes, but for the end time.

## What this does not decide

Where the vault keeps a handle and what wakes a device (SCR-077); the relay's own keys and files, its name and its certificate; the app's side of each provider; previews; Web Push and UnifiedPush; a relay that somebody else runs (B5.8 allows it, with an app of their own).

**RS256 for Google's service is not ruled.** The spec names RSA with SHA-256 for DKIM only (B5.4). The pilot has no push through Google (the CTO, 2026-12-29), so the row `fcm` stays a proposal and card T40e is held. The rest of this request does not need it.

## The CTO's rulings that this request rests on (2026-12-29)

- The socket comes first. The relay and the providers are not needed for the pilot (H11), so their cards come after sending and receiving mail.
- `ed25519-dalek` is allowed in `inkfold-pushsvc` and `inkfold-relay`. The layer line comes with the first card that needs it.
- Every new package is ruled at G3 with the card that first needs it.

## The text the spec gains

For B5.8, "Protocol", in place of the three points:

> 1. The vault registers once: `POST /v1/installs {installPub, hour, counter}` → `{installId}`. A proof of work takes about 30 s. No email address is needed.
> 2. The app registers its device: `POST /v1/handles {service, app, token, hour, counter}` → `{handle}`, a 256-bit value. `service` names the platform's push service: `apns`, `apns-sandbox`, `fcm` or `wns`. The app gives only the handle to its vault through `PushSubscription/set`.
> 3. The vault sends a push: `POST /v1/push {handle, ct, prio, ttl}`. The install id, the time and an Ed25519 signature over both, the relay's address and the body stand in header fields. The first valid push binds the handle to its install.

"Payload size": "`ct` is exactly 3,072 bytes of base64url text. While previews are deferred it is all zero bytes, and the relay refuses any other and does not pass it on." "Relay behaviour": the row, the ends and the limits of decisions 3 and 8; "The relay sends a constant text to every service." "Web Push" gains: "Not in the first version."
B1.1, FR-7: "push through the relay to the platforms' push services, and by WebSocket while a client is open." (SCR-066 as amended may bring the same words; one of the two carries them.)
B2.3, "Push handles": "vault; relay (hash of the handle → token map)". The vault's half is SCR-077's.
`spec/crypto.md`: labels `inkfoldmail/v1/sig/relay-push` and `inkfoldmail/v1/relay-work`; O-32 answered, K-66 falls away.

## Draft row for `docs/company/decisions.md`

| 2026-12-29 | SCR-076 accepted, for building with test keys only: the relay's protocol. A device registers with its push service (`apns`, `apns-sandbox`, `fcm`, `wns`); a push is the four members of INV-14, `ct` all zero bytes, and is signed in header fields; the first valid push binds a handle to its install; the relay stores the hash of a handle and sends every service a constant text. How an install signs up (H11) and every provider account stay the CEO's. | CTO, under the CEO's delegation | The CEO named four native platforms and B5.8 knows Apple only. | The vault registers for the app; a seal inside TLS; Web Push. | Not reviewed by a cryptographer (B6.9). |

## Not checked

FCM's field names and that HTTP/1.1 is enough there; which characters an FCM token has; the time of the puzzle; whether APNs shows one notice for a repeated collapse id on every system; battery and background rules of Android and iOS (*recalled*); prices of Azure. Nothing was sent to any provider.

**Pages read on 2026-12-29.** A1 to A3: developer.apple.com, "Sending notification requests to APNs", "Handling notification responses from APNs", "Establishing a token-based connection to APNs". F1 to F6: firebase.google.com, "send/v1-api", "message-priority", "setting-message-lifespan", "set-message-type", "ErrorCode", "pricing"; and developers.google.com, "Using OAuth 2.0 for server to server applications". W1 to W3: learn.microsoft.com, "Quickstart: Push notifications in the Windows App SDK", "WNS overview", "Push notification service request and response headers". U1: unifiedpush.org, Android specification 3.1.0. Google's, Apple's and UnifiedPush's pages were read through a summarising reader, so their short quotes should be compared once more before release.
