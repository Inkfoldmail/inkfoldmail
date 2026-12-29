# SCR-066: A client in a browser, and what the server needs for it

- Status: **proposed.** Nothing here is in force and nothing here is built. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO
- Spec sections changed: B1.1 (FR-7), B5.6 ("Endpoints"), B5.7 ("Devices and tokens"), B5.8 ("Web Push", "Fallbacks"), B5.11 ("Web client")
- Protected parts touched (B0.9): the cryptographic design, because change 3 opens a WebSocket without a proof of its own, with a ticket that a proof has fetched. The error model of B5.6 is not touched: no new error name
- Invariants: none is changed. Two ways to serve a web page conflict with INV-3, INV-2 and INV-12. They are not proposed: see "Conflicts with invariants"
- Human review needed: the CTO under the CEO's delegation. B6.9 lists the DPoP profile, so the cryptographer's review stays owed before real mail. The questions at the end are the CEO's
- Sources: the CEO's words of 2026-12-29; CTO decision H40 (`adr/000-decisions.md:464`); finding RC-19 (`spec/review/second-review/recovery.md`); findings R-32 and AF-25; ADR-009, 017 and 020 (**proposed**); SCR-007, 045, 053, 060, 061, 062, 064 and 065; the code of card T20c1 on `main` at `ae7f2f4`

*Observed*: read in the named text. The web standards were read on 2026-12-29: the Fetch, WebSockets and Storage standards (whatwg.org), Web Cryptography Level 2, Web Locks and CSP Level 3 (w3.org), RFC 6455 and 9449, and MDN with its table of browser versions. *Worked out*: a step of logic. *Computed*: by a throwaway script. *Judgment*: an opinion. *Recalled*: from memory.
"Extension" means a browser extension, "page" a document that a web server sent.

## Summary

The CEO decided on 2026-12-29: "UI is for a browser and a native app for mac/windows/ios/android". That replaces H40, which kept a web client out because whoever serves its code can take a member's key.
The words name the platforms and no more. **Every technical point below is a proposal for the CTO to rule.**

The proposal in five sentences. The browser client is a **packaged extension**, so that neither the vault nor the edge ever sends its code. It is a full enrolled device, on the private network only, and it joins by a device link. The server gains one endpoint, which gives a ticket for the WebSocket, and nothing else: no CORS, no cookie, no page. The vault's certificate must be one that browsers accept, with the same key that native apps pin. Push for browsers waits.

**The point the CEO must hear first:** an extension opens in a browser, but it has to be installed once. If "a browser" was meant as "open an address on any computer", no form of that keeps today's promise. Point a says what the promise would become.

## a. Who serves the code

A client in a browser holds the account key (ARK) while it works. Whoever can change the bytes of its code can read that key and all mail of the member.

| Who delivers the code | What "zero access" becomes for a member who uses it | Verdict |
|---|---|---|
| **1. The vault** | *"The server cannot read your mail unless whoever controls it changes the page."* Whoever has the vault's host can do that for one member, once, at any load of the page, and it leaves no trace that the member would see. The vault is the party that zero access is a promise against | **Conflicts with INV-3** (RC-19 says so) and, where that person is an owner or admin, with INV-12 and ADR-017, point 8. Stopped here |
| **2. The edge** | The same, for the host that faces the Internet. It would add stored mail to what a taken edge can read | **Conflicts with INV-2 and INV-10.** Stopped here |
| **3. A separate static origin** | *"Neither your server nor the edge can read your mail. Whoever runs the site that sends the app can, at any load."* Run by the operator, it is the operator again: as 1. Run by the project, one host could take the keys of the browser users of every install | Possible, weaker. Needs the CEO (a public service) and point b2 |
| **4. A packaged extension** | *"Neither your server nor the edge can read your mail. You trust the publisher of the app, its store and your browser."* That is the promise of a native app | **Recommended** |

**What lowers the risk:**
- The code comes from another party than the one that stores the mail (3 and 4).
- One signed package for everybody, installed and not loaded anew each time (4). An attack on one member then needs the store or the publisher. An update can still bring bad code: that risk stays, as for every native app.
- A reproducible build, so that others can compare the package in the store with the source. It helps only if somebody compares.
- All code inside the package, and none fetched. The extension's policy is `script-src 'self' 'wasm-unsafe-eval'; object-src 'none'` (*observed*, MDN: extensions need `'wasm-unsafe-eval'` for WebAssembly).

**What does not lower it, against the host that sends the page:** a Content-Security-Policy, hashes of scripts (SRI), a hash shown in the page, a service worker that keeps the code, open source. That host sends the policy, the hashes and the code, and can change all three together (*worked out*). They help against injected content and against a third host, which is another risk. CSP itself says that it "is best used as defense-in-depth" (*observed*, CSP Level 3).

**What 4 costs** (*recalled* where not marked):
- It must be installed. There is no use on a borrowed computer, which for a key that opens all mail is also a gain (*judgment*).
- A listing in each store needs an account, and some cost money. That is the CEO's. A build loaded by hand in the developer mode of a browser needs no account, and is enough for development.
- Safari takes an extension only inside an app.
- Phones: the table of MDN has no host permissions for Chrome on Android (*observed*). On phones the native app is the client.

*Judgment*, high confidence that 1 and 2 break the promise; medium for 4 over 3. What would change it: the CEO wants an address to open, and accepts the sentence of row 3.

**The extension asks for little.** One host permission, for the vault's base address, asked for when the member enters that address (`optional_host_permissions`), and `unlimitedStorage`. No content script, no access to tabs or other sites, no `storage.sync`. Chrome and Edge 137, Firefox 129 or Safari 17 at least (*observed*, MDN's table: the first with Ed25519). An older browser is refused with a plain sentence; there is no second algorithm.

## b. Same origin or CORS

*Observed* in the merged code (`http/path.rs`, `http/answer.rs`): `OPTIONS` on a known path is `405`, no answer has a CORS field, and `Origin` is not looked at. So today a page of any other origin gets nothing.

**b1. For the extension: no change.** With a host permission an extension's own pages have "fetch access to those origins without cross-origin restrictions, but not for requests from content scripts" (*observed*, MDN). It can read `DPoP-Nonce`, `WWW-Authenticate`, `Retry-After` and `Date` as a native app can (*worked out*; to be shown in each browser before the client is built on it). The client sends every request with `credentials: "omit"` and `redirect: "error"`.

**No CORS field is the rule, and a test keeps it.** The proposal is not to build b2.

**b2. If the CEO chooses a separate origin (row 3).** Exact, so that it can be judged. A setting `web_origins` in the signed configuration, empty by default: complete origins such as `https://mail-app.example.org`, compared byte for byte. Never `*`, never `null`, no pattern.

| Request | Answer |
|---|---|
| `OPTIONS` on a path of the table, exactly one `Origin` that is on the list, exactly one `Access-Control-Request-Method` with the method of that path. Between rows 1b and 2 of SCR-060, decision 3, so also while the vault does not serve | `204`, no body, the three fields of every answer, and: `Access-Control-Allow-Origin: <that origin>`, `Access-Control-Allow-Headers: authorization, content-type, dpop`, `Access-Control-Max-Age: 600`, `Vary: Origin` |
| Any other `OPTIONS` | `405`, as today, without a CORS field |
| Any other request with exactly one `Origin` that is on the list | the answer of today, a refusal too, and: `Access-Control-Allow-Origin: <that origin>`, `Access-Control-Expose-Headers: DPoP-Nonce, WWW-Authenticate, Retry-After, Date`, `Vary: Origin` |
| No `Origin`, or another one | the bytes of today |

- `Authorization` must be named: `*` does not cover it (*observed*, Fetch, "CORS non-wildcard request-header name"). `GET` and `POST` need no `Access-Control-Allow-Methods` (*observed*: they are safelisted). `Date` must be exposed: it is not among the safelisted answer fields (*observed*), and the clock rule and the kept refresh token (SCR-060, decision 5) need it.
- `Access-Control-Allow-Credentials` is never sent. There are no cookies.
- What `hyper` answers itself (row 1a) has no CORS field, so a page sees a network error there.
- *Cost:* a preflight belongs to one address, so each blob costs one more request. 600 s is *judgment*. A page on a public address that calls a private one may meet a permission question of the browser (*observed* on MDN: a `local-network` permission since Chrome 145; not tried).
- *It cannot work in public mode:* a preflight carries no client certificate (*observed*, Fetch: credentials are "HTTP cookies, TLS client certificates, and authentication entries", and a preflight is sent without them), and B5.11 wants the certificate before any HTTP byte.

*Judgment*, high confidence. What would change it: a browser that does not give an extension those four fields.

## c. The WebSocket

*Observed* (the WebSockets standard): a page, and an extension's page too, gives `new WebSocket` an address and a list of subprotocols, and no header field. The browser sends cookies with it, and `Origin`.

| Option | For | Against |
|---|---|---|
| **(1) A ticket, used once, in `Sec-WebSocket-Protocol` (recommended)** | The refusal comes before `101`, as today. The access token never leaves `Authorization` | One endpoint and one small table in memory |
| (2) The access token in the subprotocol | No endpoint | A token without its proof: this gives up what DPoP is for |
| (3) A ticket or token in the address | Common | A query is refused (SCR-060, rule 2), and addresses land in logs and histories |
| (4) The proof in the first message | No endpoint | A socket is open before anybody is known; a second place that checks proofs (SCR-060, decision 7, option (c), refused that) |
| (5) A cookie | Browsers send it | The first ambient credential, so every site could try; a third-party cookie from an extension |
| (6) No socket: ask `/changes` on a timer | No change | Late mail or many requests. It stays the fallback until T20c4 |

**The ticket.** `POST /jmap/ws/ticket`, a request with a token like any other: all rows of SCR-060, decision 3, with the header rows and the 4,096 bytes of `/auth/password/*`. The body names the origin of the document that will open the socket:

```json
{"origin":"chrome-extension://abcdefghijklmnopabcdefghijklmnop"}
```

*Computed:* 64 bytes, and the proof's `bh` is `HzY2PvSTj-Fa0edAQouAoghsnL-L8vGM9mDYnskuT9w`. The answer is `200`:

```json
{"ticket":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}
```

- 32 random bytes from the system's source in unpadded base64url, 43 characters, the form of a token (SCR-062). It holds for **30 s** and **once**. One for each device: a new one replaces the old. The vault keeps its SHA-256, in memory only, with the caller, the end of the access token and the origin. A restart forgets it. It is in no log (INV-7).
- `origin` is 1 to 255 visible ASCII bytes and not `null`. Anything else, an unknown member too: `400` `notRequest`. The reader's budget: 4,096 bytes, 4 items, depth 1 (INV-5).
- The request counts as a use of the token pair, as any does.

**The handshake with a ticket.** Rows 1 to 4 as today. A request that has **no** `Authorization` and no `DPoP`, and has exactly one subprotocol value that begins with `ticket.`:

```http
GET /jmap/ws HTTP/1.1
Host: vault.example.org
Origin: chrome-extension://abcdefghijklmnopabcdefghijklmnop
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: <24 characters>
Sec-WebSocket-Protocol: jmap, ticket.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8
```

| In place of | Check | Refused when | Answer |
|---|---|---|---|
| rows 5 to 7 | the ticket | unknown, used or older than 30 s; **not exactly one `Origin`, or one that is not byte for byte the text of the ticket request** | `401`, *`invalid_token`* |
| rows 8 and 9 | the token of the ticket, the device and the account, looked up now (`still_allowed`) | ended or expired; revoked; not `active` | rows 6, 8 and 9 |
| row 11 | the fields of the handshake | as decision 7 | as decision 7 |

- **A ticket is spent when it is first looked up**, whatever comes after.
- The answer is `101` with `Sec-WebSocket-Protocol: jmap`. **The ticket is never sent back**, and there is no `DPoP-Nonce`, because there was no proof. The browser asks for no more than one value from its list (*observed*).
- From then on decision 7 holds without a change: the socket ends with the access token that fetched the ticket, and at the same events. One socket for each device.
- With an `Authorization` field everything is as today, `ticket.` or not. **A native app changes nothing.**
- *What the check of `Origin` gives.* Nothing here is sent by the browser on its own, so another site has nothing to misuse. The check adds that a stolen ticket is of no use to a script of another origin. A program outside a browser can send any `Origin` (RFC 6455, 10.2), so it is no proof of who asks. A list of allowed origins would not work: Firefox gives an extension another random origin in every browser (*observed*, MDN).
- *Why the origin stands in the body:* it is signed there, by `bh`. Whether a browser sends `Origin` with an extension's `POST` differs (*recalled*).
- *What a thief of the ticket gets:* for 30 s, and only if the client has not used it, one socket that says that something changed. No mail and no call.
- A page cannot read the refusal of a handshake (*observed*). It asks for one new ticket, and that ordinary request tells it what is wrong.

*Judgment*, high confidence for the ticket, medium for 30 s. *Not verified:* the exact `Origin` that each browser sends from an extension. T20c4 records it from real browsers before the format is taken as settled. If one sends `null` or none, that browser uses option (6).

## d. DPoP in a browser

SCR-045 stands without a change: Ed25519, `EdDSA`, the same claims.

- **The key.** `generateKey({name:"Ed25519"}, false, ["sign","verify"])`. The private key is not extractable: a script can use it and cannot read it. It is stored as a `CryptoKey` in IndexedDB (*observed*: Web Cryptography expects that). *What this does not do:* a bad script in the client can sign while it runs, and Web Cryptography "does not define any specific mechanisms for the storage of cryptographic keys". So the files of the browser profile may hold the key in the clear, and whoever copies the profile may have the device. No promise of hardware protection.
- *Safari* makes randomised Ed25519 signatures (*observed*, MDN's note). They are to pass `verify_strict` like others (*worked out*, not run). A test must not compare signatures byte for byte there.
- **The nonce and the clock.** `DPoP-Nonce` and `Date` are readable (point b1). The client keeps the last nonce and one clock offset, from `Date`, in the shared store. It never changes the claim to the computer's clock when the offset is known.
- **Several tabs.** They are one device, with one store in the extension's IndexedDB.
  1. Every login, refresh and logout runs under one exclusive Web Lock, `inkfold.tokens`. `steal` is never used. Under the lock the client first reads the store again: another tab may have refreshed already.
  2. Before it sends, it stores the number of this try. It takes an answer only if that number is still the stored one. So a late answer is dropped, as SCR-060, decision 5, wants.
  3. The new pair is stored with `durability: "strict"` before it is used, with the `Date`, and the one older token is kept: all of "The client's half" of SCR-060, decision 5, as it stands.
  4. A tab that is closed loses its lock (*observed*, Web Locks). The next holder finds a try without an answer and repeats it with the same refresh token and a new proof. SCR-060 allows this, and no device is revoked for it.
  5. One tab holds the socket, under a second lock, and tells the others through a `BroadcastChannel`.
- **A lost answer means "not known"**, in a browser too (SCR-060, row 16; `docs/api/ui-endpoints.md`, 8.7). A browser may send a request again by itself when a kept connection breaks (*recalled*). The copy has the same proof, so it is refused with *`invalid_dpop_proof`*. **After a `POST /jmap` whose answer was lost, that refusal does not say that nothing changed.** The client follows 8.7 before it signs a new one. It writes down in the shared store that a `/set` is on its way before it sends it, and takes the mark away with the answer. A tab that finds a mark whose owner is gone does the same: it reads the changes first and never simply sends again. No layer of the client repeats a `POST` by itself. A service worker does not stand between the client and the vault.
- **Private windows and copied profiles.** A private window has another store and so is another device; the client refuses to enrol there. A profile that is copied or put back from a backup holds old refresh tokens. That is a reuse, and the vault revokes the device (B5.7). The help text says so.
- *The password.* Argon2id with 64 MiB runs in WebAssembly, between `start` and `finish`, which have 60 s. **Not measured.** The client's first card measures it before anything else.

*Judgment*, high confidence.

## e. The long-term keys, and what a browser is

| Option | What it means | Verdict |
|---|---|---|
| **(1) A full enrolled device** | One of the 16. It has its own device key, holds the ARK and is in the signed device list | **Recommended**, for the extension |
| (2) A session: the ARK in memory only | It needs a hand-over from a trusted device at every start. INV-4 still wants a registered device key, so it is a device all the same, which forgets | Not proposed. The only sound form for a page of row 3, whose storage a browser may clear |
| (3) A new kind of device with fewer rights | Every device holds the ARK, and with it the signing key (ADR-017, point 6), so fewer rights would be a rule that only the vault enforces | Not proposed |

- **It joins by a device link only** (ADR-009, point 8, proposed). No invite and **no recovery words in a browser**: the words can replace every key of the account, for good, and the browser is the platform with the weakest storage (*judgment*). So the first device of an account, a recovery and a reset need a native app or the command-line client. Without a camera the member pastes the `inkfoldmail://` link. *Open:* ADR-009, point 8, ties the link to a password login on "the same connection". No code in a browser chooses its connection. SCR-060 has this as conflict 10, and the text of the link has to settle it for every client.
- **Where the ARK lies at rest is not decided for any platform** (O-08 in `spec/crypto.md`). It is not decided here. Input for O-08, *not reviewed by a cryptographer*: Web Cryptography Level 2 has no XChaCha20-Poly1305 (*observed*: the text does not have the name). It has HKDF. So option (a) of O-08 could keep the random secret as a non-extractable HKDF key in IndexedDB, and derive the key of B6.1 from it for the WebAssembly code. That uses the primitives of B6.1 and no other. It stops a script from reading the secret and does not stop one from using it. Until O-08 is answered a browser client holds test keys only.
- **Storage can go.** A page's data may be cleared when space is short, and Safari deletes what scripts stored after seven days without a visit, when its tracking prevention is on (*observed*, MDN). `navigator.storage.persist()` lowers the first. An extension with `unlimitedStorage` gets lasting storage in Firefox (*observed*); Chrome and Safari were not verified. Removing the extension deletes it (*observed* for `storage.local`).
- **When it is gone,** the browser is a lost device: the member links it again and revokes the old entry. No mail is lost, because it is on the vault. Drafts and what exists only there are lost. The client says so at the link, and an account should not have a browser as its only device.

**The invariants:**

| Invariant | With the extension |
|---|---|
| INV-3 | Holds. The vault sends no client code and links no unwrap code |
| INV-4 | "Every state-changing call is bound to a registered, non-revoked device key". Holds. The handshake with a ticket has no proof of its own, but it changes no stored state: it opens a socket that only says that something changed. It is still bound to the device, which signed for the ticket, and the device is looked up again. The second column of INV-4 ("DPoP-verifying middleware (RFC 9449) before routing") does not hold for that one handshake, as SCR-060 has it for login and refresh. If the CTO reads INV-4 as covering the handshake too, option (6) of point c, asking on a timer, is the choice without that question |
| INV-5 | One more JSON reader, behind the proof, with a budget |
| INV-7 | The ticket is a secret in a header field. No field is logged |
| INV-11 | Holds. The socket carries the account of the ticket and no other |
| INV-12 | Holds. No role gets a way to the ARK that it lacks today |
| INV-2, 10, 13 | Not touched. The edge sees nothing of a browser client |

*Judgment*, medium confidence for (1), high for no recovery words. What would change it: members who have no other device.

## f. TLS

A native app compares the hash of the vault's public key with the `spki` of its invite (B5.10). **A browser cannot.** An extension's code sees neither the certificate nor its key in every browser (*recalled*), so it takes what the browser takes: a certificate for the name, from an authority that the browser trusts.

| Option | For | Against |
|---|---|---|
| **(1) A public name and a certificate of a public authority, over the pinned key (recommended)** | Nothing to install on the member's computer | Below |
| (2) An authority of our own, installed on each computer | No public name | That authority could then speak for every site; each browser and phone needs the step |
| (3) "Continue anyway" | Nothing to do | Teaches the member to accept an attack. Never |

For (1):
- The base address has a real host name in the install's domain. It may resolve to a private address. The authority checks the name by a DNS record (`DNS-01`; *recalled*), because the vault is not reachable from outside. The way in the spec's list, TLS-ALPN-01, does not fit here.
- **One listener, one key, two checks.** The certificate is made over the key that `spki` names. A native app checks the pin and does not need the authority. A browser checks the name and the authority. **A renewal must keep the key**, or every pin breaks. Changing the key on purpose needs a way to tell native apps a new pin, which no text has (open, O-31).
- *What the browser loses against the pin:* whoever controls the DNS of the name, or can get a certificate for it, and stands on the path, can take the place of the vault. That party sees ciphertext, metadata and tokens, can pass requests on, and can hold back or change answers. It gets no key and no mail text, because the code does not come from there. **With a page served by the vault it would get the keys too:** one more reason against row 1 of point a.
- A certificate of a public authority is listed in public logs (*recalled*). The host name becomes public, so it must not contain a person's name.
- A program on the vault that can write DNS records could also change the MX record. It gets a zone of its own for the check, or the operator renews by hand.
- The line "An app must connect only if the server's key matches the pin in the invite" cannot hold for a browser. The document for clients says so.

**Private network only,** as B5.11 has it: "Tailnet-only in this version. Browser client-certificate handling is poor". Public mode wants a device certificate before any HTTP byte, and that stays. A member in a public-mode install uses the native app.

*Judgment*, high confidence that a browser needs (1), medium for one key with two checks. The key's owner, type and place are O-31. **Names, DNS and an account at an authority are the CEO's (G5).**

## g. Files, and content that nobody can trust

**No server change.** A page or extension has four limits, all *observed*:

| Limit | What the client does |
|---|---|
| `Expect` is a forbidden field, so there is no wait for `100` | It sends `GET /.well-known/jmap` right before a large upload, for a fresh nonce, and refreshes the token first. A refusal after that costs the whole upload once more |
| No streamed body over HTTP/1.1 | The body is a `Blob` or bytes in memory. The browser then sends the length by itself (*recalled*) |
| `crypto.subtle.digest` takes no stream | It hashes in pieces with `sha2` in WebAssembly, for `bh` and for the seal |
| `Content-Length` and `Host` are the browser's | Nothing: SCR-060 compares neither with the proof |

`Content-Type` is set by hand to the exact text of SCR-060. The `%2F` in a download path must reach the vault unchanged: to be shown in each browser (T20c3's paths are compared raw).

**The answers of the vault stay as they are.** Blobs are ciphertext, `application/octet-stream`, `nosniff`, `attachment` and `no-store`. Someone who opens the address of a blob gets `401`, because no credential goes along by itself. So mail content never becomes a document of the vault's origin. A further field would add nothing (*judgment*).

**The danger is in the client,** after decryption:
1. HTML mail is cleaned and shown only in `<iframe sandbox="" srcdoc="…">`: no `allow-scripts`, no `allow-same-origin`. The document in it begins with the policy `default-src 'none'; img-src data:; style-src 'unsafe-inline'`. Nothing remote loads (ADR-020).
2. A link is opened by the client, after showing the address, with `noopener` and `noreferrer`.
3. **An attachment is saved and never opened in a tab.** A `blob:` address belongs to the origin that made it (*observed*, MDN), so an HTML or SVG file opened that way runs as the client, with the keys in reach. The `Blob` has the type `application/octet-stream` and the link has `download`.
4. No text of a mail reaches `innerHTML`. File names are shown as text.

*Judgment*, high confidence.

## h. Push for browsers: later

| Option | For | Against |
|---|---|---|
| **(1) Later. While the client is open: the socket, and the browser's own notification (recommended)** | Nothing to build; `PushSubscription` stays as it is | No sign of new mail when the browser is closed |
| (2) Web Push now (RFC 8291 and 8292) | B5.8 has it | The vault would send to an address that a member gives: R-32, an unguarded request from inside the home network, needs a guard and a list first. The key of RFC 8292 has no owner (O-31). The push service sees the time of each message |

The form of SCR-061, section 11, can gain a second kind of subscription later. *Judgment*, high confidence. What would change it: members who miss mail in a pilot.

## i. The native clients

*Checked:* SCR-045, 060, 061, 062 and 064, the merged HTTP code and the document for clients. **Nothing in the protocol shuts out macOS, Windows, iOS or Android.** All of it is HTTP/1.1, JSON and a WebSocket with header fields. The gaps are around it:

| # | Gap | Platforms | Evidence | Who closes it |
|---|---|---|---|---|
| 1 | The shared crates are built for wasm32 and iOS only. macOS is built because it is a development machine. Windows is "not a target", Android is in no list | Windows, Android | B4 (`spec/SPEC.md:339`); `deny.toml:5-6`; `rust-toolchain.toml`; B10.4 | A card: two build targets in CI, and `deny.toml` |
| 2 | They were compiled and never run on iOS or in a browser | iOS, browser | the handoffs of T02 to T06 | The first client card |
| 3 | The relay's request takes an `apns_token` and a `bundle_id`, and sends to Apple only | Windows, Android | B5.8 | A change to B5.8 before T40. `handle` in SCR-061 names no platform and stays |
| 4 | Where the ARK lies at rest | all | O-08 | The CTO, with the cryptographer |
| 5 | The device certificate of public mode is tried on Apple only: B5.11 names iOS and macOS, T41 is an iOS study | Windows, Android | `spec/SPEC.md:858`, `:1263` | T41 grows to four platforms |
| 6 | "in the Keychain" for the highest version of the device list | Windows, Android | `spec/SPEC.md:725` | Words: "in the platform's key store" |
| 7 | The key of each request is Ed25519, and Apple's Secure Enclave cannot hold it (AF-25). For Windows and Android not checked | all | SCR-045, decision 5 | Nothing: it is signed in software. Said to the member nowhere as hardware protection |
| 8 | An `inkfoldmail://` link must be registered on each system. A computer without a camera needs a field to paste it | macOS, Windows, browser | ADR-009, point 5 | The client cards |
| 9 | Whether each system's HTTP library lets an app set `Authorization` and `DPoP` on a WebSocket, keeps `%2F` and does not repeat a `POST` by itself | all | SCR-060, "Not checked" | The first card of each client. **If a library cannot set the fields, the ticket of point c serves it too** if the app sends an `Origin` of its own |
| 10 | Bindings to the shared crates, the client's half of OPAQUE, making a proof | all | the document for clients, section 2 | The client library, which has no card |
| 11 | Signing and store accounts | all | – | The CEO: accounts and money |

The document for clients spoke of a "client app" and excluded nobody but the browser. No toolkit is chosen here.

## Changes to the texts

### Change 1: B5.11, "Web client"
- **Now** (`spec/SPEC.md:856`): "**Web client.** Tailnet-only in this version. Browser client-certificate handling is poor, and the alternative needs an HTTP surface before authentication. Revisit through an ADR on passkey gating."
- **Proposed:**

> **Browser client.** A packaged browser extension. Neither the vault, the edge nor any host of the install serves client code. It works in tailnet mode only: browser client-certificate handling is poor, and the alternative needs an HTTP surface before authentication. It is an enrolled device, joins by a device link only, and never takes recovery words. It checks the vault by a certificate of a public authority for the host name of the base address. That certificate is made over the key that the invite's `spki` names, and a renewal keeps the key. No answer of the vault has a CORS field.

### Change 2: B5.6, "Endpoints"
- **Now**, in the text that SCR-060 adds: "A WebSocket is opened with an access token and a proof whose `htu` is the `https` address."
- **Proposed:**

> A WebSocket is opened with an access token and a proof whose `htu` is the `https` address, or, by a client that can set no header field there, with a ticket. `POST /jmap/ws/ticket`, with a token and a proof, takes `{"origin":…}` and gives `{"ticket":…}`: 32 random bytes in unpadded base64url, kept as a hash in memory, good once and for 30 s, one for each device. The client sends it as the subprotocol `ticket.<ticket>` beside `jmap`. The handshake must have exactly one `Origin`, equal to the one in the ticket request. The token, the device and the account are looked up again. The vault answers with `jmap` and never sends the ticket back.

### Change 3: B5.7, "Devices and tokens"
- **Now** (`spec/SPEC.md:727`): "Every request carries a DPoP proof (RFC 9449): …"
- **Proposed**, added after the text of SCR-060 on a proof without a token:

> One request carries no proof: a WebSocket handshake with a ticket (B5.6). The ticket was fetched with a proof, and the socket has the rights of that request's access token and ends with it.

### Change 4: B1.1, FR-7, and B5.8
- **Now**, FR-7: "push through the relay to APNs, Web Push and WebSocket, with sealed previews." **Proposed:** "push through the relay to the platforms' push services, and by WebSocket while a client is open. Web Push comes later." (That a V1 push has no preview is ADR-020's, proposed, and SCR-008's.)
- **Now**, B5.8: "**Web Push.** RFC 8291 `aes128gcm` with VAPID (RFC 8292), for the web client." **Proposed**, added: "Not in the first version. Before it is built, the addresses that the vault may send to are limited (R-32)."
- **Now**, B5.8, "Fallbacks": "A foreground WebSocket, opportunistic background refresh, and Web Push for the web client." **Proposed:** "A foreground WebSocket and opportunistic background refresh."

### Change 5: SCR-060
| Place | Now | Proposed |
|---|---|---|
| Decision 1, the table | the row of `GET /jmap/ws`: "the WebSocket", "token" | "token, or a ticket (SCR-066)"; and a new row: "`POST /jmap/ws/ticket`", "a ticket for the WebSocket, for a client in a browser", "token", "T20c" |
| Decision 7, first sentence | "**The handshake** is a request with a token, and rows 1 to 10 hold." | "**The handshake** is a request with a token, and rows 1 to 10 hold. A handshake without `Authorization` and `DPoP`, with one subprotocol that begins with `ticket.`, follows SCR-066, point c, in place of rows 5 to 10." |
| Decision 7, the end | "or the same device opens another socket." | "or the same device opens another socket, whichever way it was opened." |
| "What this does not decide" | "**A client in a browser.** ADR-020 (proposed) and B5.11 leave it out. No answer has a CORS field, and a page cannot set `Authorization` or `DPoP` on a WebSocket (*recalled*)." | "**A client in a browser** is SCR-066's. No answer has a CORS field." |
| "Conflicts", row 13, last column | "An app outside the browser can be built on this. A page in a browser cannot, see above" | "An app outside the browser can be built on this, and an extension with SCR-066" |
| Summary | "eleven endpoints" | "eleven endpoints (SCR-066 adds a twelfth)" |

### Change 6: SCR-061, section 11 (`scr/061-jmap-methods.md:547`)
- **Now:** "(Web Push; there is no web client in V1, CTO decision H40)"
- **Proposed:** "(Web Push, which comes later: SCR-066, point h)"

### Change 7: `spec/crypto.md`, K-48
- **Now:** "FR-7; no web client in V1 (CTO H40)". **Proposed:** "FR-7; Web Push comes later (SCR-066, point h)".

### Change 8: mentions elsewhere
Not edited here. `plan/tasks/T20.md:528`, "no web client in V1": to read "Web Push comes later (SCR-066)". `adr/010-previews-and-edge-seal.md:68`, "Web Push to the web client carries the same signed preview": holds only once Web Push is built. `adr/009-enrolment-before-certificate.md:365` (passkeys for a web client) stays a trigger to look again.

### Unchanged
SCR-045, 053, 062, 064 and 065; `spec/auth.sql`; the Session object. The path of the ticket is fixed: the `https` form of `url` with `/ticket` behind it.

ADR-017, ADR-020 and `adr/000-decisions.md` are corrected in the same branch as this request, because they record H40, which the CEO's words replace. Their technical words are marked as proposed.

## What changes in the cards and in merged code

| Card | Change |
|---|---|
| T18b1 (Session) | None |
| T20c2 (bodies, pull request 99) | None. The ticket request uses its body reader, its share and `still_allowed` |
| T20b (messages) | The two objects of the ticket, in `inkfold-wire`, read by `inkfold_wire::read` |
| T20c3 (files) | None in code. One test: a request with an `Origin` gets the same bytes as one without, and no answer has a field that begins with `Access-Control-` |
| **T20c4 (WebSocket)** | **The ticket:** the path, its table, the second way into the handshake, and tests 1 to 8 |
| **T20c5 (TLS)** | Its open row on the vault's certificate gains: a chain of a public authority over the pinned key, a renewal that keeps the key, no client certificate asked for in tailnet mode. It still waits for O-31 |
| T22d4 (the gate) | The new path is one more request with a token |
| T26 (push) | Loses Web Push for the first version |
| T40 (relay), T41 (client identities) | Gaps 3 and 5 of point i |
| New, without a card | Build targets for Windows and Android; the client library; the browser client; each native client |

**Merged code that changes, in T20c4 and not before:** `crates/vault-core/src/http/path.rs` (one route), `crates/vault-core/src/http/serve.rs` (the way past row 5 for `/jmap/ws`, the body's limit for the new route) and their tests. The bytes for every client of today stay. **Nothing merged is wrong, and nothing in work has to stop.** Only b2 would touch `answer.rs`.

## Tests

**T20c4**
1. A ticket end to end: `101`, `Sec-WebSocket-Protocol: jmap`, no `DPoP-Nonce`; the ticket is in no answer but its own and in no log line (`inv_7_…`).
2. Used twice; 30 s and 31 s; replaced by a second one; after a restart: *`invalid_token`*. Two handshakes at once with one ticket: one `101`.
3. No `Origin`, two, `null`, another one, another case: *`invalid_token`*, and the ticket is spent.
4. The token ended or expired, the device revoked, the account suspended, each between the ticket and the handshake (`inv_4_…`).
5. A ticket with `Authorization` beside it: the way of today. With `DPoP` only, with two `ticket.` values, or with an access token as the ticket: refused.
6. The socket of a ticket ends at each event of SCR-060, test 12, and carries only the ticket's account (`inv_11_…`).
7. The ticket request: without a proof, with a proof for `/jmap/ws`; a body with an unknown member, an empty origin, 255 and 256 bytes.
8. The handshake of a real extension in Chrome, Firefox and Safari, recorded, and a test of the recorded bytes.

**The browser client (no card yet)**

9. Two and ten tabs refresh at once: one request goes out. A tab closed at each step of a refresh: the device is not revoked, and nobody is asked for the password. A late answer after a login: dropped.
10. A `POST /jmap` with a `/set` whose answer is lost, in the same tab and with the tab closed: the client reads the changes first. A copy that the browser sent by itself and that got *`invalid_dpop_proof`*: the same.
11. An HTML mail with scripts, forms, remote images and `<base>`: nothing runs and nothing is loaded. An SVG attachment is saved and not opened.
12. Measured: Argon2id with 64 MiB; an upload of 72 MiB; the number and size of the header fields that each browser sends, against the 32 and 8,192 bytes of T20c1.

## Conflicts with invariants

Stopped on these; no text is proposed.

| # | What | Conflict |
|---|---|---|
| 1 | The vault serves the client | INV-3: "The vault never holds an unwrapped private key, ARK, AIK or MEK", enforced by "unwrap code is not linked into vault binaries". The vault would hand out that code and could change it. RC-19 names INV-3 as broken. INV-12: "no role can obtain another account's ARK", while an owner with the host could |
| 2 | The edge serves the client | INV-2: "The edge holds no user private key", and INV-10: "The edge cannot read stored mail" |
| 3 | An operator serves it from a third host | INV-12 and ADR-017, point 8, as in 1, whenever the operator is an owner or admin |
| 4 | Any browser client in public mode | No invariant; B5.11's certificate before any HTTP byte. Left as it is |

## What this does not decide

The device link (ADR-009, proposed); O-08; O-31 and how a pin changes; the toolkit and look of any client; when each client is built. **Whether the pilot waits for the browser client was not said.** ADR-020 has the pilot on the command-line client, and that stands until somebody decides otherwise.

## Questions

For the CTO, each with the recommendation above: a to h; the 30 s; that a browser never takes recovery words.

**Only the CEO can answer:**
1. **Is an extension that is installed once "a browser", as the CEO meant it?** Recommendation: yes. If not, row 3 of point a with its weaker sentence, and b2. A page from the vault or the edge would need a changed invariant and a changed promise; not recommended.
2. Accounts at the extension stores, and at the stores and signing services of the native platforms, with their cost. Not needed for development.
3. The host name of the vault, its DNS and an authority for its certificate (G5).
4. Whether the pilot waits for the browser client.

## Not checked

- Nothing was built or run. No browser was started. What an extension may read and send, its `Origin`, the `%2F`, and Safari's signatures under `verify_strict` rest on documents.
- The pages of the browser makers and stores were not read: fees, review rules, the lasting storage of Chrome and Safari, and whether an extension meets the question about local networks.
- The key stores of Windows and Android.
- No cryptographer has seen any of this.

## Draft row for `docs/company/decisions.md`, if the CTO accepts

| 2026-12-29 | SCR-066 accepted: the browser client is a packaged extension, and no host of the install serves client code. It is an enrolled device on the private network, joins by a device link and never takes recovery words. The WebSocket gains a ticket, good once and for 30 s, bound to the origin that the device signed. No CORS. The vault's certificate comes from a public authority over the pinned key. Web Push comes later. | CTO, under the CEO's delegation | The CEO named the platforms on 2026-12-29. A page from the vault or the edge conflicts with INV-3, INV-2 and INV-12 (RC-19) | A page from the vault, the edge or a static origin; CORS; the token in the subprotocol or the address; a session in place of a device | An extension has to be installed. A browser cannot check the pin. Not run in any browser. Not reviewed by a cryptographer |
