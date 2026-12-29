# SCR-066: A client in a browser

- Status: **proposed.** Nothing here is in force and nothing here is built. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here. It stays proposed until the CEO has answered question 1. The CTO rules on the rest after that
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. An independent check by a second agent is worked in
- Spec sections changed: B1.1 (FR-7), B5.8 ("Web Push", "Fallbacks"), B5.11 ("Web client")
- Protected parts touched (B0.9): none
- Invariants: none is changed. Three ways to serve a page conflict with INV-3, INV-10 or INV-12: from the vault, from the edge, and from a site that an owner or admin runs
- Human review needed: the CTO under the CEO's delegation. The questions at the end are the CEO's
- Sources: the CEO's words of 2026-12-29; CTO decision H40 (`adr/000-decisions.md:464`); findings RC-19 (`spec/review/second-review/recovery.md`), R-32 and AF-25; ADR-009, 017 and 020 (**proposed**); SCR-045, 060, 061, 062 and 064; the code of card T20c1 on `main` at `ae7f2f4`

*Observed*: read in the named text. The web standards (whatwg.org, w3.org, RFC 6455 and 9449) and MDN were read on 2026-12-29. *Run*: by the independent check, on one computer over plain `http`, in Chrome for Testing 160 ("Chromium 160") with an unpacked extension, or in a WebKit 27.2 test build with an ordinary page, which is **not Safari**. *Worked out*: a step of logic. *Judgment*: an opinion. *Recalled*: from memory.
"Extension" means a browser extension, "page" a document that a web server sent.

## Summary

The CEO on 2026-12-29: "UI is for a browser and a native app for mac/windows/ios/android". The words name the platforms and no more. **Every technical point below is a proposal.** Question 1 is the CEO's; the CTO rules on the rest after the answer.

The browser client is a **packaged extension**, so that neither the vault nor the edge ever sends its code. It is a full enrolled device, on the private network only, and joins by a device link. **The server changes nothing:** no CORS, no cookie, no page, no new endpoint. The vault's certificate must be one that browsers accept, over the key that native apps pin. Push for browsers waits.

**Open:** an extension opens in a browser, but it has to be installed once. Whether that is acceptable, or whether it must be a page at an address, was **asked on 2026-12-29, not answered**. Point a says what a page would cost the member.

## a. Who serves the code

A client in a browser holds the account key (ARK) while it works. Whoever can change the bytes of its code can read that key and all mail of the member.

| Who delivers the code | What "zero access" becomes for a member who uses it | Verdict |
|---|---|---|
| **1. The vault** | *"The server cannot read your mail unless whoever controls it changes the page."* They can do that for one member, once, and it leaves no trace that the member would see | **Conflicts with INV-3 and INV-12.** Stopped here |
| **2. The edge** | The same, for the host that faces the Internet | **Conflicts with INV-10.** Stopped here |
| **3. A separate static origin** | *"Your vault cannot read your stored mail. Whoever runs or breaks into the site that sends this app can, each time you open it. They can do it to you alone, once, and nothing shows it. They would get the key to all your mail, old and new, until you reset your keys with your recovery words."* Run by an owner or an admin of the install, it is as 1. Run by the project, one host could take the keys of the browser users of every install | **Conflicts with INV-12** if an owner or an admin of the install runs it. Otherwise possible, weaker, and only if the CEO chooses it (a public service), with point b2 |
| **4. A packaged extension** | *"Your vault cannot read your mail. The edge handles a message in the clear for a moment while it arrives or leaves, and cannot read stored mail. The vault sees who has mail, when, and roughly how large. The publisher of the app, its store and your browser are trusted: a bad update from one of them could take your keys, and you would not see it."* That is the promise of a native app from a store. **It does not hold when the operator makes the build, loads it by hand or manages the browser. Then the operator is the publisher, as in row 1.** A pilot in which one person is both is that case. | **Recommended** |

**What lowers the risk with 4:** another party delivers the code than stores the mail; one signed package for everybody, not loaded anew each time; a reproducible build, if somebody compares; all code inside the package, under the policy `script-src 'self' 'wasm-unsafe-eval'; object-src 'none'` (*observed*, MDN: WebAssembly needs the second word). Other extensions with broad permissions can run scripts in a web page, and by default not in an extension's page (*recalled*).

**What does not lower it with 1 to 3:** a Content-Security-Policy, hashes of scripts, a service worker that keeps the code, open source. The host that sends the page sends the policy, the hashes and the code, and can change all three together (*worked out*).

**What 4 costs** (*recalled* where not marked): it must be installed, so there is no use on a borrowed computer. A listing in a store needs an account, and some cost money: the CEO's. A build loaded by hand is enough for development; its id comes from its folder unless the manifest has a `key`, so moving the folder loses the store. Safari takes an extension only inside an app. MDN's table has no host permissions for Chrome on Android (*observed*): on phones the native app is the client.

*Judgment*, high confidence that 1 and 2 break the promise; medium for 4 over 3.

**The extension asks for little:** a host permission for the vault's address, for `https:` and for `wss:`, asked for when the member enters it (`optional_host_permissions`; whether `wss:` may be asked for that way was not checked); `declarativeNetRequestWithHostAccess` (point c); `unlimitedStorage`. No content script, no access to tabs or other sites, no `storage.sync`. Chrome and Edge 137, Firefox 129 or Safari 17 at least (*observed*, MDN: the first with Ed25519). An older browser is refused.

## b. Same origin or CORS

*Observed* in the merged code (`http/path.rs`, `http/answer.rs`): `OPTIONS` on a known path is `405`, no answer has a CORS field, and `Origin` is not looked at. So today a page of any other origin gets nothing.

**b1. For the extension: no change.** With a host permission its pages reach the vault without CORS. It reads `DPoP-Nonce`, `Date`, `WWW-Authenticate` and `Retry-After` on a `401` and a `429`, and no `OPTIONS` is sent (*run*, Chromium 160; Firefox and Safari owed). It sends `credentials: "omit"` and `redirect: "error"`. **No CORS field is the rule, and a test keeps it.**

**b2. If the CEO chooses a separate origin (row 3).** The member is then told: *"Your vault cannot read your stored mail. Whoever runs or breaks into the site that sends this app can, each time you open it. They can do it to you alone, once, and nothing shows it. They would get the key to all your mail, old and new, until you reset your keys with your recovery words."* The server would answer `OPTIONS`, and add CORS fields, for an exact list of origins in the signed configuration: never `*`, never `null`, no cookies. The four fields above must be exposed. It cannot work in public mode, because a preflight carries no client certificate (*observed*, Fetch). Its full design is written only if it is chosen.

## c. The WebSocket

`new WebSocket` takes an address and a list of subprotocols, and no header field (*observed*). An extension can add the fields another way.

> **No server change.** The extension sets `Authorization` and `DPoP` on the handshake with a session rule of `declarativeNetRequest`. The rule is limited to the address of the socket and to the extension's own id, is made anew for each connect, and is removed after it. Shown in Chromium 160; to be shown in Firefox and Safari. A browser where it fails asks `/changes` on a timer. If that is too slow in a pilot, or if row 3 of point a is chosen (a page has no such rules), the token and the proof go into the subprotocol list and pass rows 5 to 9 unchanged. The ticket is kept as a rejected option.

**Run in Chromium 160 only; Firefox and Safari owed.** What the run showed: the host permission must cover the socket's address too, or the rule does nothing and gives no error. The rule needs `initiatorDomains` with the extension's own id, or a page on the vault's host gets the two fields on its socket too.

| Option | Verdict |
|---|---|
| **(1) The header rule** | **Recommended.** INV-4 and "Every request carries a DPoP proof" (B5.7) hold as they stand |
| **(2) Ask `/changes` on a timer** | Where (1) fails. Late mail or many requests |
| (3) Token and proof as subprotocols: `["jmap", "dpop.<proof>", "at.<token>"]` | The next step, as above. 572 characters pass in both engines (*run*). It departs from RFC 9449, 7.1, which has the token in `Authorization`. The vault must answer `jmap` alone |
| (4) A ticket, fetched with a proof and used once | Rejected. Sound, but an endpoint, a table in memory and a handshake without a proof, for what (1) does with none of them |
| (5) The token without its proof, or anything in the address, or a cookie | Rejected: it gives up DPoP; a query is refused and lands in logs; a credential that the browser sends by itself |
| (6) The proof in the first message | Rejected: a socket is open before anybody is known, and the reason SCR-060 gave against its option (c) holds here too: "A second place that checks proofs" |

A page cannot read why a handshake was refused (*observed*). SCR-060, decision 7, has the way out: `GET /.well-known/jmap`.

*Judgment*, high confidence for no server change, medium for (1) outside Chromium.

## d. DPoP in a browser

SCR-045 stands without a change: Ed25519, `EdDSA`, the same claims.

- **The key.** `generateKey({name:"Ed25519"}, false, ["sign","verify"])`. The private key is not extractable: a script can use it and cannot read it. It is stored as a `CryptoKey` in IndexedDB (*observed*: Web Cryptography expects that). *What this does not do:* a bad script in the client can sign while it runs, and Web Cryptography "does not define any specific mechanisms for the storage of cryptographic keys". So the files of the browser profile may hold the key in the clear, and whoever copies the profile may have the device. No promise of hardware protection.
- 50 signatures from each engine pass `verify_strict` (*run*). WebKit's are randomised, so no test compares signatures byte for byte.
- **The nonce and the clock.** `DPoP-Nonce` and `Date` are readable (point b1). The client keeps the last nonce and one clock offset, from `Date`, in the shared store. It never changes the claim to the computer's clock when the offset is known.
- **Several tabs.** They are one device, with one store in the extension's IndexedDB. One install for each browser profile in the first version (A13).
  1. Every login, refresh and logout runs under one exclusive Web Lock, `inkfold.tokens`. Under the lock the client first reads the store again: another tab may have refreshed already.
  2. Before it sends, it stores the number of this try. It takes an answer only if that number is still the stored one. So a late answer is dropped, as SCR-060, decision 5, wants.
  3. The new pair is stored before it is used, by "The client's half" of SCR-060, decision 5. The new pair, its `Date`, the one kept token and the end of the try are written in **one** IndexedDB transaction, with `durability: "strict"`. After an accepted request the kept token is deleted only if the stored pair is still the one whose request was accepted, in one transaction too. Otherwise a crash between two writes leaves a spent token as "kept", and the vault revokes the device when it is sent (*worked out*).
  4. A tab that is closed loses its lock (*run*). The next holder finds a try without an answer and repeats it with the same refresh token and a new proof. SCR-060 allows this, and no device is revoked for it.
  5. A frozen tab keeps the lock (*run*). Every request under the lock has a time limit (30 s, *judgment*). A tab that has waited 60 s for the lock says "another window of this app is busy: close it", and never steals. A wait that the server asks for is not spent under the lock. The tab stores the time until which to wait and lets the lock go; whoever takes it next keeps to that time.
  6. One tab holds the socket, under a second lock, and tells the others through a `BroadcastChannel`.
- **A lost answer means "not known"**, in a browser too (SCR-060, row 16; `docs/api/ui-endpoints.md`, 8.7). A browser may send a `POST` again by itself when a kept connection breaks: Chromium does (*run*, 160), and WebKit did not. For an upload that sends up to 72 MiB again. The copy has the same proof, so it is refused with *`invalid_dpop_proof`*. **After a `POST /jmap` whose answer was lost, that refusal does not say that nothing changed.** The client follows 8.7 before it signs a new one. It writes down in the shared store that a `/set` is on its way before it sends it, and takes the mark away with the answer. A tab that finds a mark whose owner is gone does the same: it reads the changes first and never simply sends again. No layer of the client repeats a `POST` by itself. A service worker does not stand between the client and the vault.
- **Private windows and copied profiles.** The manifest has `"incognito": "not_allowed"`. Chrome gives an extension no access to private windows by default (*run*); Firefox was not tried. A profile that is copied or put back from a backup holds old refresh tokens. That is a reuse, and the vault revokes the device (B5.7). The help text says so.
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
- **Storage can go.** A page's data may be cleared when space is short, and Safari deletes what scripts stored after seven days without a visit, when its tracking prevention is on (*observed*, MDN). `navigator.storage.persist()` lowers the first. An extension with `unlimitedStorage` gets lasting storage in Firefox (*observed*). In Chromium 160 `navigator.storage.persisted()` stayed `false` with it (*run*), so it is not called lasting there. Safari was not verified. Removing the extension deletes it (*observed* for `storage.local`).
- **When it is gone,** the browser is a lost device: the member links it again and revokes the old entry. No mail is lost, because it is on the vault. Drafts and what exists only there are lost. The client says so at the link, and an account should not have a browser as its only device.

**The invariants:**

| Invariant | With the extension |
|---|---|
| INV-3 | Holds. The vault sends no client code |
| INV-4 | Holds. Every request has a proof by a registered key, the handshake too |
| INV-5, 7, 11 | Hold. The vault gets no new reader, no new secret and no new way in |
| INV-10 | Not touched |
| INV-12 | Holds. No role gains a way to another account's ARK through the edge, the vault, the admin tools or a site that sends the code. Who publishes the client is trusted outside any role: see "A limit to tell the members" |
| INV-15 | "Updates install only after threshold-verified metadata". **The CTO's reading:** it covers the edge and vault programs (B5.12). A client from a store is updated by the store |

*Judgment*, medium confidence for (1), high for no recovery words. What would change it: members who have no other device.

## f. TLS

A native app compares the hash of the vault's public key with the `spki` of its invite (B5.10). **A browser cannot.** An extension's code sees neither the certificate nor its key in every browser (*recalled*), so it takes what the browser takes: a certificate for the name, from an authority that the browser trusts.

| Option | For | Against |
|---|---|---|
| **(1) A public name and a certificate of a public authority, over the pinned key (recommended)** | Nothing to install on the member's computer | Below. Some home routers drop a public name that resolves to a private address (*recalled*) |
| (2) An authority of our own, installed on each computer | No public name | That authority could then speak for every site; each browser and phone needs the step |
| (3) "Continue anyway" | Nothing to do | Teaches the member to accept an attack. Never |

For (1):
- The base address has a real host name in the install's domain. It may resolve to a private address. The authority checks the name by a DNS record (`DNS-01`; *recalled*), because the vault is not reachable from outside. The way in the spec's list, TLS-ALPN-01, does not fit here.
- **One listener, one key, two checks.** The certificate is made over the key that `spki` names. A native app checks the pin and does not need the authority. A browser checks the name and the authority. **A renewal must keep the key**, or every pin breaks. Changing the key on purpose needs a way to tell native apps a new pin, which no text has (open, O-31).
- *What the browser loses against the pin:* whoever controls the DNS of the name, or can get a certificate for it, and stands on the path, can take the place of the vault. That party sees ciphertext, metadata and tokens, can pass requests on, and can hold back or change answers. It gets no key and no stored mail, because the code does not come from there. It can also answer `KeyLookup/query` with its own key for an outside recipient, and reads that message if it can reach it on its way too.
- A certificate of a public authority is listed in public logs (*recalled*). The host name becomes public, so it must not contain a person's name.
- A program on the vault that can write DNS records could also change the MX record. It gets a zone of its own for the check, or the operator renews by hand.
- The line "An app must connect only if the server's key matches the pin in the invite" cannot hold for a browser. The document for clients says so.

**Private network only,** as B5.11 has it: "Tailnet-only in this version. Browser client-certificate handling is poor". Public mode wants a device certificate before any HTTP byte, and that stays. A member in a public-mode install uses the native app.

*Judgment*, high confidence that a browser needs (1), medium for one key with two checks. The key's owner, type and place are O-31. **Names, DNS and an account at an authority are the CEO's (G5).**

## g. Files, and content that nobody can trust

**No server change.** Blobs are ciphertext, `application/octet-stream`, `nosniff`, `attachment` and `no-store`, and the address of a blob opened by hand gets `401`. So mail content never becomes a document of the vault's origin. `%2F` in a path arrives unchanged (*run*, both engines).

**For the client's card:**
- No `Expect` and no streamed body over HTTP/1.1 (*observed*). Refresh the token and send `GET /.well-known/jmap` right before a large upload; the body is a `Blob`. Hash in pieces with `sha2` in WebAssembly: `crypto.subtle.digest` takes no stream.
- HTML mail is cleaned and shown only in `<iframe sandbox="">`, without `allow-scripts` and `allow-same-origin`, under `default-src 'none'; img-src data:; style-src 'unsafe-inline'`. Nothing remote loads (ADR-020).
- An attachment is saved and never opened in a tab: a `blob:` address has the client's origin (*observed*).
- A link shows its address first and opens with `noopener` and `noreferrer`. No text of a mail reaches `innerHTML`.

## h. Push for browsers: later

| Option | For | Against |
|---|---|---|
| **(1) Later. While the client is open: the socket, and the browser's own notification (recommended)** | Nothing to build; `PushSubscription` stays as it is | No sign of new mail when the browser is closed |
| (2) Web Push now (RFC 8291 and 8292) | B5.8 has it | The vault would send to an address that a member gives: R-32, an unguarded request from inside the home network, needs a guard and a list first. The key of RFC 8292 has no owner (O-31). The push service sees the time of each message |

The form of SCR-061, section 11, can gain a second kind of subscription later. *Judgment*, high confidence. What would change it: members who miss mail in a pilot.

## i. The native clients

*Checked:* SCR-045, 060, 061, 062 and 064, the merged HTTP code and the document for clients. **Nothing in the protocol shuts out macOS, Windows, iOS or Android:** login, the API, files and the WebSocket need no change of the vault. **Push on Windows and Android needs a change of the relay, which is a server too.** The gaps:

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
| 9 | Whether each system's HTTP library lets an app set `Authorization` and `DPoP` on a WebSocket, keeps `%2F` and does not repeat a `POST` by itself | all | SCR-060, "Not checked" | The first card of each client |
| 10 | Bindings to the shared crates, the client's half of OPAQUE, making a proof | all | the document for clients, section 2 | The client library, which has no card |
| 11 | Signing and store accounts | all | – | The CEO: accounts and money |
| 12 | The default mode is a private network, so every phone and computer needs that network's client, installed and on | all | B5.11 | The operator guide |
| 13 | Checking the server by a key pin, with no authority, must be possible in each HTTP and WebSocket library | all | B5.10; not checked | The first card of each client |
| 14 | The app-association files for the link | iOS, Android | ADR-009, point 5 | T20c or the client cards |
| 15 | New crates or licences for the Windows and Android targets. A crate that only Windows needs "is not counted" today | Windows, Android | `deny.toml:6` | The CTO by G3; a new licence is the CEO's |
| 16 | An encrypted store for mail and search on the device, because the server cannot search | all | the document for clients, section 2 | The client library |
| 17 | `min_client_version`, and how each client is updated | all | B5.12, INV-15 | The CTO |

The document for clients spoke of a "client app" and excluded nobody but the browser. No toolkit is chosen here.

## Changes to the texts

### Change 1: B5.11, "Web client"
- **Now** (`spec/SPEC.md:856`): "**Web client.** Tailnet-only in this version. Browser client-certificate handling is poor, and the alternative needs an HTTP surface before authentication. Revisit through an ADR on passkey gating."
- **Proposed:**

> **Browser client.** A packaged browser extension. Neither the vault, the edge nor any host of the install serves client code. It works in tailnet mode only: browser client-certificate handling is poor, and the alternative needs an HTTP surface before authentication. It is an enrolled device, joins by a device link only, and never takes recovery words. It checks the vault by a certificate of a public authority for the host name of the base address. That certificate is made over the key that the invite's `spki` names, and a renewal keeps the key. No answer of the vault has a CORS field.

### Change 2: B1.1, FR-7, and B5.8
- **Now**, FR-7: "push through the relay to APNs, Web Push and WebSocket, with sealed previews." **Proposed:** "push through the relay to the platforms' push services, and by WebSocket while a client is open. Web Push comes later." (That a V1 push has no preview is ADR-020's, proposed, and SCR-008's.)
- **Now**, B5.8: "**Web Push.** RFC 8291 `aes128gcm` with VAPID (RFC 8292), for the web client." **Proposed**, added: "Not in the first version. Before it is built, the addresses that the vault may send to are limited (R-32)."
- **Now**, B5.8, "Fallbacks": "A foreground WebSocket, opportunistic background refresh, and Web Push for the web client." **Proposed:** "A foreground WebSocket and opportunistic background refresh."

### Change 3: SCR-060
| Place | Now | Proposed |
|---|---|---|
| "What this does not decide" | "**A client in a browser.** ADR-020 (proposed) and B5.11 leave it out. No answer has a CORS field, and a page cannot set `Authorization` or `DPoP` on a WebSocket (*recalled*)." | "**A client in a browser** is SCR-066's. No answer has a CORS field." |
| "Conflicts", row 13, last column | "An app outside the browser can be built on this. A page in a browser cannot, see above" | "An app outside the browser can be built on this, and an extension with SCR-066" |

### Change 4: SCR-061, section 11 (`scr/061-jmap-methods.md:547`)
- **Now:** "(Web Push; there is no web client in V1, CTO decision H40)"
- **Proposed:** "(Web Push, which comes later: SCR-066, point h)"

### Change 5: `spec/crypto.md`, K-48
- **Now:** "FR-7; no web client in V1 (CTO H40)". **Proposed:** "FR-7; Web Push comes later (SCR-066, point h)".

### Change 6: mentions elsewhere
Not edited here. `plan/tasks/T20.md:602`, "no web client in V1": to read "Web Push comes later (SCR-066)". `adr/010-previews-and-edge-seal.md:68`, "Web Push to the web client carries the same signed preview": holds only once Web Push is built. `adr/009-enrolment-before-certificate.md:365` (passkeys for a web client) stays a trigger to look again.

### Unchanged
B5.6, B5.7, SCR-045, 062, 064 and 065; `spec/auth.sql`; the Session object.

ADR-017, ADR-020 and `adr/000-decisions.md` are corrected in the same branch as this request, because they record H40. Their technical words are marked as proposed.

## What changes in the cards and in merged code

| Card | Change |
|---|---|
| T18b1, T20b, T20c2, T22d4 | None |
| T20c3 (files) | One test: a request with an `Origin` gets the same bytes as one without, and no answer has a field that begins with `Access-Control-` |
| T20c4 (WebSocket) | One test, below |
| **T20c5 (TLS)** | Its open row on the vault's certificate gains: a chain of a public authority over the pinned key, a renewal that keeps the key, no client certificate asked for in tailnet mode. It still waits for O-31 |
| T26 (push) | Loses Web Push for the first version |
| T40 (relay), T41 (client identities) | Gaps 3 and 5 of point i |
| New, without a card | Build targets for Windows and Android; the client library; the browser client; each native client |

**No merged code changes, and nothing in work has to stop.**

## Tests

1. **T20c4:** the recorded handshake of a real extension, with `Origin: chrome-extension://…`, passes as any other.

**The browser client (no card yet)**

2. The handshake by the header rule in Firefox and Safari. A page on the vault's host does not get the two fields. The rule is gone after the connect.
3. Two and ten tabs refresh at once: one request goes out. A tab closed, frozen or crashed at each step of a refresh: the device is not revoked, and nobody is asked for the password. A late answer after a login: dropped.
4. A `POST /jmap` with a `/set` whose answer is lost, in the same tab and with the tab closed: the client reads the changes first. A copy that the browser sent by itself and that got *`invalid_dpop_proof`*: the same.
5. An HTML mail with scripts, forms, remote images and `<base>`: nothing runs and nothing is loaded. An SVG attachment is saved and not opened.
6. Measured: Argon2id with 64 MiB; an upload of 72 MiB; the header fields that Firefox and Safari send, against the limits of T20c1, 32 and 8,192 bytes (Chromium 160 sent at most 19 and 1,191: *run*).

## Conflicts with invariants

Stopped on these; no text is proposed.

| # | What | Conflict |
|---|---|---|
| 1 | The vault serves the client | INV-12: "no role can obtain another account's ARK", and the residual of A9, an admin with host root: "never past mail". Whoever has the host could change the page and take both. INV-3: "The vault never holds an unwrapped private key, ARK, AIK or MEK": with a changed page, "never" cannot be kept (RC-19) |
| 2 | The edge serves the client | INV-10: "The edge cannot read stored mail". With a changed page it could |
| 3 | An owner or an admin of the install serves it from a third host | INV-12, as in 1. The site sends the code anew at each load, can send other code to one member alone, and leaves nothing to compare |
| 4 | Any browser client in public mode | No invariant; B5.11's certificate before any HTTP byte. Left as it is |

## A limit to tell the members

**The CTO's reading of INV-12, 2026-12-29:** it binds the roles that the system gives. No role may gain a way to another account's ARK through the edge, the vault or the admin tools. A site that an owner or admin runs, and that sends the code anew at each load, counts as such a way too (row 3 above). A package that is installed once and is the same for everybody does not. But its publisher is trusted, outside any role, for a native app as for an extension. No design here can remove that, so it must be told. **Before real mail, every member of an install whose operator also makes or hands out the client is told in plain words that this person could take their key.** The duty stands in ADR-020, point 4, among what must be true before real mail, as the CTO's condition. The operator guide repeats it when it is written. The text of INV-12 is not changed.

## What this does not decide

The device link (ADR-009, proposed); O-08; O-31 and how a pin changes; the toolkit and look of any client; when each client is built. **Whether V1 has a browser client, and whether the pilot waits for one, was not said.** The second sentence of H40 stands: the pilot uses the command-line client.

## Questions

For the CTO, after question 1, each with the recommendation above: a to h; that a browser never takes recovery words.

**Only the CEO can answer:**
1. **Is an extension that is installed once acceptable, or must it be a page at an address? Asked on 2026-12-29, not answered.** Recommendation: the extension. A page means row 3 of point a with its words to the member, and b2. Run by an owner or an admin of the install, such a page conflicts with INV-12 too. A page from the vault or the edge would need a changed invariant; not recommended.
2. Accounts at the extension stores, and at the stores and signing services of the native platforms, with their cost. Not needed for development.
3. The host name of the vault, its DNS and an authority for its certificate (G5).
4. Whether V1 has the browser client, and whether the pilot waits for it.
5. To weigh at the approval to carry real mail: "A limit to tell the members" (ADR-020, point 4), and that the members were told.

## Not checked

- Firefox, Safari, Edge and phones: nothing was run there. In Chromium 160 not run: `https`, `wss`, the grant of `optional_host_permissions`, a private address other than the computer's own.
- A loss of power during a write; Argon2id in WebAssembly.
- The pages of the browser makers and stores: fees, review rules, lasting storage in Safari, and whether an extension meets the browser's question about local networks.
- The key stores of Windows and Android.
- No cryptographer has seen any of this.
