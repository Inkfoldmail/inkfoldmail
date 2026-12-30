# SCR-066: A client in a browser

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29, after the Fable 5.2 check of head 42523b8; not reviewed by a cryptographer; nothing built.** The CTO read the whole text. It holds only together with [SCR-082](082-web-login-and-public-access.md), because the page needs changed words of INV-3 and INV-12. `spec/SPEC.md` is not edited here
- **What this acceptance does not settle** is the list of five points under the status of SCR-082, which holds here too: whether the password alone is enough at the first login (settled since: no, form A is the design, by the CEO's answer of 2026-12-29 in `docs/company/decisions.md`); the cards for web words; the card for the remembered browser; that both requests hold only as far as SCR-069, 070, 071 and 079 are accepted; and no real mail on the page before the cryptographer's review
- Amended twice on 2026-12-29, before the acceptance, after the CEO's answers, which the CTO reads as a page and not an extension, and as a browser that stays signed in
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. The first version was checked by a second agent; a second one checked the first amendment (at `8f7815b`: "accept after changes"). Later checks: SCR-082, "Author"
- Spec sections changed: B1.1 (FR-7), B5.8 ("Web Push", "Fallbacks"). B5.11 and the invariants are SCR-082's
- Protected parts touched (B0.9): none here. SCR-082 touches the cryptographic design
- Invariants: a page that the vault serves **conflicts with INV-3 and INV-12 as they are written**. SCR-082, 4.3, proposes the new words. INV-13 is kept
- Human review needed: the CTO under the CEO's delegation; the question of SCR-082 on the first login was the CEO's and is answered (2026-12-29)
- Sources: the CEO's words of 2026-12-29; CTO decision H40 (`adr/000-decisions.md:464`); findings RC-19 (`spec/review/second-review/recovery.md`), R-32 and AF-25; ADR-009, 017 and 020 (**proposed**); SCR-045, 060, 061, 062 and 064; the merged HTTP code

*Observed*: read in the named text. The web standards (whatwg.org, w3.org, RFC 6455 and 9449) and MDN were read on 2026-12-29. *Run*: by the check of the first version, on one computer over plain `http`, in Chrome for Testing 160 ("Chromium 160") or in a WebKit 27.2 test build, which is **not Safari**. *Worked out*: a step of logic. *Judgment*: an opinion. *Recalled*: from memory.

## Summary

The question to the CEO was whether the browser app may be an extension that people install once, or must be a page. The answer: "no user needs to login using web app everytime the way we do for gmail or other email providers".

A later message the same day: "UI will be on same server, however, the apps can be installed on other devices as well so not sure how that will work". So the install serves its own page: that is the CEO's word.

Asked then "the web page: stay signed in on the same browser like Gmail, or log in each time it's opened?", the CEO answered: "stay signed in like gmail".

**The CTO's reading, not the CEO's words:** the browser app is a web page at an address, and not an extension. A browser on which a member has logged in stays signed in. On a shared computer the member can choose a session that forgets. The page works from any computer, so from the public Internet.

**Proposed here:** of the install's two hosts the vault serves the page, on one origin with the API. A browser that stays signed in is a **device of its own kind** in the signed device list, confirmed by an app and without the account key. On a shared computer the page is a *web session* that forgets. The keys that open mail are readable in memory only; in a remembered browser they lie encrypted, and open only with a half that the vault holds (SCR-082, 1.10). The WebSocket takes the token and the proof as subprotocols. How a member logs in, what a session is given, the name, the certificate, the way through the edge and the changed invariants are SCR-082.

**The price:** whoever controls the server that sends the page can change it, and then reads all mail of a member who logs in with it, or whose browser is remembered, each time the page is opened. Native apps keep the promise.

## a. Who serves the code

| Who delivers the code | What it means for a member who uses it | Verdict |
|---|---|---|
| **1. The vault, on one origin with the API** | Whoever controls the vault can change the page for one member, once, and nothing shows it | **Proposed.** One host to trust, which already holds the mail. No CORS, no third party. Conflicts with INV-3 and INV-12 as they are written: SCR-082 has the new words |
| 2. The edge | The same, for the host that faces the Internet. It would also have to end the browser's TLS | Rejected: INV-13, INV-10 |
| 3. A separate site | The same, for whoever runs that site. Run by the project, one host could take the keys of the web users of every install | Rejected: one more party to trust, a public service to run, and CORS |
| 4. A packaged extension, installed once | Another party delivers the code than stores the mail, and it is not loaded anew each time. It would have kept INV-3 | **Not taken:** the CTO reads the CEO's first answer as a page. The CTO had recommended it, because whoever serves the page can take a member's key |

**What does not help against the host that sends the page:** a Content-Security-Policy, hashes of scripts, a service worker, open source. That host sends the policy, the hashes and the code, and can change all of them (*worked out*). They help against injected content only.

*Judgment*, high confidence that 1 is the best of the pages.

## b. How the page's files are served

**Which process: `vault-core`.** It has the HTTP code, and the page must be on the API's origin.

| Option | For | Against |
|---|---|---|
| **(1) `vault-core`, the files compiled into the program (recommended)** | No new program, no file to read, no path into a directory. The files change only with a signed release (INV-15) | The process that opens all mail databases reads HTTP from strangers |
| (2) A process of its own in front, which ends TLS, serves the files and passes the rest on | A fault in the TLS or HTTP code does not reach the databases | A twelfth program, a protocol between the two, and it sees every token. Taken over, it still changes the page |
| (3) Files in a directory | Changed without a release | That is the danger |

*Judgment*, medium confidence for (1). What would change it: the external audit asks for the split. No member's mail is readable in `vault-core` either way.

**The table of paths** gains exact names, for the web listener of SCR-082 only: `GET /` (`text/html; charset=utf-8`), `/app.js` (`text/javascript; charset=utf-8`), `/app.css` (`text/css; charset=utf-8`), `/app.wasm` (`application/wasm`) and `/icon.png` (`image/png`). They need no token, because they come before any login, and they are the same bytes for everybody. A query is refused and another method is `405`, as everywhere (SCR-060, rows 3 and 4). They are answered also while the vault serves no account (before row 2), so that the page can say so. Rule 5 of SCR-060 stays: `no-store` and `nosniff`. So each load fetches everything again; the size is **not measured**. The page asks for nothing from another host.

**Header fields of `/`:**

```
Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self' wss://mail.example.org; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
Strict-Transport-Security: max-age=31536000
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

- `'wasm-unsafe-eval'` allows WebAssembly and not `eval` (*observed*, CSP Level 3).
- `style-src` needs `'unsafe-inline'`, because a frame made with `srcdoc` takes over the policy of the page (*observed*, CSP Level 3), and HTML mail has styles inside. Scripts have no such exception.
- Not run: whether `default-src 'none'` lets a `srcdoc` frame load in every browser. If not, `frame-src` gains what it needs.
- `mail.example.org` stands for the configured name.
- **The page has no package from npm** unless the CTO decides otherwise: the project takes crates from crates.io only (`CLAUDE.md`). How the page is built has no card.

**One origin, so no CORS.** `OPTIONS` stays `405` and no answer has a field that begins with `Access-Control-`. The page reads `DPoP-Nonce`, `Date`, `Retry-After` and `WWW-Authenticate`, as any page does on its own origin (*observed*, Fetch). It sends `credentials: "omit"` and `redirect: "error"`. There is no cookie, so another site has nothing to misuse.

## c. The WebSocket

A page can give `new WebSocket` an address and a list of subprotocols, and no header field (*observed*).

| Option | Verdict |
|---|---|
| **(1) Token and proof as subprotocols** | **Recommended**, on the web listener only |
| **(2) Ask `/changes` on a timer, once a minute (*judgment*)** | Until (1) is built, and where it fails |
| (3) A ticket, fetched with a proof and used once | Rejected: an endpoint, a table in memory and a handshake without a proof |
| (4) The token without its proof; anything in the address; a cookie | Rejected: it gives up DPoP; a query is refused and lands in logs; the browser sends it by itself |
| (5) The proof in the first message | Rejected: a socket is open before anybody is known, and "A second place that checks proofs" (SCR-060's reason against its option (c)) |

**The form.** `new WebSocket("wss://mail.example.org/jmap/ws", ["jmap", "dpop.<proof>", "at.<token>"])`. The header field holds exactly these three values in this order.
- They take the place of `DPoP` and `Authorization`: rows 5 to 9 of SCR-060, decision 3, and all of decision 7 hold as they stand. A missing or second value is the row of a missing or second field.
- On the web listener a handshake with an `Authorization` or `DPoP` field is `400` `notRequest`, and so is one without exactly one `Origin` that is byte for byte the web base address. On the listener for native apps `dpop.` and `at.` mean nothing.
- **The answer names `jmap` and nothing else.** The token is never sent back, and the field is never logged (INV-7).
- *Run:* 572 characters pass in Chromium 160 and in WebKit 27.2; Chromium fails the socket if no subprotocol comes back. Firefox and Safari are owed.
- It departs from RFC 9449, 7.1, which has the token in `Authorization`.
- A page cannot read why a handshake was refused (*observed*). It sends `GET /.well-known/jmap`, as SCR-060, decision 7, has it.

*Judgment*, high confidence.

## d. DPoP, tabs and the end of a session

**The session's key.** `generateKey({name:"Ed25519"}, false, ["sign","verify"])`: a script can use the private key and cannot read it. It is made at each login; a browser that was remembered before takes the one it has kept. In a session that forgets it is **never stored** and lives as long as the page. In a remembered browser it is kept in IndexedDB as a key that no script can read (SCR-082, 1.10). The proofs are those of SCR-045. Chrome and Edge 137, Firefox 129 or Safari 17 at least (*observed*, MDN); an older browser is refused with a plain sentence. 50 signatures from each engine pass `verify_strict` (*run*).

**There are two forms, and the page asks at each first login which one** (SCR-082, 1.10): "Stay signed in on this browser" or "Shared or public computer: forget me".

| Event | A remembered browser |
|---|---|
| **A second tab, a reload, a closed browser, a restart** | No login. All tabs share one login, one refresh token and one WebSocket, under `navigator.locks` |
| **Logout** | In one tab it signs out all. The page deletes the keys to the mail and the tokens, and then loads itself anew. The server deletes its half. The browser keeps its proof key and its id, so that the next confirmed login takes the same entry in the device list (SCR-082, 1.10). If the logout has no good answer, the keys to the mail are deleted all the same, the page says "not known", and it tries again when it is next opened |
| **Revoked from another device, 30 days without a visit, a new password** | The page is out at the next call, deletes the keys to the mail and the tokens, and says why that can be |
| **The browser deletes the data by itself; a private window** | A login. SCR-082, 1.10, has the cases and what the member sees |
| **No key or mouse** | Nothing. The computer's own lock is the protection, and the member is told |

**Stored in a remembered browser:** two keys that no script can read, the web keys as a ciphertext, the tokens and the device's id, in IndexedDB. **No mail, no subject and no search index.** Still no `localStorage`, `sessionStorage`, cookie, cache or service worker.

**The rest of this point is the session that forgets,** the choice "Shared or public computer: forget me".

**Nothing is stored:** no IndexedDB, `localStorage`, `sessionStorage`, cookie, cache or service worker. Keys, tokens, mail and the search over it are in memory.

| Event | What happens |
|---|---|
| **A second tab** | It is a session of its own (SCR-082, 1.7; at most 4 at once) and logs in itself. So two tabs never share a refresh token, and no lock is needed. The page opens messages and drafts inside itself, not in new tabs |
| **A reload, or the browser dropping the tab** | The session is lost, and the member logs in again. The page **always** asks before a reload or before it is closed while the member is logged in, not only with an unsaved draft: each costs a login (in a remembered browser only with something unsaved) |
| **Logout** | `POST /auth/logout` (SCR-060). Then the page loads itself anew, because a script cannot wipe its memory for certain. If the logout has no good answer, the page says "not known" and that the session ends by itself within 30 minutes. It drops its keys all the same |
| **Closing the tab** | The page tries to send a logout (`fetch` with `keepalive`), and nobody can rely on it. The vault ends the session at the latest 30 minutes after the last refresh (SCR-082) |
| **Going back to a page that the browser kept** | On `pagehide` the page drops its keys. On a `pageshow` that comes from the browser's cache it loads itself anew |
| **No key or mouse for 15 minutes** | The page logs out (*judgment*) |

| Option for a reload in the session that forgets | For | Against |
|---|---|---|
| **(1) Log in again (recommended)** | Nothing on the disk, which is what this choice is for | A tap on "reload" costs a login |
| (2) Keep the session in `sessionStorage` | Survives a reload (*observed*, MDN: "survives over page reloads and restores") | "Restores" means that the browser may write it to the disk. An opened tab can get a copy |

**The rules that stay from before:** one refresh at a time, only the latest answer counts, the one older token is kept (SCR-060, decision 5): in memory in the session that forgets, in IndexedDB and under a lock in a remembered browser. **A lost answer means "not known"** (guide, 8.7). Chromium repeats a `POST` by itself after a broken connection (*run*, 160), so *`invalid_dpop_proof`* does not show that the first one did nothing. No layer of the page repeats a `POST` by itself.

**Not measured:** Argon2id with 64 MiB in WebAssembly, on a phone too. The page's first card measures it before anything else.

*Judgment*, high confidence for "nothing is stored" on a shared computer, medium for the 15 minutes.

## e. What a browser session is

| Option | Verdict |
|---|---|
| (1) A device with the account key on the disk, as an app is | Rejected: with the account key a changed page could add a device of its own for good (SCR-082, 1.10, option 4) |
| (2) A session that is handed the account key (ARK) in memory | Rejected in favour of (3). The ARK opens the AIK, and with it a changed page could add a device of its own for good |
| **(3) A browser that is handed the reading keys, and neither the ARK nor the AIK's secret half:** a listed device of its own kind if it stays signed in, a session if it forgets | **Recommended.** SCR-082 has the list and the ways to hand them over |

So the page reads, sends, moves and labels mail. It does **not** add or revoke devices, replace keys, release an address or change the password. **It never asks for the 24 recovery words, and the page says so.** Those need a native app or the command-line client. Administration is not served to a web session either.

*What stays weaker than an app* (*worked out*): a session that forgets cannot notice that the vault shows an older state than yesterday; a remembered browser notices it for the KeyBundle only. The page must load mail again at each visit, and searches only what it has loaded.

**A shared or strange computer.** A bad program, a bad browser or an extension with broad permissions sees the password and everything on the screen, and can take the reading keys. No page can prevent that. Saved attachments stay on that computer. The page says both at the login, asks "Stay signed in on this browser" or "Shared or public computer: forget me", and offers "log out" in every view. SCR-082 says what a stolen password alone is worth.

*Judgment*, high confidence for (3).

## f. The name and the certificate

SCR-082, 1.1 to 1.3, and SCR-079 (**proposed**, pull request 125). In short: a name of its own, a certificate of a public authority, **over a key of its own**. The key that native apps pin is not touched, and renewing one never breaks the other.

## g. Files, and content that nobody can trust

**No server change.** Blobs are ciphertext, `application/octet-stream`, `nosniff`, `attachment` and `no-store`, and the address of a blob opened by hand gets `401`. **This matters more now,** because the page lives on that origin: a blob shown as HTML would run with the keys in reach, **and in a remembered browser with keys that last** (SCR-082, 1.10). `%2F` in a path arrives unchanged (*run*, both engines).

**For the page's card:**
- No `Expect` and no streamed body over HTTP/1.1 (*observed*). Refresh the token and send `GET /.well-known/jmap` right before a large upload; the body is a `Blob`. Hash in pieces with `sha2` in WebAssembly: `crypto.subtle.digest` takes no stream.
- HTML mail is cleaned and shown only in `<iframe sandbox="" srcdoc="…">`, without `allow-scripts` and `allow-same-origin`, with a policy of its own inside: `default-src 'none'; img-src data:; style-src 'unsafe-inline'`. Nothing remote loads (ADR-020).
- An attachment is saved and never opened in a tab: a `blob:` address has the page's origin (*observed*).
- A link shows its address first and opens with `noopener` and `noreferrer`. No text of a mail reaches `innerHTML`.

## h. Push for browsers: later

While the page is open: the socket, or the timer. A remembered browser could be woken with the page closed, but that takes a service worker, which this page does not have. Web Push also needs a guard against R-32 (the vault would send to an address that a member gives) and an owner for its key (O-31). *Judgment*, high confidence.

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
| 8 | An `inkfoldmail://` link must be registered on each system. A computer without a camera needs a field to paste it | macOS, Windows | ADR-009, point 5 | The client cards |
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

### Change 1: B1.1, FR-7, and B5.8
- **Now**, FR-7: "push through the relay to APNs, Web Push and WebSocket, with sealed previews." **Proposed:** "push through the relay to the platforms' push services, and by WebSocket while a client is open. Web Push comes later." (That a V1 push has no preview is ADR-020's, proposed, and SCR-008's.)
- **Now**, B5.8: "**Web Push.** RFC 8291 `aes128gcm` with VAPID (RFC 8292), for the web client." **Proposed**, added: "Not in the first version. Before it is built, the addresses that the vault may send to are limited (R-32)."
- **Now**, B5.8, "Fallbacks": "A foreground WebSocket, opportunistic background refresh, and Web Push for the web client." **Proposed:** "A foreground WebSocket and opportunistic background refresh."

### Change 2: SCR-060
| Place | Now | Proposed |
|---|---|---|
| Decision 7, the handshake | the token and the proof stand in `Authorization` and `DPoP` | Added: "On the web listener they stand in `Sec-WebSocket-Protocol`, as SCR-066, point c, has it" |
| Decision 1 | the table of endpoints | Added: the files of SCR-066, point b, and the endpoints of SCR-082, on the web listener |
| "What this does not decide" | "**A client in a browser.** ADR-020 (proposed) and B5.11 leave it out. No answer has a CORS field, and a page cannot set `Authorization` or `DPoP` on a WebSocket (*recalled*)." | "**A client in a browser** is SCR-066's and SCR-082's. No answer has a CORS field." |
| "Conflicts", row 13, last column | "An app outside the browser can be built on this. A page in a browser cannot, see above" | "An app outside the browser can be built on this, and a page with SCR-066 and SCR-082" |

### Change 3: SCR-061, section 11, and `spec/crypto.md`, K-48
"(Web Push; there is no web client in V1, CTO decision H40)" becomes "(Web Push, which comes later: SCR-066, point h)". "FR-7; no web client in V1 (CTO H40)" becomes "FR-7; Web Push comes later (SCR-066, point h)".

### Change 4: mentions elsewhere
Not edited here. `plan/tasks/T20.md:602`, "no web client in V1": to read "Web Push comes later (SCR-066)". `adr/010-previews-and-edge-seal.md:68`, "Web Push to the web client carries the same signed preview": holds only once Web Push is built. `adr/009-enrolment-before-certificate.md:365` (passkeys for a web client) stays a trigger to look again.

## What changes in the cards and in merged code

SCR-082 has the whole list. The acceptance of 2026-12-29 releases no card. From this request alone:

| Card | Change |
|---|---|
| T20c3 (files) | None in code. One test: no answer has a field that begins with `Access-Control-` |
| T20c4 (WebSocket) | The three subprotocols, on the web listener only; test 1 |
| T26 (push) | Loses Web Push for the first version |
| T40 (relay), T41 (client identities) | Gaps 3 and 5 of point i |
| New, without a card | The files in `vault-core`; the page; build targets for Windows and Android; the client library; each native client |

**Merged code that changes later:** `crates/vault-core/src/http/path.rs`, `serve.rs` and `answer.rs` (the web listener's own table, the files and their fields). **Nothing merged is wrong, and nothing in work has to stop.**

## Tests

1. **T20c4:** the recorded handshake of a page in Chrome, Firefox and Safari is accepted on the web listener. The answer has `jmap` alone, and neither token nor proof is in any answer or log line (`inv_7_…`). Another order, a fourth value, two `at.`, no `Origin`, another `Origin`, an `Authorization` field: refused. The same handshake on the listener for native apps: `401`.
2. **The files:** each path has its exact bytes, type and fields. A query, another path, another method, a path with `..` or `%2e`: SCR-060's answers. The bytes are those of the release (a hash in CI).
3. **The page, on a shared computer:** after login, logout and reload every store of the browser is empty. After "back" the page asks for the login. **In a remembered browser:** SCR-082, tests 13 to 17.
4. An HTML mail with scripts, forms, remote images and `<base>`: nothing runs and nothing is loaded. An SVG attachment is saved and not opened.
5. A `POST /jmap` with a `/set` whose answer is lost: the page reads the changes first.
6. Measured: Argon2id with 64 MiB; the size and time of the first load; an upload of 72 MiB; the header fields that Firefox and Safari send, against the limits of T20c1, 32 and 8,192 bytes (Chromium 160 sent at most 19 and 1,191: *run*).

## A limit to tell the members

**The CTO's reading of INV-12, 2026-12-29:** it binds the roles that the system gives. A page that the vault sends anew at each load is a way that a role gains, so INV-12 needs new words for members who use the page (SCR-082). A package that is installed once and is the same for everybody is no such way, but its publisher is trusted, outside any role, and that must be told too. **Before real mail, every member of an install whose operator also makes or hands out the client is told in plain words that this person could take their key.** The duty stands in ADR-020, point 4, as the CTO's condition, and covers the page.

## Questions

For the CTO, ruled on 2026-12-29 as the text recommends: a to h; `vault-core` or a process of its own (b); in the session that forgets, a login after each reload and for each tab (d); the remembered browser (SCR-082, 1.10).

For the CEO, answered on 2026-12-29 (`docs/company/decisions.md`): the first login on a browser takes the password and a confirmation from a trusted device, and the first real install does not wait for the page. Whether V1 has the browser client **was not said**; the second sentence of H40 stands, so the pilot uses the command-line client. Still for the CEO: accounts at stores and signing services for the native apps, with their cost.

## Not checked

- Firefox, Safari, Edge and phones: nothing was run there. The header fields of point b, the frame with `srcdoc` under them, `keepalive` at closing and the browser's own cache of pages were not run anywhere.
- What a browser keeps on the disk of a page that stores nothing (swap, crash reports).
- The key stores of Windows and Android.
- No cryptographer has seen any of this.
