# SCR-082: Login on the web, and access from the Internet

- Status: **proposed.** Nothing here is in force and nothing here is built. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- **One question is the CEO's: is the password alone enough, or is a confirmation asked for too? Asked on 2026-12-29, not answered.** Until it is, ADR-017 stands, and **form A is the working design by the CEO's decision of 2026-12-28**, not by a new one. Form B is described as the alternative
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. **Not checked by a second agent yet**
- Spec sections changed: B1.2 (INV-3, INV-4, INV-10, INV-12), B2.1 (A9, A11), B2.3, B3 (the diagram), B3.1, B5.7, B5.11, B6.2
- Protected parts touched (B0.9): the cryptographic design (new labels and one new sealed object)
- Invariants: INV-3 and INV-12 get new words for members who use the page. INV-4 and INV-10 each get a sentence. INV-13 is unchanged
- Human review needed: the CTO under the CEO's delegation; the cryptographer before real mail (B6.9); the CEO for the questions at the end
- Rulings of the CTO of 2026-12-29 worked in: the frame numbers (part 6), `auth.db` version 1 (1.7), the web device's key under the ARK (1.8), the end of all web sessions when an app device is revoked (1.7), and for the name, port 8444 before the first certificate and the certificate's cards the side of SCR-079 (1.1 to 1.3, part 6)
- Sources: the CEO's words of 2026-12-28 and 2026-12-29 (`docs/company/decisions.md`); SCR-069, 070 and 071, the requests on enrolment, and SCR-079, the web name, its certificate and its DNS records (pull request 125) (all **proposed**, not on `main` when this was written); ADR-003, 009, 017, 018 and 020 (**proposed**); findings R-06, RC-19, AF-21 and R-28; SCR-045, 060, 062, 064 and [066](066-browser-client.md); card T39; RFC 8657, 8737, 9449 and 9807

*Observed*: read in the named text. *Worked out*: a step of logic or a sum. *Judgment*: an opinion. *Recalled*: from memory.

## Summary

SCR-066 has the page. This request has what the page needs from the server: a name on the Internet, a listener that asks for no client certificate, a login by name and password, a short session, limits against guessing, and honest invariants.

- **The page never gets the account key.** It gets the *web keys*: what is needed to read and to send, and nothing that can add a device or replace a key.
- **Form A, the working design:** the password opens a request. A device with the app hands over the web keys, after the member has typed a code into it. A member without such a device at hand uses twelve *web words* on paper.
- **Form B, the alternative:** the password alone opens the web keys, which lie on the vault wrapped under it.
- **How the web keys reach the page stands behind one interface** (1.9), so B can be added later without a change to the rest.
- **Recommended: stay with A** (*judgment*). B is simpler to use and the more literal reading of "the way we do for gmail". But it takes back the decision of 2026-12-28, and then one guessed, reused or watched password opens all mail.

**The words of the CEO.** 2026-12-29: "no user needs to login using web app everytime the way we do for gmail or other email providers", and "UI will be on same server, however, the apps can be installed on other devices as well so not sure how that will work". The directive of 2026-12-28 (`docs/company/directives/`, R-06) has: "A password alone cannot unlock historical mail or enroll a trusted device. Require an existing trusted device or the member’s independently held recovery secret." Everything else here is a proposal.

## Part 1. The way in, the same for A and B

### 1.1 The name

*Now* (`spec/SPEC.md:847`): `mail-api.<domain>` is spliced to the vault, "Any other name goes to `edge-public`". The diagram in B3 says the same.

*Proposed:* the signed configuration gains **one** more name, `web_name`, for example `mail.example.org`: `init` proposes `mail.<domain>` (SCR-079, change 1). If it is there, `edge-gate` splices it, as raw TCP over WireGuard, to a second port of the vault, `vault-core:8444`. All else stays. It is **absent by default**: then no page exists and nothing here is reachable.

- `edge-gate` compares the name as it does the first (T39). There is one such name for each install, and it is neither `mail-api.<domain>` nor the name of the MX host.
- An install whose apps use the private network may switch the page on. `edge-gate` then runs in tailnet mode too, with this one name and without `mail-api`.
- **INV-13 is kept word for word.** The edge splices bytes. It sees the address, the name, the time and the amount.

### 1.2 What replaces the client certificate, for this name only

*Now* (B5.11): "The vault requires a device client certificate before it reads any HTTP byte." A browser has none.

**The rule stays for `vault-core:8443` and every native app.** For `:8444` alone this replaces it:

0. **Before the first certificate the port is open and answers only the certificate authority's challenge** (1.3). It closes every other connection in the TLS handshake, so no HTTP byte is read and no page is sent.
1. After that: TLS 1.3 with the server's certificate. No client certificate is asked for.
2. **Before a login only these are answered:** the files of SCR-066, and `POST /web/login/start`, `/web/login/finish` and `/web/collect`. Every other known path gives `401` from its header fields alone, before a byte of a body is read. That is the order SCR-060 has today.
3. The bodies of those three calls are at most 4,096 bytes, read by the strict reader with a `Budget` of 8 items and depth 1 (INV-5).
4. The limits of 1.5 stand in front of the password.
5. **Never served on `:8444`:** `/enrol`, `/link`, `/recovery`, `/auth/login/*`, `/auth/password/*` (all `404`), `/web/request`, `/web/approve`, `/web/refuse` and `/web/access` (all `404`: they are the apps'), the methods of administration, and from the API `Device/set`, `Device/revoke`, `Device/renewCert`, `Key/set` and `Alias/set` (all `forbidden`). An owner who uses the page is a plain member there.

*What it costs, plainly.* A11 has "mutual TLS before any HTTP byte". For this name that wall is gone. A fault in the TLS library, the HTTP library, the JSON reader or the OPAQUE code can then be tried by anybody, and members who never use the page share the process. So the switch is off by default, and `doctor` says what it opens.

| Option | For | Against |
|---|---|---|
| **(1) A second name, port and rule (recommended)** | Native apps lose nothing. A closed port when off | Two listeners |
| (2) One name, the certificate optional | One listener | Weakens the rule for everybody: one wrong branch opens the native side |
| (3) A client certificate in each browser | Keeps the rule | A step on every computer, against "from any computer" |
| (4) The edge ends TLS for the page | Simple | Breaks INV-13 |

### 1.3 The certificate

- **A key and a certificate of their own** for `web_name`, from a public authority. The key that the invite's `spki` names is another one and stays. No app pins the web key. It stays the same at a renewal, so that `doctor` can compare it (SCR-079, change 2).
- The vault can prove the name itself. The TLS-ALPN-01 check is a TLS connection with the name in the SNI (*observed*, RFC 8737), and `edge-gate` passes it on. No access to the DNS is needed.
- **The danger.** For the same reason *the edge* can answer that check itself. A taken edge could get a valid certificate for `web_name`, send a page of its own and take the web keys of whoever logs in (*worked out*). That would break INV-10 for those members. So a DNS record must name the vault's account at the authority:

  ```
  mail.example.org. CAA 0 issue "authority.example; validationmethods=tls-alpn-01; accounturi=https://authority.example/acct/1"
  ```

  With it an authority "MUST only consider that Property to authorize issuance" for that account (*observed*, RFC 8657, 3). A second record, `CAA 0 issuewild ";"`, forbids certificates for `*` (SCR-079, change 4). **`doctor` fails without them.** The account's key lies on the vault only, and the domain's DNS must not be run on the edge. Without DNSSEC the record gives no more security against somebody who sits between the authority and the domain's name servers (RFC 8657, 5.6).
- **The order of the first time** (SCR-079, change 3; the CTO's ruling). The authority can check the name only if `:8444` answers it. So the port is open before there is a certificate, and answers the challenge (`acme-tls/1`) while an order of the vault is open, **and nothing else**. The operator starts that order after `doctor`'s lines on the web address and the CAA records read PASS. `doctor`'s line on the certificate can pass only afterwards. So no page is served before the two records are right. *Corrected:* this said that the vault does not open `:8444` before `doctor` has passed; then no certificate could ever be fetched.
- *What stays:* an authority that ignores the record; whoever controls the domain's DNS; the operator.
- The name appears in public lists of certificates (*recalled*), so it holds no person's name.
- Where the web key lies is in SCR-079, change 2 (`/data/tls/web.key`, on the vault only). The other keys of O-31 stay open. The crate that fetches certificates is not chosen (G3).

### 1.4 The address of the client

Behind the splice the vault sees one address for the whole Internet (AF-21; T39, open point 7). A limit for each source needs the real one.

*Proposed:* on connections to `:8444`, and only there, `edge-gate` first sends a PROXY protocol header, version 2, in its binary form: 28 bytes for IPv4 and 52 for IPv6 (*recalled*; its text goes into `vectors/` before the card). The vault takes exactly one, only from the edge's WireGuard address, before TLS, and otherwise closes the connection.
- It is used **for limits only**. A taken edge can lie in it and gains guesses, no access.
- It is never logged in full (INV-7).
- T39 has "The gate originates no byte". That stays true towards the client, and the client's own bytes follow unchanged.

### 1.5 Limits against guessing

| What is counted | Limit | Source |
|---|---|---|
| Starts of a web login from one source (an IPv4 address, or an IPv6 /64) | 30 an hour | B5.7, "30 attempts per hour per IP address", which SCR-062 keeps for calls that no registered device signs |
| Starts for one account, from all sources together | a wait of 1 s × 2ⁿ, at most 15 minutes; n counts since the last login that finished | B5.7 |
| Open logins in all | 1,024, each for 60 s | *judgment* |
| New connections | B5.11's three limits at the gate, unchanged | B5.11 |

- **Each start counts, not each failure,** because the answer to a start already lets the sender test one password (SCR-062).
- This count is one of its own. **A stranger can never make an installed app wait.**
- *Worked out:* one account can be tried 13 times in the first hour and 4 times an hour after it: at most 105 on the first day, then 96 a day, about 35,000 a year. That is for the whole Internet together, however many addresses take part. A login by the member sets the count back and gives 13 more.
- *The cost:* whoever knows a login name can keep the web login of that account shut, up to 15 minutes at a time. The apps go on. *Judgment:* accepted, because the other choice is more guesses. An office behind one address shares the 30 an hour.
- **Unknown names look the same.** They get the library's dummy answer (B5.7) and the same waits, kept in 1,024 shared places, so that names cannot fill the memory. A small difference in time may stay: a test measures it.
- **The password:** at least 12 characters, and none from a list of common ones that comes with the app (A). B: see 3.2.

### 1.6 The calls

The web base address is `https://mail.example.org`, and `htu` begins with it. SCR-060's "one listener and so one base address" becomes "one for the apps and, if switched on, one for the web".

| Call on `:8444` | Request | Answer |
|---|---|---|
| `POST /web/login/start` | `{"login":"alice","ke1":"<96 bytes>","sessionKey":"<32 bytes>"}` | `200` `{"attempt":"<32 bytes>","ke2":"<320 bytes>"}` and a `DPoP-Nonce` |
| `POST /web/login/finish` | `{"attempt":…,"ke3":"<64 bytes>","way":"device","sealTo":"<1,216 bytes>"}`, or `"way":"words"` without `sealTo` | `200` `{"request":"<16 bytes>"}`; for `words` also `"wrappedKey"` and `"webKeys"` |
| `POST /web/collect` | `{"request":…}`; for `words` also `"signature"` | `200` `{"state":"waiting"}`, or once a pair of tokens **and `"deviceId":"<32 hex digits>"`, the id of the session**; for `device` also `"sealed"` |
| `/auth/refresh`, `/auth/logout`, `/.well-known/jmap`, `/jmap`, upload, download, `/jmap/ws` | as in SCR-060 and SCR-066 | as there |

- Bytes are unpadded base64url (SCR-053). The page makes the session key (Ed25519) before `start`.
- `start` has no proof, because no key is known yet. **`finish` and `collect` have a proof without `ath`** (SCR-060, decision 5), checked against the `sessionKey` of that `start`. The nonce is made for the attempt and serves for nothing else.
- An attempt ends after one `finish`, right or wrong, and after 60 s. A wrong one is `403` `x:loginFailed`, also for an unknown name, an account that is not active and one without web access. So nobody learns which it was; the app tells the member.
- **The page learns its id only from that answer.** `/auth/refresh` needs a `deviceId` (SCR-060), and the vault makes the id when it registers the session (1.7). The page sends it with each refresh and forgets it with the tokens. It is no secret: without the session's key and the refresh token it opens nothing. A refresh does not repeat it, so SCR-060's pair of tokens stays as it is.
- *If that answer is lost,* the page has neither id nor tokens and logs in anew. The session without a page ends after 30 minutes.
- **A right password alone gets no token,** and so no list of messages, times or sizes.

### 1.7 The session, and how its key may log in

**The question.** Login names a registered device (SCR-060), INV-4 asks for a registered key, and an account has at most 16 devices (ADR-017, point 9, proposed). A page has a new key at each visit. *The answer:* a second kind of key, the **web session**. It is registered *by* a login, and only for its own short life.

| Moment | What the session key is | What it may do |
|---|---|---|
| `start` | A key that a stranger names. Kept with the attempt, in memory, 60 s | Nothing |
| `finish` with the right password | The key of an open request, in memory, 5 minutes | Ask `/web/collect` |
| The way is done (1.9): a device of the member has confirmed, or the web words were proved | **Registered:** a row in `device_key` with a fresh random id, and a row in `web_session`, in the transaction that makes the tokens | What 1.2 leaves on `:8444` |
| The end | Both rows are deleted, and the tokens with them | Nothing. The id is never used again |

So a session key never logs in by itself: the login is what registers it. After that tokens, proofs and refresh work as they are merged.

| | A lasting device | A web session |
|---|---|---|
| Admitted by | an invite, a device link or the 24 words, and a device list signed by the AIK | web access switched on by such a device; then the password and a way, each time |
| In the signed device list; known to the edge | yes | **no.** Only the one web device of 1.8 is |
| How many | 16, the web device included | **at most 4 at once**, not counted among the 16. A fifth login ends the one that was refreshed longest ago |
| Refresh token | 30 days | **30 minutes** |
| Longest life | none | **12 hours from the login** |
| A spent refresh token comes back | the device is revoked | the session ends; no device is touched |
| Holds the ARK | yes | no |

- **Two tabs are two sessions.** Each has its own key, login and tokens, and each counts among the 4. A reload is a new session too. The old one lives on for up to 30 minutes, if the page's logout did not arrive.
- **One open request for each account.** If two tabs log in at the same moment, the second replaces the first, and the first says "start again".
- **The server ends a session** at the first of: 12 hours; 30 minutes without a refresh; a logout; a fifth login; "end" in an app; a suspension; web access switched off; a finished password change, a recovery or a reset of the account's keys; **an app device of the account revoked**. Its WebSocket closes with it.
- **Revoking any app device ends all web sessions of the account,** whichever device confirmed them, and the open request too. `vault-auth` deletes the device and the sessions in one transaction. So a session that a lost phone confirmed does not outlive the phone. Web access stays on.
- Every app of the member shows the open sessions with their begin.
- `/auth/login/*` refuses the id of a web session. Its access tokens have a third origin, `web`, which `Key/set` and the password change refuse.
- *Against ADR-003, point 4* ("the vault may always stop access, and may never grant it"): the vault grants a session without a signature of the AIK. In form A a device of the member, or the web words, stand behind it. A vault that cheats gains nothing by it that it does not have: it holds the ciphertext, and it cannot make web keys.
- The numbers 4, 30 minutes and 12 hours are *judgment*.

`spec/auth.sql` gains these tables **in version 1, which is amended**: no install exists, so there is nothing to migrate. Version 2 begins with the first install.

```sql
CREATE TABLE web_session(device_id BLOB PRIMARY KEY REFERENCES device_key ON DELETE CASCADE, begun INTEGER NOT NULL, ends INTEGER NOT NULL) WITHOUT ROWID, STRICT;
CREATE TABLE web_access(account_uuid BLOB PRIMARY KEY REFERENCES credential ON DELETE CASCADE, web_device BLOB NOT NULL CHECK(length(web_device)=16), wrapped_web_device BLOB NOT NULL CHECK(length(wrapped_web_device)=131)) WITHOUT ROWID, STRICT;
```

and `access_token.origin` allows `'web'`. `wrapped_web_device` is in 1.8, and the table for web words in 2.3.

### 1.8 The web keys, and sending

**Web access is off for each member until one of the member's own devices switches it on.** That device first shows the text of part 5. It then makes a *web device*: one Ed25519 key that stands in the signed device list as one of the 16. Each entry there has a kind byte (SCR-069): 1 is an app or the command-line client, **2 is the web device, and a list has at most one**. An entry of kind 2 never logs in at `/auth/login/*`, approves nothing and signs no list. The edge learns of it as it does of any device (ADR-018), so sending from the page needs no new rule there. That key signs submissions and nothing else. The calls are signed by the session's own key.

**The web keys** are exactly:

| Field | Why |
|---|---|
| `install_id`, `account_uuid`, the web device's id | binding |
| the secret keys that open mail, present and retained: the OpenPGP encryption subkeys and the MEK | to read |
| the thread key, and the keys for names and labels once O-10 defines them | to sort and to name |
| the web device's secret key | to send |
| the edge's seal key and the hash of the present KeyBundle, as the device has them pinned | to check mail and to seal outgoing mail |

**Not in it: the ARK, the AIK, the OpenPGP primary key, and anything from the recovery words.**

- *Why not the account key,* which was the first idea. Whoever holds the ARK has the AIK, and with it and the vault can list a device of their own for good (ADR-017, point 6). Without it, a thief of a web session can read the mail and send as the member until a device of the member stops the web device and makes new reading keys. That needs no recovery words. **What was read stays read,** and stored mail that the thief copied stays open to the thief.
- The exact bytes belong in `spec/crypto.md`.

**How the member's other apps get the web device's key.** Any app may have to confirm a login, so each needs it. The app that makes the key wraps it under the ARK, in the form that `spec/crypto.md`, 4.2, has for the other keys, with a new `key_type`: `web-device`, label `inkfoldmail/v1/ark-key/web-device`, plaintext the 32-byte Ed25519 seed. A `WrappedKey` of it has 131 bytes (*worked out*: 124 for `aik`, and the name is 7 bytes longer). It lies in `web_access`.

- The apps read it with `GET /web/access`, on their own listener. The answer has the web device's id, the wrapped key and the open sessions. `404` there means that web access is off.
- An app takes the opened key only if its public half is the one of the kind 2 entry in the signed list. An older wrap that the vault sends fails there.
- It adds nothing to what the vault can open: ciphertext under the ARK, as the AIK is today.
- **After a lost or stolen app device** the app that revokes it also revokes the web device, makes a new one, and writes the web keys for the web words anew, if there are any. *Why:* the lost device knew the old key. (*Asked for by SCR-071; not ruled yet.*) It also knew the ARK. So if it was stolen, only the reset of the account's keys shuts it out for good, as for all keys under the ARK (ADR-017).

### 1.9 One interface for the way the keys reach the page

After a right password the vault has an *open request*: `request`, the account, `sessionKey`, the way, and 5 minutes to live. A *way* turns it into web keys on the page, and the vault gives the tokens only when the way is done. Session, limits, files, API and web keys do not know which way it was.

| Way | What the member adds to the password | Status |
|---|---|---|
| `device` | a code typed into the app (2.1) | the working design |
| `words` | twelve web words (2.3) | the working design, for a member without the app at hand |
| `password` | nothing (part 3) | **the alternative. Not built unless the CEO decides so** |

A client or vault that gets an unknown way refuses it.

## Part 2. Form A: the password and a confirmation

### 2.1 With a device

1. The page makes a session key and a hand-over key pair (X-Wing, suite `0x0002` of B6.6) in memory. The member types the login name and the password.
2. `start` and `finish`. The vault keeps **one** open request for the account. A newer one replaces it.
3. The page shows a **code of six digits** and says: "Open inkfoldmail on your phone or computer, choose *Log in on the web*, and type this code."
4. The app asks `GET /web/request` on its own listener, with its token. The answer has `request`, `sessionKey`, `sealTo` and the time. **The app shows no code.** The member types the one from the page, and the app compares it with its own result:

   `code = first 8 bytes of SHA-256(label ‖ LP(install_id) ‖ LP(account_uuid) ‖ LP(request) ‖ LP(sessionKey) ‖ LP(sealTo)), as a big-endian number, modulo 1,000,000`

   After three wrong codes the app refuses the request.
5. The app asks for the phone's unlock and sends `POST /web/approve` `{"request":…,"sealed":…}`. `sealed` is the web keys under HPKE `seal_once` to `sealTo`; the associated data are the label and the same five fields. `POST /web/refuse` ends the request.
6. The page asks `/web/collect` every 2 s, gets the tokens, its `deviceId` and `sealed` once, and opens it. The vault forgets `sealed`.

New labels: `inkfoldmail/v1/web/code` and `inkfoldmail/v1/web/keys`. No primitive is new.

- **Why the member types the code.** With a mere "Is this you?" a member taps yes for a stranger who has the password and logs in at the same moment. The typed code belongs to the page in front of the member.
- *What it does not stop:* a false page at another address that passes everything on while the member types. It gets that session. The address is the only sign.
- *It gives no protection against the vault,* which sends the page.
- No push is needed: the member opens the app. The command-line client can confirm too.
- A login needs the vault and the app online. The edge must agree only when web access is switched on or off.

### 2.2 What the vault stores

The two tables of 1.7 and the web device in the signed list. **The only key among them is the web device's, wrapped under the ARK** (1.8), which the vault cannot open. The keys that open mail are not stored for the web, unless the member asks for web words. ADR-017, point 2, stays: the export key of OPAQUE is used for nothing.

### 2.3 A member whose only client is the browser: web words

The directive of 2026-12-28 asks for "an existing trusted device or the member’s independently held recovery secret". The 24 recovery words themselves must not go into the page: a changed page would take them, and they replace every key for good. So:

| Option | Verdict |
|---|---|
| (1) The 24 words at each web login | Allowed by that decision, and **rejected here** for the reason above |
| **(2) Web words: a second secret on paper, which opens the web keys and nothing else** | **Recommended.** *The directive says "recovery secret", and web words recover nothing. Whether they count is not settled: the CTO puts it to the CEO, or rules it as a reading* |
| (3) A passkey or security key, with its PRF output as the secret (B6.1 names it) | The best later addition: it is tied to the page's address, so a false page gets nothing. Passkeys are out of V1 (H18), so it needs its own request |
| (4) Form B for such members | See part 3 |

**The protocol.**
1. In the app the member chooses "Web words". The app makes 128 random bits and shows them as twelve BIP-39 words, once.
2. It encrypts the web keys with XChaCha20-Poly1305 under a random 32-byte *web wrapping key*, and that key the same way under `HKDF-SHA256(128 bits, salt = account_uuid, info = "inkfoldmail/v1/web/words-wrap")`. The app also wraps the web wrapping key under the ARK, as in 1.8 (`key_type` `web-wrap`, label `inkfoldmail/v1/ark-key/web-wrap`, 129 bytes). So any app of the member can write the web keys anew when a reading key or the web device changes. Associated data: the label, `install_id`, `account_uuid`, the web device's id and a serial that rises.
3. At a login with `"way":"words"` the page gets both ciphertexts after a right password. The member types the twelve words, and the page opens the web keys.
4. The page signs `label ‖ LP(install_id) ‖ LP(account_uuid) ‖ LP(request) ‖ LP(sessionKey)` with the *words key* and sends it to `/web/collect`. The words key is an Ed25519 key whose seed is `HKDF-SHA256(128 bits, salt = account_uuid, info = "inkfoldmail/v1/web/words-key")`; the vault has its public half from the app. Only after that check are there tokens. So the password without the words gets no metadata. *It is not the web device's key,* because every session holds that one: whoever kept it from an earlier session, and had the password, would come in without the words.

New labels: `inkfoldmail/v1/web/words-wrap`, `inkfoldmail/v1/web/keys-at-rest`, `inkfoldmail/v1/web/words-key` and `inkfoldmail/v1/web/open`. Stored:

```sql
CREATE TABLE web_wrap(account_uuid BLOB PRIMARY KEY REFERENCES web_access ON DELETE CASCADE, way TEXT NOT NULL CHECK(way IN('words')), serial INTEGER NOT NULL, open_pub BLOB NOT NULL CHECK(length(open_pub)=32), wrapped_key BLOB NOT NULL CHECK(length(wrapped_key)=72), wrapped_web_wrap BLOB NOT NULL CHECK(length(wrapped_web_wrap)=129), web_keys BLOB NOT NULL) WITHOUT ROWID, STRICT;
```

- 128 random bits cannot be guessed from a stolen disk.
- Typed at each login on a strange computer, the words can be seen there. Together with the password they open the mail until the member makes new ones in an app. The app says so and recommends the code.

**The beginning, the recovery and the yearly change of keys still need an app or the command-line client once,** because the page never holds the account key or the 24 words. A member without a device of their own makes the account on one they borrow from somebody they trust, and removes the app after it. Without that, the account cannot be made (*judgment*: the honest limit of the page).

### 2.4 A lost password

As ADR-017 has it (H36): a new password takes the 24 recovery words, in an app. No administrator, e-mail or web page can set one, and the page says so in place of "forgot password?". Nothing for the web is made anew. A member with an app and without the 24 words keeps the app and loses the web login. Lost web words: new ones are made in an app.

## Part 3. Form B, the alternative: the password alone

**It would reverse the decision of 2026-12-28, so it needs the CEO's own words first.**

### 3.1 The protocol

As 2.3, with one difference: the web wrapping key lies under `HKDF-SHA256(export_key, salt = account_uuid, info = "inkfoldmail/v1/web/password-wrap")`. `export_key` is OPAQUE's (RFC 9807): only a client that has the password can compute it. `way` gains `password` in the call and in the table. The key that signs for `/web/collect` comes from `export_key` too, under a label of its own. The page has its tokens without a further step. `/auth/password/finish` gains the new wrap, written in the transaction that replaces the OPAQUE record.

### 3.2 What it needs besides

- **A password that cannot be guessed offline.** The app makes it: six words of the BIP-39 list, 66 bits (*worked out*: 6 × 11). A password of the member's own choice is refused for the web, or R-06 is back in full. People will write it down or let the browser keep it (*judgment*).
- **`ServerSetup` sealed to a TPM** (O-33 becomes a condition). Without its secret nobody can test a guess against a copied disk (*observed*, RFC 9807: the key of each account comes from `oprf_seed`; the rest is *worked out*).

### 3.3 The member with only a browser, and a lost password

B serves such a member from day to day without words on paper. The beginning, the recovery and the yearly change still need an app once, as in 2.3. That the page should hold the ARK and show the 24 words at those moments is **not proposed**: a changed page would take everything for good.

A lost password is as 2.4, and the app then writes the wrap anew. **Whoever has an old backup, its login secret and the old password still reads the mail of that time.** A new password does not undo that.

## Part 4. What an attacker gets, and the honest words

### 4.1 Side by side

"Web members" are those who have switched web access on. Other members are touched by the last row only.

| The attacker has | A | B |
|---|---|---|
| The vault's disk or a backup, without the login secret | Metadata, as today (A4). No key that it can open | The same |
| The disk **and** the login secret | Can guess passwords offline. A found one opens nothing without the device or the web words | **A found password opens all mail of that web member** |
| The running vault | Changes the page. **Each web member who logs in from then on loses the reading keys: all mail, old and new** | The same. **And offline guessing at once, also for web members who never log in again** |
| The password only (guessed, reused, seen) | An open request, which the member would have to confirm by typing the thief's code. No mail and no metadata | **All mail, from anywhere, until the password is changed** |
| The password, and a false page at another address | One session, if the member goes through with it. With web words typed there: as B | The password, so all mail, again and again |
| The network between browser and vault | The name, times and amounts. With a false certificate: as the running vault, for whoever logs in then | The same |
| The edge | What the network gets, and the addresses. 1.3 is what keeps it from a certificate | The same |
| The computer on which the member logs in | That session, and the reading keys that it held. With web words: also those | The same, and the password, so every later session |
| A fault in the code before the login | What `vault-core` holds: ciphertext and metadata of **all** members, and the page | The same, and the wraps |

### 4.2 Recommendation

**Stay with A** (*judgment*: high confidence that it is the safer one, medium that it suits what was meant). It keeps the decision of 2026-12-28, stores nothing that a password opens, and makes a lost password a nuisance and not a disaster. Its price is the app, or the paper, at each login. Many mail providers ask for a tap on a phone at a new login, so it is not strange to people (*recalled*).

*What would change it:* the CEO says "password alone". Then B with both conditions of 3.2, and the decision of 2026-12-28 is recorded as changed.

### 4.3 The exact new words

**INV-3**, added after "The vault never holds an unwrapped private key, ARK, AIK or MEK":

> For a member who has switched on the web page, this holds only as long as the vault sends the page of the signed release. The page holds that member's reading keys during a session, and whoever controls the vault can change the page and take them. The page is never given an ARK, an AIK or the recovery words.

*Enforced by:* as now, and: the files are compiled in and equal to those of the release; the type that a client seals for the page has no field for an ARK or an AIK; web access is off until a device of the member switches it on. *Verified by:* `xtask check-layers`; a hash test; a test of that type. The unwrap code inside the page is data in the vault's program and is not linked, so `check-layers` does not see it.

**INV-12**, added after its present text, or after the shorter one that ADR-017 proposes:

> Whoever controls the vault's host, or gets a certificate for the web name, can obtain the reading keys of a member who logs in on the web page while that lasts. They can then read all mail of that member, stored and new, until the member's keys are changed, and send as that member until the web device is stopped. They do not obtain the ARK. A member who has not switched the page on is not affected. The member is told this before switching it on, and at every login.

*Only with B, added:* "Whoever has the vault's disk and its login secret can also guess the password of such a member offline, and obtain the same."

**INV-4**, added: "A web session's key counts as registered from the end of its login until the session ends. The calls before that, `/web/login/start`, `/web/login/finish` and `/web/collect`, change nothing but the login itself."

**INV-10**, added: "For members who use the web page this rests on the edge not getting a certificate for the web name (SCR-082, 1.3)."

**ADR-009, point 2,** has "No HTTP byte is read before mutual TLS in any case": it gains "on the listener for the apps". **ADR-003, point 4,** gains "A web session is no device: SCR-082, 1.7". Both are proposed records and are not edited here.

**INV-13 and INV-11** are unchanged. **INV-15** holds for the page: it comes with the vault's signed release.

**B2.1.** A9, residual, after "never past mail (E-13)": "except the mail of members who use the web page (INV-12)". A11, mitigation: "mutual TLS before any HTTP byte, except on the web name; there: a closed list of calls before the login, and limits for each source and each account; `edge-gate` rate limits". *Only with B,* A4, residual: "with the login secret: offline guessing against web members". **B2.3**, "User private keys, ARK, AIK": "devices only" becomes "devices; the reading keys of web members also in the page, during a session".

**B3, the diagram**, a line under `mail-api.<domain>`: "`├─ <web_name>, if set ── TCP splice over WireGuard ──► vault-core:8444`". **B3.1:** `vault-core` gains "`wg0:8444`, if `web_name` is set"; "In tailnet mode `edge-gate` does not run" gains "unless `web_name` is set".

**B5.11:**
- "Any other name goes to `edge-public`" becomes: "If the signed configuration has a `web_name`, that name is spliced to `vault-core:8444` in the same way, in both access modes, behind a PROXY protocol header. Any other name goes to `edge-public`."
- "The vault requires a device client certificate before it reads any HTTP byte" gains: "on `:8443`. On `:8444`, and only there, no certificate is asked for; before the vault has a certificate for `web_name` only the authority's challenge is answered there, and after that, before a login, the closed list of SCR-082, 1.2."
- "There is no public login surface" gains: "unless `web_name` is set".
- The paragraph "**Web client.**" becomes: "**Web page.** Served by the vault on `web_name`, off by default. It is a session and no device: SCR-066 and SCR-082."

**B5.7** gains 1.5 to 1.7. **B6.2** gains the labels of part 2 (six) and the two `ark-key` labels of 1.8 and 2.3; B's two only with B. **B6.1** gains the two key types. **B5.5** gains the tables, in version 1 of `auth.db`.

## Part 5. What members read

*In the app, before web access is switched on:*

> **Mail in the browser**
> You can open your mail at mail.example.org from any computer. Each time you need your password and this app, or your web words.
> **What you give up.** The app keeps your stored mail secret even from the person who runs your server. The web page cannot promise that. Whoever controls the server can change the page without a sign, and could then read all your mail, old and new, and send in your name.
> The computer you use matters too: a bad program on it can see what you see. Files that you save stay there.
> The page never asks for your 24 recovery words. If a page does, close it: it is not ours.
> You can switch this off here at any time.

*With B the second sentence is:* "Each time you need your web password, and nothing else. Whoever learns it can read all your mail from anywhere." *And added:* "Use the six words that the app makes, and use them nowhere else."

*On the page, under the login:*

> Whoever runs this server could change this page. For the strongest protection use the app. Check the address: mail.example.org. We never ask for your 24 words here.

This is also the notice of ADR-020, point 4, for the page.

## Part 6. Cards

**These do not depend on the CEO's answer:**

| Card | What |
|---|---|
| T39 (the gate) | A second name to a second address, also in tailnet mode. The PROXY header is the small second card of its open point 7 |
| T20c5 (TLS) | A second listener without a client certificate, with a key of its own; the PROXY header; closed to all but the challenge while there is no certificate |
| T48a1 and T48a2 (SCR-079) | Fetching and renewing the certificate: T48a1 the decisions and files, T48a2 the order at the authority. **Not T20c5.** Crates at G3 |
| New: the files and the web table | SCR-066, point b; the closed lists of 1.2 |
| T20c4 (WebSocket) | SCR-066, point c |
| New: the web login | `start` and `finish` up to the open request of 1.9; the limits of 1.5; unknown names |
| New: the session | `web_session`, `web_access`, its life, listing and ending, the end by a revoked app device included; `GET /web/access`; `spec/auth.sql`, version 1 amended, and its line in `contracts.lock` |
| New: the frames | New questions between `vault-core` and `vault-auth`, **with the numbers `0x40` to `0x4f`** (the CTO's ruling; `0x3b` to `0x3f` are SCR-070's). The card gives each its number |
| T18, and the card for submissions | The methods that a web session may call; a submission by the web device that comes from a session |
| `inkfold-keybundle` | Nothing of its own: the kind byte comes with SCR-069's card |
| `inkfold-crypto` | The key types `web-device` and `web-wrap` (1.8, 2.3) |
| T44 (`doctor`) | The web address, the certificate, the CAA records, the port (SCR-079, change 6) |
| New, in the client library: **the page's login** | `/web/login/start`, `/web/login/finish` and `/web/collect`, the first call without a proof, and taking over `deviceId`, tokens and web keys. **A card of its own beside T51d**, which logs in through `/auth/login/*` and serves the native apps and the command-line client. It uses the OPAQUE half of T51b, the exchange of T51a and the token keeper of T51c. `plan/tasks/T51.md`, section 5 (pull request 119, not merged when this was written), lists every difference. *Its `collect` step belongs to form A* |

**Form A** (the working design): `collect`, `approve`, `refuse`, the code, the web keys and their seal, the web words, the screens in the app. **Form B, only after the CEO's word:** the way `password`, the field in the password change, the password that the app makes, `ServerSetup` in the TPM.

Nothing here is needed for the pilot, which uses the command-line client (ADR-020, point 3). Whether the pilot waits for the page was not said.

## Part 7. Tests

1. **The wall stays for apps** (B5.11): `:8443` without a client certificate gives no HTTP byte, and the paths `/`, `/app.js` and `/web/login/*` are unknown there. Without `web_name` nothing listens on `:8444`. **With it and without a certificate:** a browser's connection is closed in the handshake and no HTTP byte is read; the challenge is answered only while an order is open.
2. **Before the login:** every known path but the closed list gives `401` with no byte of its body read. Every path and method of 1.2, item 5, is refused with a good session.
3. The PROXY header: missing, twice, cut, another version, from another address: closed. It is fuzzed (INV-5). The first TLS byte behind it arrives unchanged.
4. **Limits:** the 30th and 31st start of a source; one account from 1,000 sources gets the 13 of the first hour; an app's login does not wait meanwhile; a restart.
5. Known, unknown, suspended and switched-off names: the same status, fields and lengths; the times are measured.
6. **The session:** 12 hours, 30 minutes, the fifth, a spent refresh token, a suspension, "switch off", a password change. Two tabs have two ids, and one ends without the other. The `deviceId` of `collect` is the one that `/auth/refresh` takes, no `waiting` answer has it, and with another session's id a refresh is refused and ends neither session. With 16 devices a web login still works. Its id at `/auth/login/start` is refused. It is in no signed list. **One of two app devices is revoked: every web session and the open request end at once,** also those that the other app confirmed, and that app stays.
7. **The web keys** have no ARK, AIK, primary key or words (`inv_3_…`, by type and by a search of the bytes). A session cannot sign a device list that the vault or the edge accepts. A second app opens the wrapped web device's key; one whose public half is not in the list, one of another account and one with another `key_type` are refused. `/web/access` is `404` on `:8444`.
8. **The code:** another session's code; a request that a newer one replaced; 5 minutes; three wrong codes; `sealed` for another request, account or install does not open; `collect` twice; a right password without a confirmation gets no token.
9. **The web words:** a wrong word; no signature, one for another request, or **one by the web device's key**; an older serial; new words make the old ones useless on the vault.
10. An unknown way is refused by the vault and by the client. `password` is unknown.
11. A taken edge asks a test authority for a certificate, with and without the CAA records.
12. `inv_7_…`: no password, code, word, login name, token, full address or key in any log.

## Questions

**The CEO:**
1. **Password alone (B), or password and a confirmation (A)?** Asked on 2026-12-29, not answered. Recommendation: A.
2. Do web words on paper count as the "independently held recovery secret" of the directive? And is it acceptable that a member with only a browser borrows a device with the app once, to begin, and again for a recovery and for the yearly change of keys?
3. The web name, its DNS records and the account at a certificate authority (G5).
4. Whether V1 or the pilot waits for the page. Not said.

**The CTO:** the web keys in place of the account key (1.8); web words, and whether they satisfy the directive (2.3); a whole login after a reload and for each tab (1.7); a second name and port (1.2); the CAA record as a condition (1.3); the PROXY header (1.4); that a stranger can keep a web login shut (1.5); the times of 1.7.

**The cryptographer (B6.9), before real mail:** the web keys and their seal; the code; the wraps; that OPAQUE's messages do not bind the session key, which only the vault ties to the attempt.

## Not checked

- Nothing was built or run. No browser, no authority and no PROXY header was tried.
- How long one guess with Argon2id takes. So no time is given for guessing offline.
- Which authorities follow RFC 8657's `accounturi`, and what they demand. The text of the PROXY protocol was not opened.
- The size of the web keys with many retained yearly keys. `approve` and `collect` need limits that fit them.
