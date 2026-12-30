# SCR-082: Login on the web, and access from the Internet

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29, after the Fable 5.2 check of head 42523b8; not reviewed by a cryptographer; nothing built.** The CTO read the whole text. `spec/SPEC.md` is not edited here
- **What this acceptance does not settle:**
  1. **Settled since: form A (the password and a confirmation from a trusted device) is the design, by the CEO's answer of 2026-12-29,** and form B is not built (the row "The first login on a browser takes the password and a confirmation" in `docs/company/decisions.md`).
  2. **Web words (2.3) and the browser made ahead for them** are accepted as a design. **Settled since:** they count as the directive's "independently held recovery secret", by the CEO's answer of 2026-12-29 (the row "Twelve web words on paper count as the recovery secret" in `docs/company/decisions.md`). Their cards are not released by that.
  3. **The card for the remembered browser** is not released before SCR-069 has answered (a) to (c) of 1.10.
  4. **This request holds only as far as SCR-069, 070, 071 and 079 are accepted.**
  5. **No real mail on the page before the cryptographer's review** (B6.9).
- **One question was the CEO's: is the password alone enough, or is a confirmation asked for too? Answered on 2026-12-29: "password plus confirmation from a trusted device".** So form A is the design, and by another answer of 2026-12-29 the web words (2.3) count as the "independently held recovery secret" of the directive of 2026-12-28. *The CTO's reading of the CEO's first and third answers together:* for a member who has no such device, the twelve web words on paper take the place of that confirmation. Form B is described as the alternative and is not built. Where the text below says "working design" of form A, this is the later word
- **Amended on 2026-12-29** after the CEO's answer "stay signed in like gmail": a browser is remembered (1.10), and the session that forgets is the choice for a shared computer. And after the check of pull request 117, whose form for the remembered browser the CTO took as the working design
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. A second agent checked it at `8f7815b`: "accept after changes". A second check, at `8006971`: "accept after three small changes". A third, at `8290422`: "accept", with one ruling and one small rule to add. **Those two were worked in and then confirmed** by the Fable 5.2 check of head `42523b8` ("nothing must change"): which events revoke every browser (1.7, 1.10), and that the app refuses a key that is listed under another id (1.10)
- Spec sections changed: B1.2 (INV-3, INV-4, INV-10, INV-12), B2.1 (A9, A11), B2.3, B3 (the diagram), B3.1, B5.7, B5.11, B6.2
- Protected parts touched (B0.9): the cryptographic design (B6.1, two new key types under the ARK; B6.2, new labels; a new kind in the device list; four new sealed objects: the web keys for a session, for the web words and in a remembered browser, and the web wrapping key) and the tables of `auth.db` (B5.5)
- Invariants: INV-3 and INV-12 get new words for members who use the page. INV-4 and INV-10 each get a sentence. INV-13 is unchanged
- Human review needed: the CTO under the CEO's delegation; the cryptographer before real mail (B6.9); the CEO for the questions at the end
- Rulings of the CTO of 2026-12-29 worked in: the frame numbers (part 6), `auth.db` version 1 (1.7), the web device's key under the ARK (1.8), the end of all web sessions when an app device is revoked (1.7), a logout that keeps the browser's entry, and which events revoke every browser (1.10), and for the name, port 8444 before the first certificate and the certificate's cards the side of SCR-079 (1.1 to 1.3, part 6)
- Sources: the CEO's words of 2026-12-28 and 2026-12-29 (`docs/company/decisions.md`); SCR-069, 070 and 071, the requests on enrolment (**SCR-069 has to gain a kind 3, see 1.10**), and SCR-079, the web name, its certificate and its DNS records (pull request 125) (all **proposed**, not on `main` when this was written. **This request leans on them:** the kind byte, the frame numbers and the order of the first certificate hold only as far as those are accepted); ADR-003, 009, 017, 018 and 020 (**proposed**); findings R-06, RC-19, AF-21 and R-28; SCR-045, 060, 062, 064 and [066](066-browser-client.md); card T39; RFC 8657 and 8737 (read on 2026-12-29; their texts come into `vectors/third-party/web-certificate/` with pull request 125), 9449 and 9807; Web Cryptography Level 2 (w3.org) and MDN, read on 2026-12-29

*Observed*: read in the named text. *Worked out*: a step of logic or a sum. *Judgment*: an opinion. *Recalled*: from memory.

## Summary

SCR-066 has the page. This request has what the page needs from the server: a name on the Internet, a listener that asks for no client certificate, a login by name and password, a browser that stays signed in, a session that forgets, limits against guessing, and honest invariants.

- **The page never gets the account key.** It gets the *web keys*: what is needed to read and to send, and nothing that can add a device or replace a key.
- **Form A, the working design:** the password opens a request. A device with the app hands over the web keys, after the member has scanned a picture on the page with it. For a member without such a device at hand there are twelve *web words* on paper; they count as the directive's recovery secret by the CEO's answer of 2026-12-29, and that they take the place of the device here is the CTO's reading (2.3).
- **After that the browser is remembered** (1.10): no login across reloads, tabs and restarts, as long as it is used once in 30 days. It is a device in the signed list, confirmed, shown and revoked like any other, and it holds no account key. On a shared computer the member chooses the session that forgets.
- **Form B, the alternative:** the password alone opens the web keys, which lie on the vault wrapped under it.
- **How the web keys reach the page stands behind one interface** (1.9), so B can be added later without a change to the rest.
- **Recommended: stay with A** (*judgment*). B is simpler at the first login on a browser, and that is now the only one. But it takes back the decision of 2026-12-28, and then one guessed, reused or watched password opens all mail.

**The words of the CEO.** 2026-12-29: "no user needs to login using web app everytime the way we do for gmail or other email providers", and "UI will be on same server, however, the apps can be installed on other devices as well so not sure how that will work". The directive of 2026-12-28 (`docs/company/directives/`, R-06) has: "A password alone cannot unlock historical mail or enroll a trusted device. Require an existing trusted device or the member’s independently held recovery secret." And 2026-12-29, asked "the web page: stay signed in on the same browser like Gmail, or log in each time it's opened?": "stay signed in like gmail". Everything else here is a proposal or the CTO's reading.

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
6. A connection whose SNI is not `web_name` is closed (SCR-079, change 3). A request whose `Host` is another gets `421` `notRequest`: the files and `/web/login/start` carry no proof, so here `htu` does not catch it as it does in SCR-060, row 1b.
7. **The rule is tied to the session too, not only to the port.** An access token of origin `web`, and a refresh with a *web id*, are `401` *`invalid_token`* on **every listener but `:8444`**. On `:8444` every other origin is refused in the same way. **A web id** is the id of a session that forgets, of a remembered browser, resting or not, **and of the entry made ahead for web words (2.3), from the moment it is written.** The vault knows them all by their row in `web_session`, and `/auth/login/*` refuses them all. Without this rule a stolen web session could be used on `:8443` from the private network, where tailnet mode asks for no client certificate, and would reach `Device/revoke`, `Alias/set` or `/web/approve` there.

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

  With it an authority "MUST only consider that Property to authorize issuance" for that account (*observed*, RFC 8657, 3, `rfc8657.txt:112`). A second record, `CAA 0 issuewild ";"`, forbids certificates for `*` (SCR-079, change 4). **`doctor` fails without them.** The account's key lies on the vault only, and the domain's DNS must not be run on the edge. Without DNSSEC the record gives no more security against somebody who sits between the authority and the domain's name servers (RFC 8657, 5.6).
- **The order of the first time** (SCR-079, change 3; the CTO's ruling). The authority can check the name only if `:8444` answers it. So the port is open before there is a certificate, and answers the challenge (`acme-tls/1`) while an order of the vault is open, **and nothing else**. The operator starts that order after `doctor`'s lines on the web address and the CAA records read PASS. `doctor`'s line on the certificate can pass only afterwards. So no page is served before the two records are right. *Corrected:* this said that the vault does not open `:8444` before `doctor` has passed; then no certificate could ever be fetched.
- *What stays:* an authority that ignores the record; whoever controls the domain's DNS; the operator.
- **A certificate warning.** A member who clicks through one gives everything to whoever stands in between, the edge or the network: the password, the session and the web keys. `Strict-Transport-Security` takes the click away, but only in a browser that was on the page before (*recalled*). A remembered browser was; a strange computer was not.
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
| Starts for one account, from all sources together | a wait of 1 s × 2ⁿ, at most 15 minutes; n counts since the last login that finished | **a new rule**, with the numbers of B5.7 |
| Open logins in all | 1,024, each for 60 s | *judgment* |
| New connections | B5.11's three limits at the gate, unchanged | B5.11 |

- **Each start counts, not each failure,** because the answer to a start already lets the sender test one password (SCR-062).
- **Why the web counts by account, and SCR-062 by device.** SCR-062 (accepted) changed B5.7 to "per device": a start there needs a registered device's key, and a count by account would let one stolen device shut out the others. On the web nobody has a key yet, so there is no device to count by, and a count by source alone does not stop many sources. What SCR-062 warns of does happen here, to the web login only (see the cost below). A remembered browser does not log in, so it does not wait.
- n is kept in memory, so a restart of the vault gives 13 fresh guesses for each account.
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
| `POST /web/login/finish` | `{"attempt":…,"ke3":"<64 bytes>","way":"device","sealTo":"<1,216 bytes>","remember":true}`, with `"browser":"<32 hex digits>"` from a browser that has an entry (1.10); or `"way":"words"` without `sealTo` | `200` `{"request":"<16 bytes>","deviceId":…,"installId":…,"accountUuid":…}`; `deviceId` is the `browser` that was named, if the vault knows it for this account **with this `sessionKey`**, and else the bytes of `request`; for `words` also `"wrappedKey"` and `"webKeys"` |
| `POST /web/collect` | `{"request":…}`; for `words` also `"signature"` | `200` `{"state":"waiting"}`, or once a pair of tokens **and `"deviceId":"<32 hex digits>"`, the id of the browser** (as in `finish`; with web words the entry of 2.3) **or of the session that forgets** (always the bytes of `request`), and `"remember"`; if that is `true` also `"part":"<32 bytes>"` (1.10); for `device` also `"sealed"` |
| `GET /web/sessions` | – | `200`, the remembered browsers and open web sessions of the account: id, begin, last use, remembered or not, resting or not |
| `POST /web/end` | `{"deviceIds":[…]}`, 1 to 16 | `204`. A session that forgets is deleted, a remembered browser rests (1.10). Other ids are passed over |
| `/auth/refresh` | as in SCR-060 | as there; **to a remembered browser also `"part":"<32 bytes>"`** (1.10) |
| `/auth/logout`, `/.well-known/jmap`, `/jmap`, upload, download, `/jmap/ws` | as in SCR-060 and SCR-066 | as there |

- `/web/sessions` and `/web/end` are on the apps' listener too. **On the page they are for the member who has only web words:** without them nobody could end a browser that such a member left open somewhere. A thief with a session could log the member's other browsers out with it. *Judgment:* accepted, a nuisance against a real need.
- Bytes are unpadded base64url (SCR-053). The page makes the session key (Ed25519) before `start`.
- `start` has no proof, because no key is known yet. **`finish` and `collect` have a proof without `ath`** (SCR-060, decision 5), checked against the `sessionKey` of that `start`. The nonce is made for the attempt and serves for nothing else.
- An attempt ends after one `finish`, right or wrong, and after 60 s. A wrong one is `403` `x:loginFailed`, also for an unknown name, an account that is not active and one without web access. So nobody learns which it was; the app tells the member.
- **The id counts from the answer of `collect`.** `/auth/refresh` needs a `deviceId` (SCR-060), and the vault registers it only then (1.7). The page sends it with each refresh and keeps it where it keeps the tokens. It is no secret: without the session's key and the refresh token it opens nothing. A refresh does not repeat it.
- *If that answer is lost,* the page has no tokens and logs in anew, a remembered browser with the same entry. The session without a page ends after 30 minutes, or as a remembered browser after 30 days without use; the list shows it.
- **A right password alone gets no token,** and so no list of messages, times or sizes.

### 1.7 The session, and how its key may log in

**The question.** Login names a registered device (SCR-060), INV-4 asks for a registered key, and an account has at most 16 devices (ADR-017, point 9, proposed). A page has a new key at each login. *The answer* has two parts. A **remembered browser** (1.10) is a device: an app puts its key into the signed list, so the merged rules hold for it as they stand. A **session that forgets**, for a shared computer, is a second kind of key: registered *by* a login, and only for its own short life.

| Moment | What the session key is | What it may do |
|---|---|---|
| `start` | A key that a stranger names. Kept with the attempt, in memory, 60 s | Nothing |
| `finish` with the right password | The key of an open request, in memory, 5 minutes | Ask `/web/collect` |
| The way is done (1.9): a device of the member has confirmed, or the web words were proved | **Registered:** a row in `device_key` and a row in `web_session`, in one transaction. A remembered browser also stands in the new device list, which the app has signed (1.10) | What 1.2 leaves on `:8444` |
| The end of a session that forgets | Both rows are deleted, and the tokens with them | Nothing. The id is never used again |
| The end of a login in a remembered browser | The tokens and the vault half are deleted; both rows stay, and the entry **rests** (1.10) | Nothing, until the next confirmed login |
| A remembered browser is revoked | Both rows are deleted, and an app signs the list | Nothing. The id never comes back |

So a session key never logs in by itself: the login is what registers it. After that tokens, proofs and refresh work as they are merged.

| | An app | A remembered browser | A session that forgets |
|---|---|---|---|
| Admitted by | an invite, a device link or the 24 words, and a device list signed by the AIK | the password and a confirmation, **once for each browser, and a device list signed by the AIK** | the password and a way, for this visit only |
| In the signed device list; known to the edge | yes, kind 1 | **yes, kind 3** | **no.** It sends with the one web device of 1.8, kind 2 |
| How many | all entries together at most 16 | | at most 4 at once, not counted among the 16 |
| One too many | refused | refused: the app offers to remove one, or "only this once" | the one that was refreshed longest ago ends |
| Refresh token | 30 days | **30 days** | **30 minutes** |
| Longest life | none | none; it ends after 30 days without a visit | **12 hours from the login** |
| A spent refresh token comes back | the device is revoked | **the browser is revoked, but for the one made ahead for web words:** there only the login ends (2.3) | the session ends; no device is touched |
| Keys at rest | on the device | **a ciphertext, which opens only with a half that the vault holds** (1.10) | **none** |
| Tabs | – | one login for all tabs | each tab is a session of its own |
| Holds the ARK | yes | **no** | **no** |

- **In the session that forgets, two tabs are two sessions.** Each has its own key, login and tokens, and each counts among the 4. A reload is a new session too. The old one lives on for up to 30 minutes, if the page's logout did not arrive.
- **One open request for each account.** If two pages log in at the same moment, the second replaces the first, and the first says "start again".
- **What ends both forms:** its refresh token running out; a logout; "end" in an app or on another page; a suspension; web access switched off; a finished password change, a recovery or a reset of the account's keys; **an app device of the account revoked**. The session that forgets ends also after 12 hours and by a fifth login. The WebSocket closes with it, and the vault deletes its half of the key. A remembered browser's entry then rests or is revoked: 1.10 says which. **After a restore of `auth.db` from a backup both forms are ended for the whole account,** or the backup would bring back what a member had ended.
- **Revoking any app device ends every web session and every remembered browser of the account,** whichever device confirmed them, and the open request. `vault-auth` does it in one transaction. **The browsers are revoked and do not rest** (the CTO's ruling): the app puts them all among the revoked ids in the list that it signs for this. *Why:* that device may have confirmed a browser that is not the member's, and all apps sign with one key, so nobody can prove which device confirmed which browser. An entry that rested would stay in the list, trusted by the edge, until the member noticed it. So nothing that a lost phone confirmed outlives the phone, and the member confirms each browser once more. Revoking a *browser* ends that browser only. Web access stays on.
- **Every app shows the remembered browsers among the devices,** with begin and last use, and a name once O-10 gives names a key. **Entries that rest stand apart, with the day they were last used,** so that the member sees old ones and revokes them. The open sessions that forget stand beside them.
- `/auth/login/*` refuses the ids of both. Their access tokens have a third origin, `web`, which 1.2, item 7, ties to the web listener.
- *ADR-003, point 4* ("the vault may always stop access, and may never grant it"): **it holds for a remembered browser as it stands,** because an app signs the list. For a session that forgets it needs the exception of 4.3: there the vault grants without a signature of the AIK, and a device of the member or the web words stand behind it. A vault that cheats gains nothing by it that it does not have: it holds the ciphertext, and it cannot make web keys.
- The numbers 4, 30 minutes and 12 hours are *judgment*. The 16 are ADR-017's, the 30 days SCR-060's.

`spec/auth.sql` gains these tables **in version 1, which is amended**: no install exists, so there is nothing to migrate. Version 2 begins with the first install.

```sql
CREATE TABLE web_session(device_id BLOB PRIMARY KEY REFERENCES device_key ON DELETE CASCADE, begun INTEGER NOT NULL, used INTEGER NOT NULL, ends INTEGER, part BLOB CHECK(length(part)=32), CHECK(ends IS NULL OR part IS NULL)) WITHOUT ROWID, STRICT;
CREATE TABLE web_access(account_uuid BLOB PRIMARY KEY REFERENCES credential ON DELETE CASCADE, web_device BLOB NOT NULL CHECK(length(web_device)=16), wrapped_web_device BLOB NOT NULL CHECK(length(wrapped_web_device)=131)) WITHOUT ROWID, STRICT;
```

and `access_token.origin` allows `'web'`. A session that forgets has `ends`. A remembered browser has a `part` while it is signed in, and neither while it rests (1.10). `wrapped_web_device` is in 1.8, and the table for web words in 2.3.

### 1.8 The web keys, and sending

**Web access is off for each member until one of the member's own devices switches it on.** That device first shows the text of part 5. It then makes a *web device*: one Ed25519 key that stands in the signed device list as one of the 16. Each entry there has a kind byte (SCR-069): 1 is an app or the command-line client, **2 is the web device, and a list has at most one**. An entry of kind 2 never logs in at `/auth/login/*`, approves nothing and signs no list. The edge learns of it as it does of any device (ADR-018), so sending from the page needs no new rule there. That key signs submissions and nothing else. The calls are signed by the session's own key.

**The web keys** are exactly:

| Field | Why |
|---|---|
| `install_id`, `account_uuid`, the web device's id | binding |
| the secret keys that open mail, present and retained: the OpenPGP encryption subkeys and the MEK | to read |
| the thread key, and the keys for names and labels once O-10 defines them | to sort and to name |
| the web device's secret key | to send. **Only in a session that forgets:** a remembered browser sends with its own key (1.10) |
| the edge's seal key, the AIK's **public** half and the version of the present KeyBundle, as the device has them pinned | to check mail, to seal outgoing mail, and to check a later KeyBundle |

**Not in it: the ARK, the AIK's secret half, the secret OpenPGP primary key, and anything from the recovery words.**

- *Why not the account key,* which was the first idea. Whoever holds the ARK has the AIK, and with it and the vault can list a device of their own for good (ADR-017, point 6). Without it, a thief of a web session can read the mail and send as the member until a device of the member stops the web device and makes new reading keys. That needs no recovery words. **What was read stays read,** and stored mail that the thief copied stays open to the thief.
- The exact bytes belong in `spec/crypto.md`.

**How the member's other apps get the web device's key.** Any app may have to confirm a login, so each needs it. The app that makes the key wraps it under the ARK, in the form that `spec/crypto.md`, 4.2, has for the other keys, with a new `key_type`: `web-device`, label `inkfoldmail/v1/ark-key/web-device`, plaintext the 32-byte Ed25519 seed. A `WrappedKey` of it has 131 bytes (*worked out*: 124 for `aik`, and the name is 7 bytes longer). It lies in `web_access`.

- The apps read it with `GET /web/access`, on their own listener. The answer has the web device's id and the wrapped key. `404` there means that web access is off.
- An app takes the opened key only if its public half is the one of the kind 2 entry in the signed list. An older wrap that the vault sends fails there.
- It adds nothing to what the vault can open: ciphertext under the ARK, as the AIK is today.
- **After a lost or stolen app device** the app that revokes it also revokes the web device and makes a new one. *Why:* the lost device knew the old key. (*Asked for by SCR-071; not ruled yet.*) **The web words are void from then on** (2.3). It also knew the ARK. So if it was stolen, only the reset of the account's keys shuts it out for good, as for all keys under the ARK (ADR-017).
- **After a recovery or a reset web access is off:** no web device, no web words, no session. The member switches it on again. SCR-071 (**proposed**) has the same for a recovery.

### 1.9 One interface for the way the keys reach the page

After a right password the vault has an *open request*: `request`, the account, `sessionKey`, the way, and 5 minutes to live. A *way* turns it into web keys on the page, and the vault gives the tokens only when the way is done. Session, limits, files, API and web keys do not know which way it was.

| Way | What the member adds to the password | Status |
|---|---|---|
| `device` | a scan of the page's picture with the app (2.1) | the working design |
| `words` | twelve web words (2.3) | the working design, for a member without the app at hand |
| `password` | nothing (part 3) | **the alternative. Not built: the CEO's answer of 2026-12-29** |

A client or vault that gets an unknown way refuses it.

### 1.10 The remembered browser

**Why.** The CEO: "stay signed in like gmail". *The CTO's reading:* a browser on which a member has logged in stays signed in, and the session that forgets is the choice for a shared computer. **The form below is the one that the check of pull request 117 proposed and the CTO took as the working design** (*judgment*); where it goes further, the text says so. **No cryptographer has reviewed it.**

**What no form of storage in a browser can give.** These three hold whatever is stored and however, and members are told (part 5):
1. **Whoever controls the server that sends the page can take the stored keys each time the page is opened,** and not only at a login, for as long as the browser is remembered. A vault taken next year gets keys that were stored this year. The same for whoever gets a certificate for the web name, so the CAA records and `Strict-Transport-Security` count for more than before.
2. **A program that runs in that browser profile, and whoever sits at the unlocked computer, has the mailbox without a password.** Keys that "cannot be exported" change nothing about that.
3. **An injection into the page gets lasting keys.** So the rules for HTML mail and the content security policy (SCR-066, b and g) carry more weight.

**It is a device of its own kind.** The confirming app adds it to the device list as an entry of **kind 3**, signed by the AIK, one of the 16.
- *Its id* is `deviceId`, at the first login the 16 random bytes of `request`, and *its key* the `sessionKey` of the page. Both are in the login picture (2.1), so the app signs what the page showed. If the id stands in the app's list already, the app goes on only if it is of kind 3 **with that same key**, and then changes no list. It refuses a revoked id. **It also refuses a key that stands in its list under another id:** or a vault that answers a known browser with a new id would get a second entry signed for the same key.
- `POST /web/approve` then also has `signedDeviceList`, `keyBundle` (its `device_list_hash` changes) and `ifUnchanged`, with the checks and the order of writing that SCR-071 (**proposed**) has for approving a link. If the page does not collect within the 5 minutes, the vault refuses the entry, until an app signs it out or the browser logs in again (below).
- **What it may do** is 1.2, on the web listener only. It approves nothing, signs no list and never logs in at `/auth/login/*`.
- **It sends with its own key,** as every device does (ADR-018, point 1), and does not get the web device's. *Further than the check, which kept the web device's key for it:* so revoking one browser also stops its sending, and nothing shared has to be made anew. Like a new phone it can send once the edge has the new list.
- **So INV-4 and ADR-003, point 4, hold for it without an exception,** and it is an "existing trusted device" in the sense of the directive of 2026-12-28, because a device of the member confirmed it (*the CTO's reading*; the entry made ahead for web words, 2.3, was confirmed before there was a browser). It opens mail without a password, as an app does.
- **SCR-069 has to change for this:** `kind` 1, 2 or 3; at most one of kind 2; still at least one of kind 1. *And a limit gets closer:* an id that was revoked stays in the list for good, at most 256. The sum is below.

**The keys at rest.** Three things open them. Two lie in the browser and one on the vault.

| Where | What | What it is good for alone |
|---|---|---|
| The browser, IndexedDB | (a) the proof key, Ed25519, which scripts cannot read; (b) the *browser half*, 32 random bytes as an HKDF key, which scripts cannot read; (c) the web keys as a **ciphertext**; the tokens and the id | Nothing that opens mail, once the vault has deleted its half |
| The vault, `web_session.part` | the *vault half*, 32 random bytes, new for each browser | Nothing. The vault has neither (b) nor (c) |

`key = HKDF-SHA256(ikm = browser half, salt = vault half, info = "inkfoldmail/v1/web/remembered" ‖ LP(install_id) ‖ LP(account_uuid) ‖ LP(device_id))`; the ciphertext is XChaCha20-Poly1305 with a random nonce, and that same `info` as associated data. Both are primitives that the spec names. XChaCha20-Poly1305 runs in the page's own code, because Web Cryptography offers AES for this and the spec does not name it.

- **The first time.** After `/web/collect` the page has the web keys and the vault half. It makes the browser half, writes (a) to (c) and the tokens in **one** transaction with `durability: "strict"`, reads them back and opens them once. Then it drops the vault half.
- **When the page is opened** it refreshes, derives the key and opens the web keys in memory. **No password, no picture and no app,** also after a long pause: asking for the password again was considered and left out, because the CEO's word is "stay signed in like gmail".
- **The vault gives its half only in the answer to a good refresh.** So whoever wants it has to spend the refresh token. *Why not a call of its own with an access token:* a copy of the browser's folder could use a live access token for up to 15 minutes, and nothing would notice.
- **A clone is noticed.** Two copies spend each other's refresh tokens. A spent one that comes back later than SCR-060's 120 s revokes the browser. *The limit:* the first refresh of the clone already gives it the keys, and a copy of a browser that nobody uses any more is not noticed at all until somebody looks at the list.
- **The vault deletes its half** on logout, on revocation, after 30 days without a visit, and with everything else in 1.7. From then on the disk of that computer holds nothing that opens mail, whatever a script failed to wipe, and also if the browser never comes online again.

**What is stored in the browser and what is not.** Only the table above. **Never the ARK, the AIK's secret half or the 24 words. No mail, no subject, no list and no search index.**

**Why a half on the vault, and not only a key that scripts cannot read.** That property binds scripts and nobody else. The standard says that it "does not guarantee that the underlying cryptographic key material will not be persisted to disk, possibly unencrypted, nor that it will be inaccessible to users or other applications running with the same privileges as the User Agent" (*observed*, Web Cryptography Level 2, security considerations). So a copy of the browser's folder has (a) to (c).

| Option | Verdict |
|---|---|
| (1) The web keys under a browser key alone | Rejected. A copied folder would open the mail for good, and a revocation would reach only the tokens |
| (2) The vault holds the whole key, the browser only the ciphertext | Works, and a revocation works. But the vault would hold a key that opens a member's web keys by itself, for whoever also gets the ciphertext |
| **(3) Two halves** | **The working design.** It ends as well as (2). Against a thief it gains little, because whoever has the ciphertext mostly has the browser half too. What it gains is that the vault never holds a key that opens something alone, so INV-3 is easier to keep and to say |
| (4) A device with the ARK, as an app is | Rejected. A changed page could then add a device for good |
| (5) A long web session that the vault registers alone | Rejected: the vault would grant weeks of access without a signature of the AIK (INV-4; ADR-003, point 4), and the directive's "existing trusted device" would not cover it. An earlier draft of this request had it |
| (6) A passkey with its PRF output as a third part | The best later addition: then a copied folder is useless at once. Passkeys are out of V1 (H18) |

**What WebAssembly can and cannot do.** It sees numbers and bytes only. It cannot hold or use a `CryptoKey`: signing and HKDF are calls of the browser that JavaScript makes, and it hands the 32 derived bytes in. The web keys themselves **must** be plain bytes in WebAssembly's memory to open mail, because our own code does that there and Web Cryptography has no OpenPGP. So "scripts cannot read it" protects (a) and (b) and **never the web keys**: any script that runs in the page can take those.

**Several tabs** share the one device, the one store and the one refresh token. A refresh, and the writing of the new pair, happens under `navigator.locks`: while a lock is held "no other script executing in the same origin can acquire the same lock" (*observed*, MDN). So SCR-060's "one refresh at a time for the device, over all windows and processes, with one shared store" holds. A new tab first asks the open ones for the vault half (a message between tabs of one origin); only if none answers does it refresh. One tab holds a second lock for as long as it lives, keeps the one WebSocket, and passes news to the others. T51's token keeper is memory only in a page today, so it needs a lasting form with this lock.

**What a reload costs:** the files again, one refresh, and loading the mail list again. *Not measured.* No login. SCR-060 allows 32 live access tokens, so a 33rd reload within 15 minutes has to wait (*worked out*).

**Logout ends the login on the server, and keeps the entry** (the CTO's ruling). `POST /auth/logout` from a remembered browser deletes the vault half and all its tokens, because no script can be sure to wipe a disk. From then on the entry **rests**: it stands in the signed list, the vault refuses it everywhere, and nothing in that browser opens mail. The page deletes the browser half and the ciphertext **first**, then the tokens after a good answer, and keeps the proof key and the id. Without a good answer it tries again when the page is next opened, and says: "Not known whether the server has signed this browser out. End it in the app, under Devices."
- **The same entry serves the next confirmed login in that browser.** The page names its id in `finish` and uses the kept proof key as `sessionKey`. If the vault knows the two together, it answers with that `deviceId`. The app finds the id in its list with the same key, signs **no** new list, and seals the web keys. The password and the confirmation are asked for as at a first login; the vault half and the browser half are new.
- If the vault answers with another `deviceId`, the entry was revoked. The page throws the old key away and begins again with a new one.
- *What rests:* after a logout; after "end" in an app or on another page (`/web/end`); after 30 days without a visit, a new password, a suspension, a restore. *What is revoked, for good:* a browser that the member revokes, and one whose spent refresh token came back; and **every browser** when an app device is revoked (1.7), on a recovery or a reset, and when web access is switched off: the member has then said "no web", and no key for sending should stay in the list.
- **A login that is not collected within 5 minutes** also leaves an entry that rests: the vault refuses it until an app signs it out. The page writes its proof key and the id **before** it shows the picture, so the next login in that browser takes the same entry.
- *What resting costs.* It takes a place among the 16. And the edge goes on trusting the key, because it stands in the list: whoever has a copy of the browser's folder **and** controls the vault could send as the member. An honest vault refuses it. **So a browser that is lost, sold or given away is to be revoked, and not only logged out.** The app and part 5 say so.

**What still costs one of the 256 revoked ids.** An id is spent when an entry leaves the list, and never by a logout.

| What happens | Ids |
|---|---|
| A logout, an uncollected login, 30 days without a visit, a new password | 0, as long as the browser keeps its proof key |
| A browser that threw its data away (Safari, a private window, cleared data) and is confirmed again | 1, once the dead entry has to make room among the 16 |
| The member revokes a browser; a clone is noticed | 1 |
| New web words | 1, the entry made ahead (2.3) |
| An app device is revoked | 2 or 3, **and one for each remembered browser**: the device, the web device, the entry made ahead if there are web words, and the browsers |
| Web access is switched off | the web device, the entry made ahead if there is one, and one for each remembered browser |
| A recovery or a reset | every entry that it revokes, up to 16 |

*Worked out:* one Safari that forgets each week costs 52 a year, so 256 last under five years; two of them, under two and a half. Somebody who uses a private window each day and chooses "Stay signed in" there spends 365 a year, so 256 last under nine months. The page therefore says beside that button: "Not in a private window." So that no id is spent early, an app takes a dead entry out only when its place is needed or the member says so.

**What happens at the 257th is not answered.** If a revocation is then refused, a member can no longer shut out a lost device. **The card for this section is not released before SCR-069 has answered three things:** (a) kind 3; (b) that ended entries of kind 3 leave the list after a time, under a rule that every reader can check (such an entry never held the account key and signs no list); (c) what the app does at the limit.

**When the member's reading keys change** (once a year, or after a reset) **the browser needs a new confirmation.** The page checks each new KeyBundle against the AIK's public half (as `inkfold-keybundle` does) and compares the reading keys in it with its own. If they differ, or if the edge's seal key is another one, it says "Your keys have changed. Confirm this browser once more", and takes no new key from the vault's hand. A KeyBundle that changed only because a phone was added asks for nothing. *The other way:* an app seals the new web keys to a hand-over key that the browser keeps. It saves one scan a year and needs a second lasting key, which the list would have to carry. Later, if members ask.

**When the browser forgets by itself.** The data goes "without interrupting the user" (*observed*, MDN), so the page finds nothing and can only say: "This browser does not know you. Log in", with one line on why that happens. **So "stay signed in" will sometimes fail, and we cannot prevent it.**

| Case | What happens |
|---|---|
| Safari, seven days of use of the browser without a click or tap on this page | With its protection against tracking switched on it deletes the data that scripts made (*observed*, MDN). The member logs in again, **so in Safari "stay signed in" holds only for those who come once a week.** The page says so there once. A page on the home screen may be treated otherwise (*not checked*) |
| The disk is nearly full | The browser may delete the data. The page asks `navigator.storage.persist()`: Firefox asks the member, and data kept so is deleted only by the member (*observed*, MDN) |
| A private window | "Stored data is usually deleted when the private browsing mode ends" (*observed*, MDN). So it forgets, whatever was chosen |
| The member clears the data of the site | A login and a new entry. The old one has no browser any more, is seen among the devices, and rests after 30 days |
| The store cannot be written or read back | The page tries it before it offers the choice. If it fails, it offers only the session that forgets and says "This browser cannot remember you" |

**The choice is asked at each first login,** in plain words, with two buttons of the same size: **"Stay signed in on this browser"** and **"Shared or public computer: forget me"**. The app shows the choice before it hands over the keys, and there the member can still change the first into the second, never the other way.

**How the ten risks of the check are answered**

| # | Risk | Answer |
|---|---|---|
| 1 | What the browser is to the vault | A listed device, kind 3 |
| 2 | "A password alone cannot unlock historical mail" | A device of the member confirmed it: an existing trusted device |
| 3 | A copy of the profile | Opens nothing after a logout or a revocation; a clone that is used is noticed. Not before that (4.1) |
| 4 | A shared computer | The choice at each first login |
| 5 | Logout | Ends the login on the server: the vault half and the tokens are gone. The entry rests |
| 6 | Tabs | One lock, one store, one socket |
| 7 | New reading keys | A new confirmation |
| 8 | The browser throws the data away | A login, and the page says why |
| 9 | Texts that said that nothing is stored | Changed: SCR-066 (d, e, test 3), the UI guide (16.0, 16.1), ADR-017, ADR-020 |
| 10 | Which keys it holds | The web keys of 1.8 without the web device's; never the ARK, the AIK's secret half or the 24 words |

The check's note on AES is answered above: none is used.

## Part 2. Form A: the password and a confirmation

### 2.1 With a device

1. The page makes a session key (a browser that has an entry takes its kept proof key, 1.10) and a hand-over key pair (X-Wing, suite `0x0002` of B6.6) in memory. The member types the login name and the password.
2. `start` and `finish`. The vault keeps **one** open request for the account. A newer one replaces it.
3. The page computes over what **it** made and shows the result as a picture (a QR code), with the text of it to copy beside:

   `h = SHA-256("inkfoldmail/v1/web/login" ‖ LP(install_id) ‖ LP(account_uuid) ‖ LP(request) ‖ LP(sessionKey) ‖ LP(sealTo) ‖ LP(remember) ‖ LP(deviceId))`, all 32 bytes

   The text is `inkfoldmail-web:1:<request>:<h>`, 84 characters. `install_id`, `account_uuid` and `deviceId` are in the answer of `finish`, which has them from the vault. A false one of the first two only makes the app refuse. The page takes a `deviceId` only if it is the bytes of `request` or the id that it named.
4. The page says: "Open inkfoldmail on your phone, choose *Log in on the web*, and scan this picture." On a computer the app takes the copied text instead. The app asks `GET /web/request` on its own listener, with its token. The answer has `request`, `sessionKey`, `sealTo`, `remember`, `deviceId` and the time. **The app computes `h` itself, with its own `install_id` and `account_uuid`, and compares all 32 bytes.** If they differ it hands over nothing and says so.
5. The app shows "Log in on the web. This browser stays signed in and is added to your devices", or "only this once", and asks for the phone's unlock. Then `POST /web/approve` `{"request":…,"sealed":…,"remember":…}`. `sealed` is the web keys under HPKE `seal_once` to `sealTo`; the associated data are the label and the same seven fields, **always with `remember` as the page chose it and as it stands in `h`**, or the page could not open `sealed`. What the app decided stands in `approve` and in the answer of `collect`. The web keys show it too, since only those for a session that forgets have the web device's key; if the two do not agree, the page logs out. For a browser that is new in the list the new device list and KeyBundle go along (1.10). `POST /web/refuse` ends the request.
6. The page asks `/web/collect` every 2 s, gets the tokens, its `deviceId` and `sealed` once, and opens it. The vault forgets `sealed`.

New labels: `inkfoldmail/v1/web/login` and `inkfoldmail/v1/web/keys`. No primitive is new.

- **Why a picture and not six digits.** This request had six typed digits. The check found that they do not bind the vault: it knows all that goes into the digits, and about a million tries give it a key pair of its own with the same six digits. The app would then seal the web keys to the vault, **with an unchanged page.** With all 32 bytes compared, a key of the vault's fits only if SHA-256 is broken (*worked out*). What is left to the vault is to change the page.
- *Considered:* six digits with a commitment first and a number from the app, as SCR-071 has it for a device link. Also sound, one chance in a million for each try. It needs one more round, and the member types. It can be added for apps without a camera, if copying proves too hard.
- **The picture belongs to the page in front of the member.** A mere "Is this you?" would be tapped for a stranger who has the password and logs in at the same moment. A thief's request has another `h`, whatever the order in which the numbers were drawn, so the app refuses.
- **The app takes the picture only in its own screen *Log in on the web*.** The text is no link, so no page and no mail can open that screen or fill it.
- *What it does not stop:* a false page at another address that passes everything on, or a thief who sends the member the picture of the thief's own request and talks them into scanning it. Either gets a session, and a remembered one if the member agrees to that. The address is the only sign, and the app's screen says: "Scan only the page that you opened yourself."
- *The page cannot check who sealed.* `sealed` has no signature, so a cheating vault could hand the page web keys of its own, an edge seal key included. Stored mail would then not open, but what the member writes in that session could be read by the vault. A page has nothing of its own to check against at its first login. The words way does not have this fault.
- No push is needed: the member opens the app. The command-line client can confirm too, with the copied text.
- A login needs the vault and the app online. The edge has to learn of a change only for sending: when web access is switched on or off, and when a browser is new in the list (1.10).

### 2.2 What the vault stores

The two tables of 1.7 and the web device in the signed list. **The only key among them is the web device's, wrapped under the ARK** (1.8), which the vault cannot open, and for each remembered browser its half, which opens nothing alone (1.10). The keys that open mail are not stored for the web, unless the member asks for web words. ADR-017, point 2, stays: the export key of OPAQUE is used for nothing.

### 2.3 A member whose only client is the browser: web words

The directive of 2026-12-28 asks for "an existing trusted device or the member’s independently held recovery secret". The 24 recovery words themselves must not go into the page: a changed page would take them, and they replace every key for good. So:

| Option | Verdict |
|---|---|
| (1) The 24 words at each web login | Allowed by that decision, and **rejected here** for the reason above |
| **(2) Web words: a second secret on paper, which opens the web keys and nothing else** | **Recommended.** *The directive says "recovery secret", and web words recover nothing. They count all the same: the CEO's answer of 2026-12-29.* *The CTO's reading of the CEO's first and third answers together:* for a member who has no such device, the twelve web words on paper take the place of that confirmation |
| (3) A passkey or security key, with its PRF output as the secret (B6.1 names it) | The best later addition: it is tied to the page's address, so a false page gets nothing. Passkeys are out of V1 (H18), so it needs its own request |
| (4) Form B for such members | See part 3 |

**The protocol.**
1. In the app the member chooses "Web words". The app makes 128 random bits and shows them as twelve BIP-39 words, once.
2. It encrypts the web keys with XChaCha20-Poly1305 under a random 32-byte *web wrapping key*, and that key the same way under `HKDF-SHA256(128 bits, salt = account_uuid, info = "inkfoldmail/v1/web/words-wrap")`. The app also wraps the web wrapping key under the ARK, as in 1.8 (`key_type` `web-wrap`, label `inkfoldmail/v1/ark-key/web-wrap`, 129 bytes). So any app of the member can write the web keys anew when a reading key or the web device changes. Associated data: the label, `install_id`, `account_uuid`, the web device's id and a serial that rises.
3. At a login with `"way":"words"` the page gets both ciphertexts after a right password. The member types the twelve words, and the page opens the web keys.
4. The page signs `label ‖ LP(install_id) ‖ LP(account_uuid) ‖ LP(request) ‖ LP(sessionKey)` with the *words key* and sends it to `/web/collect`. The words key is an Ed25519 key whose seed is `HKDF-SHA256(128 bits, salt = account_uuid, info = "inkfoldmail/v1/web/words-key")`; the vault has its public half from the app. Only after that check are there tokens. So the password without the words gets no metadata. *It is not the web device's key,* because every session holds that one: whoever kept it from an earlier session, and had the password, would come in without the words.

New labels: `inkfoldmail/v1/web/words-wrap`, `inkfoldmail/v1/web/keys-at-rest`, `inkfoldmail/v1/web/words-key` and `inkfoldmail/v1/web/open`. Stored:

```sql
CREATE TABLE web_wrap(account_uuid BLOB PRIMARY KEY REFERENCES web_access ON DELETE CASCADE, way TEXT NOT NULL CHECK(way IN('words')), serial INTEGER NOT NULL, browser BLOB NOT NULL REFERENCES web_session ON DELETE CASCADE CHECK(length(browser)=16), open_pub BLOB NOT NULL CHECK(length(open_pub)=32), wrapped_key BLOB NOT NULL CHECK(length(wrapped_key)=72), wrapped_web_wrap BLOB NOT NULL CHECK(length(wrapped_web_wrap)=129), web_keys BLOB NOT NULL) WITHOUT ROWID, STRICT;
```

- **New web words always mean a new web wrapping key,** a new words key, new `web_keys` and a new browser entry. Or whoever once had the old words, and has the password, would go on opening the later ones.
- **The web words are void after an app device was revoked, and after a recovery or a reset.** The vault deletes `web_wrap` in the same transaction, and the member makes new words in an app. *Why:* the lost device knew the ARK, so it may know the web wrapping key. With the password it could fetch later `webKeys` from the Internet, although a revoked device and a password get nothing elsewhere (ADR-017, point 2). An app cannot repair this alone: it does not keep the words, so it cannot wrap a new key under the old ones. The vault cannot tell a lost device from one given away, so it does this at every revocation, and the app says so before.
- A change of the reading keys, once a year, keeps words and wrapping key; an app writes `web_keys` anew.
- **Staying signed in with web words.** No app is there to sign a new browser into the list, and the page must not have the AIK. *Proposed:* the app that makes the words makes one entry of kind 3 ahead of time, for the browser that will use them, signs it into the list like any other, and puts its secret key into the web keys of the words. A login with the words and "stay signed in" takes that entry: `/web/collect` gives its id, and tokens bound to its key; the page keeps the key as in 1.10, (a). So there is **one** such browser at a time, and a second login of this kind ends the first. A logout or a spent token ends that login and deletes the vault half; the entry stays, so that the words work again without an app. Without this, a member who has only web words would have to log in at each visit, against "stay signed in like gmail". *Judgment, medium confidence;* the second check found it sound within what is conceded already, and the CTO keeps it.
  - **What it costs, plainly.** The key of this entry can be exported, by design: it lies on the vault inside `web_keys`, under the words. **Whoever has the words and the password comes in as this listed device, from anywhere and as often as they like,** and a spent refresh token does not revoke it. Without the words the vault can do nothing with it.
  - **Its id is a web id from the moment it is written** (1.2, item 7). The transaction that writes `web_wrap` also writes the entry's row in `device_key` and a resting row in `web_session`. So `/auth/login/*` refuses it and `:8443` refuses it, also before anybody has logged in with the words.
  - If the member revokes this browser, its rows go, and the words are void with it.
- 128 random bits cannot be guessed from a stolen disk.
- In a remembered browser the words are typed once. Typed on a strange computer, the words can be seen there. Together with the password they open the mail until the member makes new ones in an app. The app says so and recommends the picture.

**The beginning, the recovery and the yearly change of keys still need an app or the command-line client once,** because the page never holds the account key or the 24 words. A member without a device of their own makes the account on one they borrow from somebody they trust, and deletes the app after it (it does not revoke that device: that would void the web words). Without that, the account cannot be made (*judgment*: the honest limit of the page).

### 2.4 A lost password

As ADR-017 has it (H36): a new password takes the 24 recovery words, in an app. No administrator, e-mail or web page can set one, and the page says so in place of "forgot password?". Nothing for the web is made anew. A member with an app and without the 24 words keeps the app and loses the web login. Lost web words: new ones are made in an app. Remembered browsers go on with a forgotten password, until it is changed.

## Part 3. Form B, the alternative: the password alone

**Not built: on 2026-12-29 the CEO chose the password and a confirmation.** It would reverse that and the decision of 2026-12-28.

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
| The running vault | Changes the page. **Each web member who logs in, or opens the page in a remembered browser, from then on loses the reading keys: all mail, old and new.** It has no way to them with an unchanged page (2.1); with one it can still read what the member writes, by handing the page false keys | The same. **And offline guessing at once, also for web members who never log in again** |
| The password only (guessed, reused, seen) | An open request, which the member would have to confirm by scanning the thief's picture. No mail and no metadata | **All mail, from anywhere, until the password is changed** |
| The password, and a false page at another address | One session or, if the member agrees to that, one remembered browser that stands among the devices, if the member goes through with it. **With it the reading keys: all mail, until the member's keys are changed.** With web words typed there: as B | The password, so all mail, again and again |
| The network between browser and vault | The name, times and amounts. With a false certificate, **or if the member clicks through a warning**: as the running vault, for whoever is on the page then | The same |
| The edge | What the network gets, and the addresses. 1.3 is what keeps it from a certificate | The same |
| The computer on which the member logs in | That session, and the reading keys that it held: **all mail, old and later, and sending, until the member's keys are changed.** With web words: also those, and with the password the listed browser made ahead for them, from anywhere, until new words are made (2.3). More in the next table | The same, and the password, so every later session |
| A lost or stolen app device, with the password | What the device knew (the ARK), until a reset. **From the web login nothing more:** the sessions are ended, every browser is revoked, also one that the thief had confirmed with the device, and the web words are void (1.7, 2.3) | The same, if a revocation also voids the wrap under the password |
| A fault in the code before the login | What `vault-core` holds: ciphertext and metadata of **all** members, and the page | The same, and the wraps |

**The remembered browser beside the session that forgets.** Both under form A; B changes only the first login.

| The attacker has | A session that forgets | A remembered browser |
|---|---|---|
| **The unlocked computer,** for some minutes | Only while the page is open, at most 15 minutes after the last key or mouse. Then nothing | **All mail and sending, on any day,** without a password. Someone who knows how to use the browser's developer tools also takes the reading keys along |
| **A copy of the browser's folder** (a backup, a second user of the computer, a disk without encryption) | Nothing that the page wrote. What the system swapped out is not known | **Everything needed to come in as that browser,** from anywhere, as long as the vault still holds its half. If the member goes on using the browser, the two copies spend each other's refresh tokens and the vault revokes the browser (SCR-060), but the thief has the keys from the first refresh on. If nobody uses the browser any more, only its line in the list of devices shows that something does |
| **The same copy, after a logout or a revocation of that browser** | – | **Nothing.** The vault's half is gone, so the ciphertext stays closed. Unless the thief was online with it before. After a logout alone the key still stands in the list: with the vault in hand too, the thief could send as the member (1.10) |
| **A stolen laptop that is switched off** | Nothing | With disk encryption: nothing. Without: as the copied folder, until the member revokes that browser in an app. *So how fast the member does it decides* |
| **A bad program or extension in the browser** | The password, the session and the reading keys **at the next login** | The same keys **at once,** without waiting for a login |
| **A changed page** (the vault, a false certificate) | The reading keys of whoever logs in while it lasts. The member has to type a password and scan | **The reading keys of whoever opens the address while it lasts.** No password and no scan stand in between, **at any visit for as long as the browser is remembered.** So a vault that is taken next year gets the keys that were stored this year |
| **A script that a mail brings into the page** (a fault in cleaning HTML) | The keys of that visit | The same keys, and any later visit is an occasion |
| **The vault's disk** | Nothing that opens mail | Its halves, which open nothing alone |
| **The vault's disk or an old backup of it, and the copied folder** | – | **The reading keys, also after a logout or a revocation of that browser,** if the backup is older than that |
| **The next person at a shared computer** | Nothing after a logout, or after 15 minutes | **The mailbox.** So the choice "shared or public computer" |

**Plainly: the remembered browser is worse in each of these rows but the vault's disk.** What it gives for that: no login each time, and fewer occasions to type the password, or the web words, or to scan a stranger's picture (*judgment*). The vault's half buys one thing, and it is the one that counts after a loss: revoking a browser from another device closes the keys at rest, and not only the tokens. The three limits at the top of 1.10 stay whatever is built.

### 4.2 Recommendation

**Stay with A** (*judgment*: high confidence that it is the safer one, medium that it suits what was meant). It keeps the decision of 2026-12-28, stores nothing that a password opens, and makes a lost password a nuisance and not a disaster. Its price is the app, or the paper, once for each browser, and at each login on a shared computer. With remembered browsers that price has become small. Many mail providers ask for a tap on a phone at a new login, so it is not strange to people (*recalled*).

*What would change it:* the CEO says "password alone". Then B with both conditions of 3.2, and the decision of 2026-12-28 is recorded as changed.

### 4.3 The exact new words

**INV-3**, added after "The vault never holds an unwrapped private key, ARK, AIK or MEK":

> For a member who has switched on the web page, this holds only as long as the vault sends the page of the signed release. The page holds that member's reading keys while it is open, and whoever controls the vault can change the page and take them. A remembered browser keeps those keys encrypted between visits, and the vault holds one of the two halves of what opens them; the half alone opens nothing. The page is never given an ARK, the secret half of an AIK, or the recovery words.

*Why the first sentence is true again:* with six digits it was not, because the vault could put a key of its own before the app and leave the page as it is. Now the app compares the whole hash (2.1). *Enforced by:* as now, and: the files are compiled in and equal to those of the release; the type that a client seals for the page has no field for an ARK or the secret half of an AIK; web access is off until a device of the member switches it on. *Verified by:* `xtask check-layers`; a hash test; a test of that type; tests 8 and 13. The unwrap code inside the page is data in the vault's program and is not linked, so `check-layers` does not see it.

**INV-12**, added after its present text, or after the shorter one that ADR-017 proposes:

> Whoever controls the vault's host, or gets a certificate for the web name, can obtain the reading keys of a member who logs in on the web page, or whose browser is remembered, each time the page is opened while that lasts; for a remembered browser that includes keys that were stored there before. They can then read all mail of that member, stored and new, until the member's keys are changed, and send as that member until the web device is stopped or that browser is revoked. They do not obtain the ARK. The keys of a member who has not switched the page on are not affected; the ciphertext and metadata of every member lie behind the same listener. The member is told this before switching the page on, and it stands under every login.

*Only with B, added:* "Whoever has the vault's disk and its login secret can also guess the password of such a member offline, and obtain the same."

**INV-4**, added: "A browser that stays signed in is a registered device, confirmed by an app; the one for web words is registered by an app ahead of its first login. The key of a web session that forgets counts as registered from the end of its login until the session ends. The calls before that, `/web/login/start`, `/web/login/finish` and `/web/collect`, change nothing but the login itself, the account's one open request, and the wait before the next login."

**INV-10**, added: "For members who use the web page this rests on the edge not getting a certificate for the web name (SCR-082, 1.3)."

**ADR-009, point 2,** has "No HTTP byte is read before mutual TLS in any case": it gains "on the listener for the apps". **ADR-003, point 4,** gains "except a web session that forgets, for 12 hours at most: SCR-082, 1.7"; a remembered browser needs no exception. Both are proposed records and are not edited here.

**INV-13 and INV-11** are unchanged. **INV-15** holds for the page: it comes with the vault's signed release.

**B2.1.** A9, residual, after "never past mail (E-13)": "except the mail of members who use the web page (INV-12)". A11, mitigation: "mutual TLS before any HTTP byte, except on the web name; there: a closed list of calls before the login, and limits for each source and each account; `edge-gate` rate limits". *Only with B,* A4, residual: "with the login secret: offline guessing against web members". **B2.3**, "User private keys, ARK, AIK": "devices only" becomes "devices; the reading keys of web members also in the page while it is open, and encrypted in a remembered browser".

**B3, the diagram**, a line under `mail-api.<domain>`: "`├─ <web_name>, if set ── TCP splice over WireGuard ──► vault-core:8444`". **B3.1:** `vault-core` gains "`wg0:8444`, if `web_name` is set"; "In tailnet mode `edge-gate` does not run" gains "unless `web_name` is set".

**B5.11:**
- "Any other name goes to `edge-public`" becomes: "If the signed configuration has a `web_name`, that name is spliced to `vault-core:8444` in the same way, in both access modes, behind a PROXY protocol header. Any other name goes to `edge-public`."
- "The vault requires a device client certificate before it reads any HTTP byte" gains: "on `:8443`. On `:8444`, and only there, no certificate is asked for; before the vault has a certificate for `web_name` only the authority's challenge is answered there, and after that, before a login, the closed list of SCR-082, 1.2."
- "There is no public login surface" gains: "unless `web_name` is set".
- The paragraph "**Web client.**" becomes: "**Web page.** Served by the vault on `web_name`, off by default. A browser that stays signed in is a device of its own kind, without the account key; on a shared computer the page is a session that forgets: SCR-066 and SCR-082."

**B5.7** gains 1.5 to 1.7. **B6.2** gains the label of 1.10, the labels of part 2 (six) and the two `ark-key` labels of 1.8 and 2.3; B's two only with B. **B6.1** gains the two key types. **B5.5** gains the tables, in version 1 of `auth.db`.

## Part 5. What members read

*In the app, before web access is switched on:*

> **Mail in the browser**
> You can open your mail at mail.example.org from any computer. The first time in a browser you need your password and this app, or your web words. After that this browser stays signed in, as long as you use it once in 30 days. It stands among your devices. Some browsers forget by themselves, Safari after a week without a visit: then you log in again.
> **On a computer that others use, choose "Shared or public computer: forget me".** Then nothing is kept there.
> **What you give up.** The app keeps your stored mail secret even from the person who runs your server. The web page cannot promise that. Whoever controls the server can change the page without a sign, and could then read all your mail, old and new, and send in your name. In a browser that stays signed in, opening the page is enough for that, also years from now.
> **The computer matters too.** Whoever can use it while it is unlocked can read your mail there and write in your name, without a password. Lock it when you leave. A bad program on it can take the keys to your mail: then somebody else can read all your mail, old and later, and send in your name, until you change your keys in the app. If you typed your web words there, make new ones. Files that you save stay there.
> **If you lose a computer,** open the app, choose *Devices*, and revoke that browser. Do it soon: from then on nobody can open what is stored in it. If somebody may have used it before that, change your keys. **Do the same before you sell or give a computer away:** logging out is not enough for that.
> The page never asks for your 24 recovery words. If a page does, close it: it is not ours.
> You can switch this off here at any time.

*With B the second sentence is:* "The first time in a browser you need your web password, and nothing else. Whoever learns it can read all your mail from anywhere." *And added:* "Use the six words that the app makes, and use them nowhere else."

*On the page, under the login:*

> Whoever runs this server could change this page and then read all your mail. For the strongest protection use the app. Check the address: mail.example.org. We never ask for your 24 words here.
> [ Stay signed in on this browser ] (not in a private window)  [ Shared or public computer: forget me ]

*In the app, before it hands over the keys:*

> **Log in on the web?** This browser stays signed in and is added to your devices. *Only this once* · *Stay signed in*
> Scan only the page that you opened yourself. If somebody sent you this picture, refuse.

*In the app, before a device is revoked:* "This also signs you out in every browser, and your web words stop working."

This is also the notice of ADR-020, point 4, for the page.

## Part 6. Cards

**The acceptance of 2026-12-29 releases no card.** The CTO releases each one by itself, and points 1 to 5 under the status hold for all of them.

**These do not depend on the CEO's answer:**

| Card | What |
|---|---|
| T39 (the gate) | A second name to a second address, also in tailnet mode. The PROXY header is the small second card of its open point 7 |
| T20c5 (TLS) | A second listener without a client certificate, with a key of its own; the PROXY header; closed to all but the challenge while there is no certificate |
| T48a1 and T48a2 (SCR-079) | Fetching and renewing the certificate: T48a1 the decisions and files, T48a2 the order at the authority. **Not T20c5.** Crates at G3 |
| New: the files and the web table | SCR-066, point b; the closed lists of 1.2 |
| T20c4 (WebSocket) | SCR-066, point c |
| New: the web login | `start` and `finish` up to the open request of 1.9; the limits of 1.5; unknown names |
| New: the session | `web_session`, `web_access`, both forms of a session, their life, listing and ending, the end by a revoked app device and after a restore included; the origin `web` refused on every other listener; `GET /web/access`, `GET /web/sessions`, `POST /web/end`; the vault half in the answer to a refresh, and its deletion; a logout after which a remembered browser rests; the row in `web_session` for every web id, the entry made ahead included; `spec/auth.sql`, version 1 amended, and its line in `contracts.lock` |
| New: the frames | New questions between `vault-core` and `vault-auth`, **with the numbers `0x40` to `0x4f`** (the CTO's ruling; `0x3b` to `0x3f` are SCR-070's). The card gives each its number |
| T18, and the card for submissions | The methods that a web session may call; a submission by the web device that comes from a session |
| `inkfold-keybundle` | Nothing of its own: the kind byte comes with SCR-069's card, **with kind 3** (1.10) |
| `inkfold-crypto` | The key types `web-device` and `web-wrap` (1.8, 2.3); the wrap of 1.10, whose HKDF step runs in the browser |
| New: **the remembered browser**, in the page | 1.10: the store, the locks, the tabs, forgetting; a lasting form of T51's `Store`. It is measured and run in real browsers first. **Not released before SCR-069 has answered (a) to (c) of 1.10** |
| T44 (`doctor`) | The web address, the certificate, the CAA records, the port (SCR-079, change 6) |
| New, in the client library: **the page's login** | `/web/login/start`, `/web/login/finish` and `/web/collect`, the first call without a proof, and taking over `deviceId`, tokens and web keys. **A card of its own beside T51d**, which logs in through `/auth/login/*` and serves the native apps and the command-line client. It uses the OPAQUE half of T51b, the exchange of T51a and the token keeper of T51c. `plan/tasks/T51.md`, section 5 (pull request 119, not merged when this was written), lists every difference. *Its `collect` step belongs to form A* |

**Form A** (the working design): `collect`, `approve`, `refuse`, the login picture (drawing it in the page and reading it in the app need code or a crate at G3), the web keys and their seal, a browser's entry in the device list, the web words (question 2, answered; not released), the screens in the app. **Form B, not built (the CEO's answer of 2026-12-29):** the way `password`, the field in the password change, the password that the app makes, `ServerSetup` in the TPM.

Nothing here is needed for the pilot, which uses the command-line client (ADR-020, point 3). The first real install does not wait for the page: the CEO's answer of 2026-12-29.

## Part 7. Tests

1. **The wall stays for apps** (B5.11): `:8443` without a client certificate gives no HTTP byte, and the paths `/`, `/app.js` and `/web/login/*` are unknown there. Without `web_name` nothing listens on `:8444`. **With it and without a certificate:** a browser's connection is closed in the handshake and no HTTP byte is read; the challenge is answered only while an order is open.
2. **Before the login:** every known path but the closed list gives `401` with no byte of its body read. Every path and method of 1.2, item 5, is refused with a good session. Another SNI is closed, another `Host` is `421`. **An access token of origin `web`, and a refresh with a web session's id, are refused on `:8443` in both access modes, at every path** (`inv_4_…`); a token of an app is refused on `:8444`. **The same for a resting entry, and for the entry made ahead for web words before the first login with them:** its key, signed as an app would, gets nothing at `/auth/login/*` and nothing on `:8443`.
3. The PROXY header: missing, twice, cut, another version, from another address: closed. It is fuzzed (INV-5). The first TLS byte behind it arrives unchanged.
4. **Limits:** the 30th and 31st start of a source; one account from 1,000 sources gets the 13 of the first hour; an app's login does not wait meanwhile, and a remembered browser neither; after a restart the account has 13 fresh starts, and no more.
5. Known, unknown, suspended and switched-off names: the same status, fields and lengths; the times are measured.
6. **The session that forgets, and the remembered browser:** for the first 12 hours, 30 minutes, the fifth, and a spent refresh token that touches no device; for the second 30 days, the 17th device, and a spent refresh token that revokes it; for both a suspension, "switch off", a password change. In the session that forgets two tabs have two ids, and one ends without the other. The `deviceId` of `collect` is the one that `/auth/refresh` takes, no `waiting` answer has it, and with another session's id a refresh is refused and ends neither session. With 16 devices a login that forgets still works. The ids of both at `/auth/login/start` are refused. A session that forgets is in no signed list, a remembered browser is, as kind 3. **One of two app devices is revoked: every web session, every remembered browser and the open request end at once, and every browser, resting ones too, stands among the revoked ids of the new list,** also those that the other app confirmed, and that app stays.
7. **The web keys** have no ARK, no secret half of the AIK, no secret primary key and no words (`inv_3_…`, by type and by a search of the bytes). A session cannot sign a device list that the vault or the edge accepts. A second app opens the wrapped web device's key; one whose public half is not in the list, one of another account and one with another `key_type` are refused. `/web/access` is `404` on `:8444`.
8. **The login picture:** another session's; a request that a newer one replaced; 5 minutes. **A vault that gives the app a `sealTo`, a `sessionKey` or a `remember` other than the page's: nothing is sealed** (`inv_3_…`). The app refuses a revoked id, and one that stands in its list with another key or another kind. With the same key it signs no new list. **It refuses a key that stands in its list under another id** (a vault that answers a known browser with the bytes of `request`), and signs nothing. "Only this once" in the app wins over "remember" on the page: the page opens `sealed`, nothing is stored, the list is unchanged and the session has the id of `request`. A text of another form is refused. `sealed` for another request, account or install does not open; `collect` twice; a right password without a confirmation gets no token.
9. **The web words:** a wrong word; no signature, one for another request, or **one by the web device's key**; an older serial; new words make the old ones useless on the vault. **New words bring a new wrapping key:** the old words and the old wrapping key do not open the new `webKeys`. After a revoked app device, a recovery or a reset `way: "words"` is refused like a wrong password, and no `web_wrap` is left. **Staying signed in with words:** the entry made ahead is used; a second such login ends the first; after a logout the words work again.
10. An unknown way is refused by the vault and by the client. `password` is unknown.
11. A taken edge asks a test authority for a certificate, with and without the CAA records.
12. `inv_7_…`: no password, login picture, key half, word, login name, token, full address or key in any log.

13. **The remembered browser,** in Chrome, Edge, Firefox and Safari: a reload, a closed browser and a restart of the computer need no login. The store has the ciphertext, two keys that `exportKey` refuses, the tokens and the id, **and no web key, vault half, subject or mail** (a search of the bytes on the disk). Without the vault half, with that of another browser, another account's `info` or a changed ciphertext nothing opens. No answer but that of `collect` and of a refresh has the vault half (`inv_3_…`).
14. **Ending it** from an app: the open page is out at the next call and deletes the keys to the mail and the tokens; a copy of the folder made before gets neither tokens nor the vault half, and does not open. The same after a logout, also one without an answer once the page was opened again, and after 30 days. **After a logout the next confirmed login has the same id, and the signed list is byte for byte the same.** The same after a login that was not collected in 5 minutes. After a revocation the old id and the old key are refused and the page makes new ones. Until the confirmation a resting entry gets no token, no vault half and no answer to a refresh. After a restore of `auth.db` neither form works. **After a logout, "end", an uncollected login, 30 days, a new password, a suspension and a restore the entry rests; after a revoked app device, a recovery, a reset and "switch off" every browser is revoked.** An app shows an entry that rests apart, with the day it was last used.
15. Two copies of one folder, both used: the browser is revoked, and no other device is touched. Its submissions are refused by the edge from the next list on.
16. Ten tabs that open at once: one refresh, one socket, no session ended. A logout in one signs out all. The browser is killed between the refresh and the writing of the pair: no login is asked for (SCR-060's kept token).
17. The store is missing, refused, half written, or deleted while the page is open: a login or the session that forgets, and never an error without words. "Forget me": every store of the browser is empty after the login, a reload and a logout.

## Questions

**The CEO:**
1. **Password alone (B), or password and a confirmation (A), at the first login on a browser?** **Answered on 2026-12-29:** "password plus confirmation from a trusted device". *The CTO's reading:* that is A. That the browser stays signed in afterwards is answered too.
2. Do web words on paper count as the "independently held recovery secret" of the directive? **Answered on 2026-12-29: yes.** Not in the question that he answered, so still open: is it acceptable that a member with only a browser borrows a device with the app once, to begin, and again for a recovery and for the yearly change of keys?
3. The web name, its DNS records and the account at a certificate authority (G5).
4. Whether the first real install waits for the page. **Answered on 2026-12-29: no.** Whether V1 has the page was not said.

**The CTO, ruled on 2026-12-29 as the text recommends,** except what point 3 under the status leaves open (point 2 has the CEO's answer): the web keys in place of the account key (1.8); web words (2.3; that they satisfy the directive is the CEO's answer of 2026-12-29); the remembered browser: its own sending key, `kind` 3 and the 256 revoked ids of SCR-069 (1.10, (a) to (c)), no end but 30 days without a visit (1.10); one browser made ahead for the web words (2.3); a login after each reload and for each tab in the session that forgets (1.7); the picture in place of six digits (2.1); that a page may list and end sessions (1.6); a second name and port (1.2); the CAA record as a condition (1.3); the PROXY header (1.4); that a stranger can keep a web login shut (1.5); the times of 1.7.

**The cryptographer (B6.9), before real mail:** the web keys and their seal; the hash in the login picture; the wraps; **the keys at rest in a remembered browser (1.10)**; the key made ahead for the web words (2.3); that OPAQUE's messages do not bind the session key, which only the vault ties to the attempt.

## Not checked

- Nothing was built or run. No browser, no authority and no PROXY header was tried.
- 1.10 in any browser: that both keys can be stored and used after a restart, in a private window too; what Safari does; how `durability: "strict"` behaves when the power fails; what a browser's own sync or backup copies. Browsers' data folders were not opened.
- Whether a deleted vault half stays readable in the free pages or the write-ahead log of `auth.db`: the card for the session settles it (SQLite's `secure_delete`, *recalled*).
- Reading a picture from a screen with each phone; the size of a QR code of 84 characters is no problem (*recalled*).
- How long one guess with Argon2id takes. So no time is given for guessing offline.
- Which authorities follow RFC 8657's `accounturi`, and what they demand. The text of the PROXY protocol was not opened.
- The size of the web keys with many retained yearly keys. `approve` and `collect` need limits that fit them.
